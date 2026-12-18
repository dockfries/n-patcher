/*
 * Cross-platform C++17 reimplementation of mk124's NPatcher for SA-MP.
 *
 * The original NPatcher.dll was a 32-bit Windows-only SA-MP plugin. Its
 * observable job was to replace the server's nickname character validator
 * (and, on Windows, guard USER32!CharLowerA against 0xffffxxxx values).
 * This reimplementation keeps the same byte table but patches the native
 * Linux and Windows server builds directly.
 *
 * Target builds (official SA-MP 0.3.7-R2-2-1):
 *   samp-server.exe  sha256 62f846ce...7fe320, validator RVA 0x068d30
 *   samp03svr        sha256 0cdfa430...fd9873, validator VA 0x080d5b30
 */

#if defined(_WIN32)
#  if !defined(_M_IX86) && !defined(__i386__)
#    error "NPatcher must be compiled as 32-bit x86"
#  endif
#  ifndef _CRT_SECURE_NO_WARNINGS
#    define _CRT_SECURE_NO_WARNINGS
#  endif
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#else
#  if !defined(__i386__)
#    error "NPatcher must be compiled as 32-bit x86"
#  endif
#  ifndef _GNU_SOURCE
#    define _GNU_SOURCE
#  endif
#  include <link.h>
#  include <sys/mman.h>
#  include <unistd.h>
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "np_policy.h"

#if defined(_WIN32)
#  define NP_CDECL __cdecl
#  define NP_NOINLINE __declspec(noinline)
#else
#  define NP_CDECL
#  define NP_NOINLINE __attribute__((noinline))
#  define NP_EXPORT __attribute__((visibility("default")))
#endif

namespace npatcher {
namespace {

constexpr std::size_t kPatchLength = 10;
constexpr std::uint32_t kSupportsVersion = 0x200u;
constexpr std::uint32_t kSupportsAmxNatives = 0x10000u;

using PatchBytes = std::array<std::uint8_t, kPatchLength>;

/* The original NPatcher validator's allowed-byte table (on both systems). */
NP_NOINLINE int NP_CDECL validate_nickname(const char* name) noexcept
{
    if (name == nullptr) {
        return 1;
    }

    const auto* p = reinterpret_cast<const std::uint8_t*>(name);
    while (*p != 0) {
        if (!policy::is_allowed_byte(*p)) {
            return 1;
        }
        ++p;
    }
    return 0;
}

using ValidateFn = int (NP_CDECL *)(const char*) noexcept;
ValidateFn volatile g_validate_entry = &validate_nickname;

using LogPrintfFn = void (*)(const char*, ...);
LogPrintfFn g_logprintf = nullptr;
bool g_loaded = false;
std::uint8_t* g_validator_target = nullptr;
PatchBytes g_validator_original{};
bool g_validator_installed = false;

void log_message(const char* message) noexcept
{
    if (g_logprintf != nullptr) {
        g_logprintf("%s", message);
    }
}

void log_hook(const char* what, std::uintptr_t address)
{
    char line[160];
    std::snprintf(line, sizeof(line), "[NPatcher] %s hooked at 0x%08lx",
                  what, static_cast<unsigned long>(address));
    log_message(line);
}

template <std::size_t N>
const std::uint8_t* find_bytes(const std::uint8_t* begin, std::size_t length,
                               const std::array<std::uint8_t, N>& needle) noexcept
{
    if (N == 0 || length < N) {
        return nullptr;
    }
    for (std::size_t i = 0; i <= length - N; ++i) {
        if (begin[i] == needle[0] && std::memcmp(begin + i, needle.data(), N) == 0) {
            return begin + i;
        }
    }
    return nullptr;
}

PatchBytes make_validator_patch(const std::uint8_t* target) noexcept
{
    PatchBytes patch{};
    patch.fill(0x90);
    patch[0] = 0xe9;

    const auto displacement = static_cast<std::int32_t>(
        reinterpret_cast<std::uintptr_t>(g_validate_entry) -
        reinterpret_cast<std::uintptr_t>(target) - 5u);
    std::memcpy(patch.data() + 1, &displacement, sizeof(displacement));
    return patch;
}

#if defined(_WIN32)

/* Exact bytes of the original nick validator in official 0.3.7-R2-2-1 x86. */
constexpr std::array<std::uint8_t, 90> kValidatorSignature = {
    0x8b, 0x4c, 0x24, 0x04, 0x8a, 0x01, 0x84, 0xc0, 0x74, 0x4a, 0x8d, 0x9b, 0x00, 0x00, 0x00, 0x00,
    0x3c, 0x30, 0x7c, 0x04, 0x3c, 0x39, 0x7e, 0x34, 0x3c, 0x41, 0x7c, 0x04, 0x3c, 0x5a, 0x7e, 0x2c,
    0x3c, 0x61, 0x7c, 0x04, 0x3c, 0x7a, 0x7e, 0x24, 0x3c, 0x5d, 0x74, 0x20, 0x3c, 0x5b, 0x74, 0x1c,
    0x3c, 0x5f, 0x74, 0x18, 0x3c, 0x24, 0x74, 0x14, 0x3c, 0x3d, 0x74, 0x10, 0x3c, 0x28, 0x74, 0x0c,
    0x3c, 0x29, 0x74, 0x08, 0x3c, 0x40, 0x74, 0x04, 0x3c, 0x2e, 0x75, 0x0b, 0x8a, 0x41, 0x01, 0x41,
    0x84, 0xc0, 0x75, 0xbc, 0x32, 0xc0, 0xc3, 0xb0, 0x01, 0xc3
};

using CharLowerFn = LPSTR (WINAPI *)(LPSTR) noexcept;
void** g_charlower_slot = nullptr;
CharLowerFn g_charlower_real = nullptr;
bool g_charlower_installed = false;

LPSTR WINAPI charlower_guard(LPSTR value) noexcept
{
    /* Match NPatcher's 0x10001140 stub: skip CharLowerA for 0xffffxxxx. */
    if ((reinterpret_cast<std::uintptr_t>(value) & 0xffff0000u) == 0xffff0000u) {
        return value;
    }
    return g_charlower_real(value);
}

std::uint8_t* find_validator(HMODULE module) noexcept
{
    auto* base = reinterpret_cast<std::uint8_t*>(module);
    if (base == nullptr) {
        return nullptr;
    }

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return nullptr;
    }

    auto* section = IMAGE_FIRST_SECTION(nt);
    for (std::size_t i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if ((section->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) {
            continue;
        }

        auto* begin = base + section->VirtualAddress;
        std::size_t length = section->Misc.VirtualSize;
        if (section->SizeOfRawData < length) {
            length = section->SizeOfRawData;
        }
        const auto* hit = find_bytes(begin, length, kValidatorSignature);
        if (hit != nullptr) {
            return const_cast<std::uint8_t*>(hit);
        }
    }
    return nullptr;
}

bool hook_charlower(HMODULE module) noexcept
{
    auto* base = reinterpret_cast<std::uint8_t*>(module);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
    const DWORD import_rva =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (import_rva == 0) {
        return false;
    }

    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + import_rva);
    for (; descriptor->Name != 0; ++descriptor) {
        const auto* dll_name = reinterpret_cast<const char*>(base + descriptor->Name);
        if (_stricmp(dll_name, "USER32.dll") != 0) {
            continue;
        }

        auto* lookup = reinterpret_cast<IMAGE_THUNK_DATA32*>(
            base + (descriptor->OriginalFirstThunk != 0
                        ? descriptor->OriginalFirstThunk
                        : descriptor->FirstThunk));
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA32*>(base + descriptor->FirstThunk);

        for (; lookup->u1.AddressOfData != 0; ++lookup, ++iat) {
            if ((lookup->u1.Ordinal & IMAGE_ORDINAL_FLAG32) != 0) {
                continue;
            }

            const auto* import_name =
                reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + lookup->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(import_name->Name), "CharLowerA") != 0) {
                continue;
            }

            g_charlower_slot = reinterpret_cast<void**>(&iat->u1.Function);
            g_charlower_real = reinterpret_cast<CharLowerFn>(*g_charlower_slot);
            if (g_charlower_real == nullptr) {
                return false;
            }

            DWORD old_protect{};
            if (!VirtualProtect(g_charlower_slot, sizeof(void*),
                                PAGE_READWRITE, &old_protect)) {
                return false;
            }
            *g_charlower_slot = reinterpret_cast<void*>(&charlower_guard);
            VirtualProtect(g_charlower_slot, sizeof(void*), old_protect, &old_protect);
            FlushInstructionCache(GetCurrentProcess(), g_charlower_slot, sizeof(void*));
            g_charlower_installed = true;
            return true;
        }
    }
    return false;
}

bool patch_validator(std::uint8_t* target) noexcept
{
    std::memcpy(g_validator_original.data(), target, kPatchLength);
    const PatchBytes patch = make_validator_patch(target);

    DWORD old_protect{};
    /* W^X: make the page writable without execute, then restore the old protection. */
    if (!VirtualProtect(target, kPatchLength, PAGE_READWRITE, &old_protect)) {
        return false;
    }
    std::memcpy(target, patch.data(), kPatchLength);
    FlushInstructionCache(GetCurrentProcess(), target, kPatchLength);
    if (!VirtualProtect(target, kPatchLength, old_protect, &old_protect)) {
        return false;
    }

    g_validator_target = target;
    g_validator_installed = true;
    return true;
}

void restore_platform() noexcept
{
    if (g_charlower_installed && g_charlower_slot != nullptr) {
        DWORD old_protect{};
        if (VirtualProtect(g_charlower_slot, sizeof(void*), PAGE_READWRITE, &old_protect)) {
            *g_charlower_slot = reinterpret_cast<void*>(g_charlower_real);
            VirtualProtect(g_charlower_slot, sizeof(void*), old_protect, &old_protect);
        }
        g_charlower_installed = false;
    }

    if (g_validator_installed && g_validator_target != nullptr) {
        DWORD old_protect{};
        if (VirtualProtect(g_validator_target, kPatchLength,
                           PAGE_READWRITE, &old_protect)) {
            std::memcpy(g_validator_target, g_validator_original.data(), kPatchLength);
            FlushInstructionCache(GetCurrentProcess(), g_validator_target, kPatchLength);
            VirtualProtect(g_validator_target, kPatchLength, old_protect, &old_protect);
        }
        g_validator_installed = false;
    }
}

bool install_platform() noexcept
{
    HMODULE module = GetModuleHandleA(nullptr);
    auto* validator = find_validator(module);
    if (validator == nullptr) {
        return false;
    }
    if (!patch_validator(validator)) {
        return false;
    }
    if (!hook_charlower(module)) {
        restore_platform();
        return false;
    }

    log_hook("samp-server.exe nickname validator", reinterpret_cast<std::uintptr_t>(validator));
    log_hook("USER32!CharLowerA guard", reinterpret_cast<std::uintptr_t>(g_charlower_real));
    return true;
}

#else

/* Exact bytes of the original nick validator in official 0.3.7-R2-2-1 i386. */
constexpr std::array<std::uint8_t, 117> kValidatorSignature = {
    0x55, 0x89, 0xe5, 0x53, 0x8b, 0x5d, 0x08, 0x0f, 0xb6, 0x0b, 0x84, 0xc9, 0x74, 0x5a, 0x66, 0x90,
    0x88, 0xc8, 0x2c, 0x30, 0x3c, 0x09, 0x88, 0xc8, 0x0f, 0x96, 0xc2, 0x2c, 0x41, 0x3c, 0x19, 0x0f,
    0x96, 0xc0, 0x08, 0xc2, 0x75, 0x3a, 0x88, 0xc8, 0x2c, 0x61, 0x3c, 0x19, 0x76, 0x32, 0x80, 0xf9,
    0x5d, 0x74, 0x2d, 0x80, 0xf9, 0x5b, 0x74, 0x28, 0x80, 0xf9, 0x5f, 0x74, 0x23, 0x80, 0xf9, 0x24,
    0x74, 0x1e, 0x80, 0xf9, 0x3d, 0x74, 0x19, 0x80, 0xf9, 0x28, 0x74, 0x14, 0x80, 0xf9, 0x29, 0x74,
    0x0f, 0x80, 0xf9, 0x40, 0x74, 0x0a, 0x80, 0xf9, 0x2e, 0x75, 0x12, 0x90, 0x8d, 0x74, 0x26, 0x00,
    0x43, 0x0f, 0xb6, 0x0b, 0x84, 0xc9, 0x75, 0xa8, 0x5b, 0x31, 0xc0, 0x5d, 0xc3, 0x5b, 0xb8, 0x01,
    0x00, 0x00, 0x00, 0x5d, 0xc3
};

std::uint8_t* g_linux_validator = nullptr;

int find_linux_callback(struct dl_phdr_info* info, std::size_t, void*) noexcept
{
    if (info->dlpi_name != nullptr && info->dlpi_name[0] != '\0') {
        return 0; /* only the main program */
    }

    for (std::size_t i = 0; i < info->dlpi_phnum; ++i) {
        const auto* phdr = &info->dlpi_phdr[i];
        if (phdr->p_type != PT_LOAD || (phdr->p_flags & PF_X) == 0) {
            continue;
        }

        const auto begin = reinterpret_cast<const std::uint8_t*>(
            static_cast<std::uintptr_t>(info->dlpi_addr) +
            static_cast<std::uintptr_t>(phdr->p_vaddr));
        const auto* hit = find_bytes(begin, static_cast<std::size_t>(phdr->p_memsz),
                                     kValidatorSignature);
        if (hit != nullptr) {
            g_linux_validator = const_cast<std::uint8_t*>(hit);
            return 1;
        }
    }
    return 0;
}

bool change_code_protection(void* address, std::size_t length, int protection) noexcept
{
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        return false;
    }

    const auto mask = static_cast<std::uintptr_t>(page_size) - 1;
    const auto raw = reinterpret_cast<std::uintptr_t>(address);
    const auto page = raw & ~mask;
    const auto span = raw + length - page;
    return mprotect(reinterpret_cast<void*>(page), span, protection) == 0;
}

bool patch_validator(std::uint8_t* target) noexcept
{
    std::memcpy(g_validator_original.data(), target, kPatchLength);
    const PatchBytes patch = make_validator_patch(target);

    /*
     * W^X: RX -> RW -> RX. Never ask the kernel for writable executable pages.
     * A hardened SELinux domain that denies execmod to this file-backed text
     * mapping can still reject the final mprotect; in that case Load returns
     * failure.
     */
    if (!change_code_protection(target, kPatchLength, PROT_READ | PROT_WRITE)) {
        return false;
    }
    std::memcpy(target, patch.data(), kPatchLength);
    __builtin___clear_cache(reinterpret_cast<char*>(target),
                            reinterpret_cast<char*>(target) + kPatchLength);
    if (!change_code_protection(target, kPatchLength, PROT_READ | PROT_EXEC)) {
        return false;
    }

    g_validator_target = target;
    g_validator_installed = true;
    return true;
}

void restore_platform() noexcept
{
    if (!g_validator_installed || g_validator_target == nullptr) {
        return;
    }

    if (change_code_protection(g_validator_target, kPatchLength, PROT_READ | PROT_WRITE)) {
        std::memcpy(g_validator_target, g_validator_original.data(), kPatchLength);
        __builtin___clear_cache(reinterpret_cast<char*>(g_validator_target),
                                reinterpret_cast<char*>(g_validator_target) + kPatchLength);
        change_code_protection(g_validator_target, kPatchLength, PROT_READ | PROT_EXEC);
    }
    g_validator_installed = false;
}

bool install_platform() noexcept
{
    g_linux_validator = nullptr;
    dl_iterate_phdr(find_linux_callback, nullptr);
    if (g_linux_validator == nullptr) {
        return false;
    }
    if (!patch_validator(g_linux_validator)) {
        return false;
    }
    log_hook("samp03svr nickname validator",
             reinterpret_cast<std::uintptr_t>(g_linux_validator));
    return true;
}

#endif

}  // namespace
}  // namespace npatcher

/* SA-MP AMX plugin ABI. */
extern "C" {

#if defined(_WIN32)
unsigned int __stdcall Supports(void)
#else
NP_EXPORT unsigned int Supports(void)
#endif
{
    /* Same value as original NPatcher.dll: version 0x200 + AMX_NATIVES. */
    return npatcher::kSupportsVersion | npatcher::kSupportsAmxNatives;
}

#if defined(_WIN32)
int __stdcall Load(void** ppData)
#else
NP_EXPORT int Load(void** ppData)
#endif
{
    using namespace npatcher;
    if (g_loaded) {
        return 1;
    }
    if (ppData == nullptr) {
        return 0;
    }

    g_logprintf = reinterpret_cast<LogPrintfFn>(ppData[0]);
    if (!install_platform()) {
        log_message("[NPatcher] unsupported server build; nickname hook not installed.");
        return 0;
    }

    g_loaded = true;
    log_message("[NPatcher] nickname hook installed.");
    return 1;
}

#if defined(_WIN32)
void __stdcall Unload(void)
#else
NP_EXPORT void Unload(void)
#endif
{
    using namespace npatcher;
    if (!g_loaded) {
        return;
    }
    restore_platform();
    g_loaded = false;
}

#if defined(_WIN32)
int __stdcall AmxLoad(void* amx)
#else
NP_EXPORT int AmxLoad(void* amx)
#endif
{
    (void)amx;
    return 0;
}

#if defined(_WIN32)
int __stdcall AmxUnload(void* amx)
#else
NP_EXPORT int AmxUnload(void* amx)
#endif
{
    (void)amx;
    return 0;
}

}  // extern "C"
