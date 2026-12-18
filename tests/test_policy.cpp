#include <cstdio>
#include <cstring>

#include "../src/np_policy.h"

namespace {

bool expected(unsigned char c)
{
    if (c == 0) return false;
    if (c >= 0x80) return true;
    if (c >= 0x30 && c <= 0x39) return true;
    if (c >= 0x41 && c <= 0x5a) return true;
    if (c >= 0x61 && c <= 0x7a) return true;
    return std::strchr("()+,-.;=@[]^_`{}~", c) != nullptr;
}

}  // namespace

int main()
{
    int failures = 0;

    for (int c = 0; c < 256; ++c) {
        const bool actual = npatcher::policy::is_allowed_byte(static_cast<unsigned char>(c));
        const bool wanted = expected(static_cast<unsigned char>(c));
        if (actual != wanted) {
            std::printf("mismatch at 0x%02x: got %d expected %d\n", c, actual, wanted);
            ++failures;
        }
    }
    if (npatcher::policy::is_allowed_byte('$')) {
        std::puts("dollar must be rejected by the original NPatcher table");
        ++failures;
    }
    if (failures != 0) {
        return 1;
    }
    std::puts("all 256 byte-class checks passed");
    return 0;
}
