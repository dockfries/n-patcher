/*
 * Test-only SA-MP plugin for the QEMU Linux verification environment.
 * It is loaded before and after NPatcher.so and directly calls the official
 * 0.3.7-R2-2-1 validator at 0x080d5b30, printing its return values.
 * Not part of the release artifact.
 */
#include <stddef.h>

typedef void (*logprintf_t)(const char *, ...);

#define EXPORT __attribute__((visibility("default")))

EXPORT unsigned int Supports(void)
{
    return 0x10200u;
}

EXPORT int Load(void **ppData)
{
    logprintf_t log = (logprintf_t)ppData[0];
    /* volatile: do not let the PIC linker add this .so's load bias to the
     * absolute address of the non-PIE samp03svr validator. */
    int (*volatile validate)(const char *) = (int (*)(const char *))0x080d5b30u;
    const char cyrillic_cp1251[] = "\xc8\xe3\xf0\xee\xea";
    const char high_byte[] = "\x80" "abc";

    log("[NPProbe] Alice=%d plus=%d dollar=%d space=%d cp1251=%d high=%d semicolon=%d backslash=%d",
        validate("Alice"), validate("Alice+"), validate("Alice$"), validate("Alice "),
        validate(cyrillic_cp1251), validate(high_byte), validate("abc;def"),
        validate("abc\\def"));
    return 1;
}

EXPORT void Unload(void)
{
}

EXPORT int AmxLoad(void *amx)
{
    (void)amx;
    return 0;
}

EXPORT int AmxUnload(void *amx)
{
    (void)amx;
    return 0;
}
