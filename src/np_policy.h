#ifndef NP_POLICY_H
#define NP_POLICY_H

#include <cstdint>

/*
 * Byte table recovered from NPatcher.dll's replacement nickname validator
 * at RVA 0x10e0. Return 0 to accept and 1 to reject, matching the original
 * server function's calling convention.
 */
namespace npatcher::policy {

[[nodiscard]] constexpr bool is_allowed_byte(std::uint8_t c) noexcept
{
    return
        (c >= 0x28 && c <= 0x29) || /* ( )       */
        (c >= 0x2b && c <= 0x2e) || /* + , - .   */
        (c >= 0x30 && c <= 0x39) || /* 0-9       */
        (c >= 0x40 && c <= 0x5b) || /* @ A-Z [   */
        (c >= 0x5d && c <= 0x7b) || /* ] ^ _ ` a-z { */
        (c >= 0x7d && c <= 0x7e) || /* } ~       */
        c == 0x3b || c == 0x3d ||   /* ; =       */
        c >= 0x80;                   /* all high-bit bytes */
}

}  // namespace npatcher::policy

#endif
