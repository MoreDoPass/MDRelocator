#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace mdreloc
{

enum class Arch : std::uint8_t
{
    Unknown = 0,
    X86,
    X64
};

using Address = std::uint64_t;
using Rva = std::uint32_t;

[[nodiscard]] constexpr std::uint32_t PointerSize(Arch arch) noexcept
{
    switch (arch)
    {
        case Arch::X86:
            return 4u;
        case Arch::X64:
            return 8u;
        case Arch::Unknown:
            break;
    }
    return 0u;
}

[[nodiscard]] constexpr std::uint64_t AddressMask(Arch arch) noexcept
{
    switch (arch)
    {
        case Arch::X86:
            return 0xFFFFFFFFull;
        case Arch::X64:
            return 0xFFFFFFFFFFFFFFFFull;
        case Arch::Unknown:
            break;
    }
    return 0ull;
}

[[nodiscard]] constexpr Address MaxUserAddress(Arch arch) noexcept
{
    switch (arch)
    {
        case Arch::X86:
            return 0xFFFFFFFFull;
        case Arch::X64:
            return 0x00007FFFFFFFFFFFull;
        case Arch::Unknown:
            break;
    }
    return 0ull;
}

[[nodiscard]] constexpr std::size_t AddressHexDigits(Arch arch) noexcept
{
    return (arch == Arch::X64) ? 16u : 8u;
}

[[nodiscard]] constexpr const char* ArchName(Arch arch) noexcept
{
    switch (arch)
    {
        case Arch::X86:
            return "x86";
        case Arch::X64:
            return "x64";
        case Arch::Unknown:
            break;
    }
    return "unknown";
}

[[nodiscard]] constexpr bool IsRetMnemonic(std::string_view mnemonic) noexcept
{
    if (mnemonic.starts_with("repz "))
    {
        mnemonic.remove_prefix(5);
    }
    else if (mnemonic.starts_with("rep "))
    {
        mnemonic.remove_prefix(4);
    }
    return mnemonic == "ret" || mnemonic == "retn" || mnemonic == "retf" ||
           mnemonic == "iret" || mnemonic == "iretd" || mnemonic == "iretq";
}

}  // namespace mdreloc