#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "mdreloc/BaseTypes.h"

namespace mdreloc
{

struct BytePattern;
class IMemorySource;
struct ParsedModuleInfo;

struct ModuleMemorySlice
{
    std::string sectionName;
    Address baseAddress{0};
    bool isExecutable{false};
    std::vector<std::byte> bytes;
};

class ModuleCodeImage
{
   public:
    [[nodiscard]] static ModuleCodeImage Capture(
        const IMemorySource& memory, const ParsedModuleInfo& module,
        bool executableOnly = false
    );

    [[nodiscard]] bool Empty() const noexcept;
    [[nodiscard]] Address ModuleBase() const noexcept;
    [[nodiscard]] std::uint32_t ModuleSize() const noexcept;
    [[nodiscard]] const std::vector<ModuleMemorySlice>& Slices() const noexcept;

    [[nodiscard]] std::vector<std::byte> ReadBytes(
        Address va, std::size_t size
    ) const;
    [[nodiscard]] std::vector<Address> FindPattern(
        const BytePattern& pattern, std::size_t maxMatches = 0,
        bool executableOnly = true
    ) const;
    [[nodiscard]] std::vector<Address> FindPatternInRange(
        const BytePattern& pattern, Address rangeStartVa, Address rangeEndVa,
        std::size_t maxMatches = 0
    ) const;

   private:
    Address moduleBase_{0};
    std::uint32_t moduleSize_{0};
    std::vector<ModuleMemorySlice> slices_;
};

class PatternScanner
{
   public:
    [[nodiscard]] static std::vector<Address> ScanBuffer(
        std::span<const std::byte> buffer, Address bufferBaseVa,
        const BytePattern& pattern, std::size_t maxMatches = 0
    );
};

}  // namespace mdreloc