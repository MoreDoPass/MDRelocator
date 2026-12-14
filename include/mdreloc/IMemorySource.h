#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "mdreloc/BaseTypes.h"

namespace mdreloc
{

struct MemoryChunk
{
    Address baseAddress{0};
    std::vector<std::byte> bytes;
};

class IMemorySource
{
   public:
    virtual ~IMemorySource() = default;

    [[nodiscard]] virtual std::vector<std::byte> ReadMemory(
        Address baseAddress, std::size_t size
    ) const = 0;
    [[nodiscard]] virtual std::vector<MemoryChunk> ReadCommittedChunks(
        Address startAddress, std::uint32_t span
    ) const = 0;
};

}  // namespace mdreloc