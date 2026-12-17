#include "mdreloc/PatternScanner.h"

#include <algorithm>
#include <cstring>
#include <utility>

#include "mdreloc/IMemorySource.h"
#include "mdreloc/PeTypes.h"
#include "mdreloc/RelocationTypes.h"

namespace mdreloc
{
namespace
{

[[nodiscard]] bool IsCommonOpcodeOrPadding(std::uint8_t byte) noexcept
{
    return byte == 0x00u || byte == 0xCCu || byte == 0x90u || byte == 0xFFu ||
           byte == 0x8Bu || byte == 0x89u;
}

[[nodiscard]] std::size_t SelectAnchorIndex(const BytePattern& pattern) noexcept
{
    std::size_t fallbackIdx = 0;
    bool foundFallback = false;

    for (std::size_t i = 0; i < pattern.bytes.size(); ++i)
    {
        if (pattern.mask[i] == 0)
        {
            continue;
        }
        if (!foundFallback)
        {
            fallbackIdx = i;
            foundFallback = true;
        }
        if (!IsCommonOpcodeOrPadding(pattern.bytes[i]))
        {
            return i;
        }
    }
    return fallbackIdx;
}

[[nodiscard]] bool MatchAt(
    const std::uint8_t* data, const BytePattern& pattern, std::size_t anchorIdx
) noexcept
{
    const std::size_t len = pattern.bytes.size();
    for (std::size_t i = 0; i < len; ++i)
    {
        if (i == anchorIdx || pattern.mask[i] == 0)
        {
            continue;
        }
        if (data[i] != pattern.bytes[i])
        {
            return false;
        }
    }
    return true;
}

}  // namespace

ModuleCodeImage ModuleCodeImage::Capture(
    const IMemorySource& memory, const ParsedModuleInfo& module,
    bool executableOnly
)
{
    ModuleCodeImage image;
    image.moduleBase_ = module.baseAddress;
    image.moduleSize_ = module.size;
    if (module.baseAddress == 0)
    {
        return image;
    }

    for (const auto& sec : module.sections)
    {
        if (!sec.isReadable && !sec.isExecutable)
        {
            continue;
        }
        if (executableOnly && !sec.isExecutable)
        {
            continue;
        }

        const std::uint32_t span = std::max(sec.virtualSize, sec.rawSize);
        if (span == 0)
        {
            continue;
        }

        auto chunks = memory.ReadCommittedChunks(sec.startVa, span);
        for (auto& chunk : chunks)
        {
            image.slices_.push_back(
                ModuleMemorySlice{
                    .sectionName = sec.name,
                    .baseAddress = chunk.baseAddress,
                    .isExecutable = sec.isExecutable,
                    .bytes = std::move(chunk.bytes)
                }
            );
        }
    }

    std::sort(
        image.slices_.begin(), image.slices_.end(),
        [](const ModuleMemorySlice& a, const ModuleMemorySlice& b)
        { return a.baseAddress < b.baseAddress; }
    );

    if (image.slices_.size() > 1u)
    {
        std::vector<ModuleMemorySlice> merged;
        merged.reserve(image.slices_.size());
        for (auto& slice : image.slices_)
        {
            if (slice.bytes.empty())
            {
                continue;
            }
            if (!merged.empty())
            {
                ModuleMemorySlice& prev = merged.back();
                const std::uint64_t prevEnd =
                    static_cast<std::uint64_t>(prev.baseAddress) +
                    prev.bytes.size();
                if (prev.isExecutable == slice.isExecutable &&
                    prevEnd == slice.baseAddress)
                {
                    prev.bytes.insert(
                        prev.bytes.end(), slice.bytes.begin(), slice.bytes.end()
                    );
                    continue;
                }
            }
            merged.push_back(std::move(slice));
        }
        image.slices_ = std::move(merged);
    }

    return image;
}

bool ModuleCodeImage::Empty() const noexcept { return slices_.empty(); }

Address ModuleCodeImage::ModuleBase() const noexcept { return moduleBase_; }

std::uint32_t ModuleCodeImage::ModuleSize() const noexcept
{
    return moduleSize_;
}

const std::vector<ModuleMemorySlice>& ModuleCodeImage::Slices() const noexcept
{
    return slices_;
}

std::vector<std::byte> ModuleCodeImage::ReadBytes(
    Address va, std::size_t size
) const
{
    std::vector<std::byte> out;
    if (va == 0 || size == 0 || slices_.empty())
    {
        return out;
    }

    const std::uint64_t endVa64 = static_cast<std::uint64_t>(va) + size;
    Address cursor = va;

    for (const auto& slice : slices_)
    {
        const std::uint64_t sliceEnd64 =
            static_cast<std::uint64_t>(slice.baseAddress) +
            static_cast<std::uint64_t>(slice.bytes.size());
        if (sliceEnd64 <= cursor)
        {
            continue;
        }
        if (slice.baseAddress > cursor)
        {
            break;
        }

        const std::uint64_t takeEnd64 = std::min(sliceEnd64, endVa64);
        const std::size_t offset =
            static_cast<std::size_t>(cursor - slice.baseAddress);
        const std::size_t count = static_cast<std::size_t>(takeEnd64 - cursor);
        out.insert(
            out.end(),
            slice.bytes.begin() + static_cast<std::ptrdiff_t>(offset),
            slice.bytes.begin() + static_cast<std::ptrdiff_t>(offset + count)
        );

        if (takeEnd64 >= endVa64)
        {
            break;
        }
        cursor = static_cast<Address>(takeEnd64);
    }

    return out;
}

std::vector<Address> ModuleCodeImage::FindPattern(
    const BytePattern& pattern, std::size_t maxMatches, bool executableOnly
) const
{
    std::vector<Address> matches;
    if (!pattern.IsValid())
    {
        return matches;
    }

    for (const auto& slice : slices_)
    {
        if (executableOnly && !slice.isExecutable)
        {
            continue;
        }

        const std::size_t remaining =
            (maxMatches > 0) ? (maxMatches - matches.size()) : 0u;
        auto found = PatternScanner::ScanBuffer(
            slice.bytes, slice.baseAddress, pattern, remaining
        );
        matches.insert(matches.end(), found.begin(), found.end());
        if (maxMatches > 0 && matches.size() >= maxMatches)
        {
            matches.resize(maxMatches);
            break;
        }
    }
    return matches;
}

std::vector<Address> ModuleCodeImage::FindPatternInRange(
    const BytePattern& pattern, Address rangeStartVa, Address rangeEndVa,
    std::size_t maxMatches
) const
{
    std::vector<Address> matches;
    if (!pattern.IsValid() || rangeEndVa <= rangeStartVa)
    {
        return matches;
    }

    for (const auto& slice : slices_)
    {
        const std::uint64_t sliceEnd64 =
            static_cast<std::uint64_t>(slice.baseAddress) +
            static_cast<std::uint64_t>(slice.bytes.size());
        const Address overlapStart = std::max(slice.baseAddress, rangeStartVa);
        const std::uint64_t overlapEnd64 =
            std::min<std::uint64_t>(sliceEnd64, rangeEndVa);
        if (overlapEnd64 <= overlapStart)
        {
            continue;
        }

        const std::size_t offset =
            static_cast<std::size_t>(overlapStart - slice.baseAddress);
        const std::size_t len =
            static_cast<std::size_t>(overlapEnd64 - overlapStart);
        if (len < pattern.bytes.size())
        {
            continue;
        }

        const std::size_t remaining =
            (maxMatches > 0) ? (maxMatches - matches.size()) : 0u;
        auto found = PatternScanner::ScanBuffer(
            std::span<const std::byte>(slice.bytes).subspan(offset, len),
            overlapStart, pattern, remaining
        );
        matches.insert(matches.end(), found.begin(), found.end());
        if (maxMatches > 0 && matches.size() >= maxMatches)
        {
            matches.resize(maxMatches);
            break;
        }
    }
    return matches;
}

std::vector<Address> PatternScanner::ScanBuffer(
    std::span<const std::byte> buffer, Address bufferBaseVa,
    const BytePattern& pattern, std::size_t maxMatches
)
{
    std::vector<Address> matches;
    if (!pattern.IsValid() || buffer.size() < pattern.bytes.size())
    {
        return matches;
    }

    const std::size_t patLen = pattern.bytes.size();
    const std::size_t anchorIdx = SelectAnchorIndex(pattern);
    const std::uint8_t anchorByte = pattern.bytes[anchorIdx];

    const auto* raw = reinterpret_cast<const std::uint8_t*>(buffer.data());
    const std::size_t maxStart = buffer.size() - patLen;
    const std::uint8_t* cursor = raw + anchorIdx;
    const std::uint8_t* const searchEnd = raw + maxStart + anchorIdx + 1u;

    while (cursor < searchEnd)
    {
        const auto remainingBytes =
            static_cast<std::size_t>(searchEnd - cursor);
        const void* found = std::memchr(cursor, anchorByte, remainingBytes);
        if (!found)
        {
            break;
        }

        const auto* hitPtr = static_cast<const std::uint8_t*>(found);
        const std::size_t candidateStart =
            static_cast<std::size_t>(hitPtr - raw) - anchorIdx;
        if (MatchAt(raw + candidateStart, pattern, anchorIdx))
        {
            matches.push_back(
                bufferBaseVa + static_cast<Address>(candidateStart)
            );
            if (maxMatches > 0 && matches.size() >= maxMatches)
            {
                break;
            }
        }
        cursor = hitPtr + 1u;
    }

    return matches;
}

}  // namespace mdreloc