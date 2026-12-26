#include "mdreloc/PeParser.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "mdreloc/IMemorySource.h"

namespace mdreloc
{
namespace
{

constexpr std::uint32_t kMaxPeHeaderOffset = 0x10000u;
constexpr std::uint32_t kHeaderProbeSize = 0x1000u;
constexpr std::uint16_t kMaxSectionCount = 96u;
constexpr std::uint32_t kMaxExportCount = 65536u;
constexpr std::uint32_t kMaxImportDescriptors = 512u;
constexpr std::uint32_t kMaxThunksPerDll = 16384u;
constexpr std::size_t kThunkBatchCount = 256u;
constexpr std::size_t kMaxSymbolNameLen = 256u;
constexpr std::size_t kMaxRuntimeFunctions = 262144u;
constexpr std::uint32_t kMaxUnwindChainHops = 16u;
constexpr std::uint8_t kUnwFlagChainInfo = 0x04u;

struct PeRuntimeFunctionRaw
{
    std::uint32_t beginAddress{0};
    std::uint32_t endAddress{0};
    std::uint32_t unwindData{0};
};
static_assert(sizeof(PeRuntimeFunctionRaw) == 12u);

template <typename T>
[[nodiscard]] bool ReadMemoryStructDirect(
    const IMemorySource& memory, Address va, T& out
)
{
    const auto buf = memory.ReadMemory(va, sizeof(T));
    if (buf.size() < sizeof(T))
    {
        return false;
    }
    std::memcpy(&out, buf.data(), sizeof(T));
    return true;
}

class MemoryPeReader
{
   public:
    static constexpr std::uint32_t kChunkSize = 0x8000u;

    MemoryPeReader(
        const IMemorySource& memory, Address baseAddress,
        std::uint32_t sizeOfImage
    ) noexcept
        : memory_(memory)
        , baseAddress_(baseAddress)
        , sizeOfImage_(sizeOfImage)
    {
    }

    [[nodiscard]] Address BaseAddress() const noexcept { return baseAddress_; }

    [[nodiscard]] std::uint32_t SizeOfImage() const noexcept
    {
        return sizeOfImage_;
    }

    [[nodiscard]] bool ReadBytes(
        Rva rva, std::size_t byteCount, std::vector<std::byte>& outScratch,
        std::span<const std::byte>& outView
    )
    {
        outView = {};
        if (byteCount == 0 || rva >= sizeOfImage_ ||
            byteCount > static_cast<std::size_t>(sizeOfImage_ - rva))
        {
            return false;
        }

        const std::uint32_t chunkIdx = rva / kChunkSize;
        const std::uint32_t chunkStart = chunkIdx * kChunkSize;
        const std::size_t offset = static_cast<std::size_t>(rva - chunkStart);

        const auto& chunk = GetOrLoadChunk(chunkIdx);
        if (offset <= chunk.size() && chunk.size() - offset >= byteCount)
        {
            outView =
                std::span<const std::byte>(chunk).subspan(offset, byteCount);
            return true;
        }

        outScratch = memory_.ReadMemory(baseAddress_ + rva, byteCount);
        if (outScratch.size() < byteCount)
        {
            return false;
        }
        outView = outScratch;
        return true;
    }

    template <typename T>
    [[nodiscard]] bool ReadStruct(Rva rva, T& out)
    {
        std::vector<std::byte> scratch;
        std::span<const std::byte> view;
        if (!ReadBytes(rva, sizeof(T), scratch, view))
        {
            return false;
        }
        std::memcpy(&out, view.data(), sizeof(T));
        return true;
    }

    [[nodiscard]] std::string ReadAscii(Rva rva)
    {
        if (rva == 0 || rva >= sizeOfImage_)
        {
            return {};
        }

        const std::size_t maxReadable = std::min<std::size_t>(
            kMaxSymbolNameLen, static_cast<std::size_t>(sizeOfImage_ - rva)
        );
        if (maxReadable == 0)
        {
            return {};
        }

        const std::uint32_t chunkIdx = rva / kChunkSize;
        const std::uint32_t chunkStart = chunkIdx * kChunkSize;
        const std::size_t offset = static_cast<std::size_t>(rva - chunkStart);
        const auto& chunk = GetOrLoadChunk(chunkIdx);

        if (offset < chunk.size())
        {
            const std::size_t avail =
                std::min(maxReadable, chunk.size() - offset);
            const auto* raw =
                reinterpret_cast<const char*>(chunk.data() + offset);
            if (const void* nul = std::memchr(raw, '\0', avail))
            {
                return std::string(raw, static_cast<const char*>(nul));
            }
            if (avail == maxReadable)
            {
                return std::string(raw, avail);
            }
        }

        const auto buf = memory_.ReadMemory(baseAddress_ + rva, maxReadable);
        if (buf.empty())
        {
            return {};
        }
        const auto* raw = reinterpret_cast<const char*>(buf.data());
        const void* nul = std::memchr(raw, '\0', buf.size());
        const std::size_t len =
            nul ? static_cast<std::size_t>(static_cast<const char*>(nul) - raw)
                : buf.size();
        return std::string(raw, len);
    }

    [[nodiscard]] bool ReadHintAndName(
        Rva rva, std::uint16_t& outHint, std::string& outName
    )
    {
        outHint = 0;
        outName.clear();
        if (rva == 0 || rva >= sizeOfImage_)
        {
            return false;
        }

        const std::size_t maxBytes = std::min<std::size_t>(
            sizeof(std::uint16_t) + kMaxSymbolNameLen,
            static_cast<std::size_t>(sizeOfImage_ - rva)
        );
        if (maxBytes <= sizeof(std::uint16_t))
        {
            return false;
        }

        const std::uint32_t chunkIdx = rva / kChunkSize;
        const std::uint32_t chunkStart = chunkIdx * kChunkSize;
        const std::size_t offset = static_cast<std::size_t>(rva - chunkStart);
        const auto& chunk = GetOrLoadChunk(chunkIdx);

        if (offset + sizeof(std::uint16_t) < chunk.size())
        {
            const std::size_t avail = std::min(maxBytes, chunk.size() - offset);
            const std::size_t nameAvail = avail - sizeof(std::uint16_t);
            const auto* raw = reinterpret_cast<const char*>(
                chunk.data() + offset + sizeof(std::uint16_t)
            );
            const void* nul = std::memchr(raw, '\0', nameAvail);
            if (nul != nullptr || avail == maxBytes)
            {
                std::memcpy(&outHint, chunk.data() + offset, sizeof(outHint));
                const std::size_t len =
                    nul ? static_cast<std::size_t>(
                              static_cast<const char*>(nul) - raw
                          )
                        : nameAvail;
                outName.assign(raw, len);
                return !outName.empty();
            }
        }

        const auto buf = memory_.ReadMemory(baseAddress_ + rva, maxBytes);
        if (buf.size() <= sizeof(std::uint16_t))
        {
            return false;
        }

        std::memcpy(&outHint, buf.data(), sizeof(outHint));
        const auto* raw =
            reinterpret_cast<const char*>(buf.data() + sizeof(std::uint16_t));
        const std::size_t nameAvail = buf.size() - sizeof(std::uint16_t);
        const void* nul = std::memchr(raw, '\0', nameAvail);
        const std::size_t len =
            nul ? static_cast<std::size_t>(static_cast<const char*>(nul) - raw)
                : nameAvail;
        outName.assign(raw, len);
        return !outName.empty();
    }

   private:
    [[nodiscard]] const std::vector<std::byte>& GetOrLoadChunk(
        std::uint32_t chunkIdx
    )
    {
        if (const auto it = chunks_.find(chunkIdx); it != chunks_.end())
        {
            return it->second;
        }

        const Rva chunkStart = chunkIdx * kChunkSize;
        const std::size_t toRead =
            (chunkStart < sizeOfImage_)
                ? std::min<std::size_t>(kChunkSize, sizeOfImage_ - chunkStart)
                : 0u;
        std::vector<std::byte> buf;
        if (toRead > 0)
        {
            buf = memory_.ReadMemory(baseAddress_ + chunkStart, toRead);
        }
        auto [inserted, ok] = chunks_.emplace(chunkIdx, std::move(buf));
        (void)ok;
        return inserted->second;
    }

    const IMemorySource& memory_;
    Address baseAddress_{0};
    std::uint32_t sizeOfImage_{0};
    std::unordered_map<std::uint32_t, std::vector<std::byte>> chunks_;
};

struct ParsedNtHeaders
{
    Arch arch{Arch::Unknown};
    std::uint32_t timeDateStamp{0};
    std::uint32_t sizeOfImage{0};
    std::uint32_t checkSum{0};
    Rva addressOfEntryPoint{0};
    std::uint16_t numberOfSections{0};
    std::uint16_t sizeOfOptionalHeader{0};
    std::uint32_t optionalHeaderOffset{0};
    Address preferredImageBase{0};
    std::uint32_t dirCount{0};
    IMAGE_DATA_DIRECTORY dataDirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};
};

struct PeNtPrefix
{
    DWORD signature{0};
    IMAGE_FILE_HEADER fileHeader{};
    WORD magic{0};
};

template <typename NtHeadersT>
void FillParsedNtHeaders(
    const NtHeadersT& src, Arch arch, std::uint32_t optHeaderOffset,
    ParsedNtHeaders& out
) noexcept
{
    out.arch = arch;
    out.timeDateStamp = src.FileHeader.TimeDateStamp;
    out.sizeOfImage = src.OptionalHeader.SizeOfImage;
    out.checkSum = src.OptionalHeader.CheckSum;
    out.addressOfEntryPoint = src.OptionalHeader.AddressOfEntryPoint;
    out.numberOfSections = src.FileHeader.NumberOfSections;
    out.sizeOfOptionalHeader = src.FileHeader.SizeOfOptionalHeader;
    out.optionalHeaderOffset = optHeaderOffset;
    out.preferredImageBase = static_cast<Address>(src.OptionalHeader.ImageBase);
    out.dirCount = std::min<std::uint32_t>(
        src.OptionalHeader.NumberOfRvaAndSizes,
        static_cast<std::uint32_t>(IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
    );
    for (std::uint32_t i = 0; i < out.dirCount; ++i)
    {
        out.dataDirs[i] = src.OptionalHeader.DataDirectory[i];
    }
}

template <typename T>
[[nodiscard]] bool ReadHeaderObject(
    const IMemorySource& memory, Address baseAddress,
    std::span<const std::byte> headerBuf, Rva offset, T& out
)
{
    if (offset <= headerBuf.size() && headerBuf.size() - offset >= sizeof(T))
    {
        std::memcpy(&out, headerBuf.data() + offset, sizeof(T));
        return true;
    }
    return ReadMemoryStructDirect(memory, baseAddress + offset, out);
}

[[nodiscard]] bool ReadPeNtHeaders(
    const IMemorySource& memory, Address baseAddress,
    std::vector<std::byte>& outHeaderBuf, Rva& outNtOffset,
    ParsedNtHeaders& outNt
)
{
    outHeaderBuf = memory.ReadMemory(baseAddress, kHeaderProbeSize);

    IMAGE_DOS_HEADER dos{};
    if (!ReadHeaderObject(memory, baseAddress, outHeaderBuf, 0u, dos))
    {
        return false;
    }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<std::uint32_t>(dos.e_lfanew) > kMaxPeHeaderOffset)
    {
        return false;
    }

    outNtOffset = static_cast<Rva>(dos.e_lfanew);
    PeNtPrefix prefix{};
    if (!ReadHeaderObject(
            memory, baseAddress, outHeaderBuf, outNtOffset, prefix
        ) ||
        prefix.signature != IMAGE_NT_SIGNATURE)
    {
        return false;
    }

    if (prefix.magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        IMAGE_NT_HEADERS32 nt32{};
        if (!ReadHeaderObject(
                memory, baseAddress, outHeaderBuf, outNtOffset, nt32
            ))
        {
            return false;
        }
        FillParsedNtHeaders(
            nt32, Arch::X86,
            static_cast<std::uint32_t>(
                offsetof(IMAGE_NT_HEADERS32, OptionalHeader)
            ),
            outNt
        );
        return outNt.sizeOfImage != 0;
    }
    if (prefix.magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        IMAGE_NT_HEADERS64 nt64{};
        if (!ReadHeaderObject(
                memory, baseAddress, outHeaderBuf, outNtOffset, nt64
            ))
        {
            return false;
        }
        FillParsedNtHeaders(
            nt64, Arch::X64,
            static_cast<std::uint32_t>(
                offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
            ),
            outNt
        );
        return outNt.sizeOfImage != 0;
    }

    return false;
}

void ParseSections(
    const IMemorySource& memory, Address baseAddress,
    std::span<const std::byte> headerBuf, Rva secTableRva,
    std::uint16_t numSections, std::vector<PeSectionInfo>& outSections
)
{
    const std::uint16_t count = std::min(numSections, kMaxSectionCount);
    if (count == 0)
    {
        return;
    }

    const std::size_t bytesNeeded =
        static_cast<std::size_t>(count) * sizeof(IMAGE_SECTION_HEADER);
    std::vector<std::byte> fallbackBuf;
    std::span<const std::byte> rawSpan;

    if (secTableRva <= headerBuf.size() &&
        headerBuf.size() - secTableRva >= bytesNeeded)
    {
        rawSpan = headerBuf.subspan(secTableRva, bytesNeeded);
    }
    else
    {
        fallbackBuf = memory.ReadMemory(baseAddress + secTableRva, bytesNeeded);
        rawSpan = fallbackBuf;
    }

    const std::size_t actualCount =
        rawSpan.size() / sizeof(IMAGE_SECTION_HEADER);
    outSections.reserve(actualCount);

    for (std::size_t i = 0; i < actualCount; ++i)
    {
        IMAGE_SECTION_HEADER hdr{};
        std::memcpy(
            &hdr, rawSpan.data() + i * sizeof(IMAGE_SECTION_HEADER), sizeof(hdr)
        );

        const auto* rawName = reinterpret_cast<const char*>(hdr.Name);
        const void* nul = std::memchr(rawName, '\0', IMAGE_SIZEOF_SHORT_NAME);
        const std::size_t nameLen =
            nul ? static_cast<std::size_t>(
                      static_cast<const char*>(nul) - rawName
                  )
                : IMAGE_SIZEOF_SHORT_NAME;

        const std::uint32_t chars = hdr.Characteristics;
        const bool isExec = (chars & IMAGE_SCN_MEM_EXECUTE) != 0;
        const bool isCode = isExec || ((chars & IMAGE_SCN_CNT_CODE) != 0);
        const std::uint32_t vSize = (hdr.Misc.VirtualSize != 0)
                                        ? hdr.Misc.VirtualSize
                                        : hdr.SizeOfRawData;

        outSections.push_back(
            PeSectionInfo{
                .name = std::string(rawName, nameLen),
                .startRva = hdr.VirtualAddress,
                .startVa = baseAddress + hdr.VirtualAddress,
                .virtualSize = vSize,
                .rawSize = hdr.SizeOfRawData,
                .characteristics = chars,
                .isCode = isCode,
                .isExecutable = isExec,
                .isReadable = (chars & IMAGE_SCN_MEM_READ) != 0,
                .isWritable = (chars & IMAGE_SCN_MEM_WRITE) != 0
            }
        );
    }
}

void ParseExports(
    MemoryPeReader& reader, const IMAGE_DATA_DIRECTORY& dir,
    ParsedModuleInfo& outMod
)
{
    const Address baseAddress = reader.BaseAddress();
    const std::uint32_t sizeOfImage = reader.SizeOfImage();
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
        dir.VirtualAddress >= sizeOfImage)
    {
        return;
    }

    IMAGE_EXPORT_DIRECTORY expDir{};
    if (!reader.ReadStruct(dir.VirtualAddress, expDir))
    {
        return;
    }

    if (expDir.Name != 0)
    {
        outMod.internalPeName = reader.ReadAscii(expDir.Name);
        if ((outMod.name.empty() || outMod.name == "<unknown.dll>") &&
            !outMod.internalPeName.empty())
        {
            outMod.name = outMod.internalPeName;
        }
    }

    const std::uint32_t numFuncs =
        std::min<std::uint32_t>(expDir.NumberOfFunctions, kMaxExportCount);
    if (numFuncs == 0 || expDir.AddressOfFunctions == 0 ||
        expDir.AddressOfFunctions >= sizeOfImage)
    {
        return;
    }

    std::vector<std::byte> funcsScratch;
    std::span<const std::byte> funcsView;
    if (!reader.ReadBytes(
            expDir.AddressOfFunctions,
            static_cast<std::size_t>(numFuncs) * sizeof(std::uint32_t),
            funcsScratch, funcsView
        ))
    {
        return;
    }

    std::vector<std::string> namesByFuncIndex(numFuncs);
    const std::uint32_t numNames =
        std::min<std::uint32_t>(expDir.NumberOfNames, kMaxExportCount);
    if (numNames > 0 && expDir.AddressOfNames != 0 &&
        expDir.AddressOfNameOrdinals != 0)
    {
        std::vector<std::byte> namesScratch;
        std::span<const std::byte> namesView;
        std::vector<std::byte> ordsScratch;
        std::span<const std::byte> ordsView;

        const bool gotNames = reader.ReadBytes(
            expDir.AddressOfNames,
            static_cast<std::size_t>(numNames) * sizeof(std::uint32_t),
            namesScratch, namesView
        );
        const bool gotOrds = reader.ReadBytes(
            expDir.AddressOfNameOrdinals,
            static_cast<std::size_t>(numNames) * sizeof(std::uint16_t),
            ordsScratch, ordsView
        );

        if (gotNames && gotOrds)
        {
            for (std::uint32_t i = 0; i < numNames; ++i)
            {
                std::uint32_t nameRva = 0;
                std::uint16_t ordIdx = 0;
                std::memcpy(
                    &nameRva, namesView.data() + i * sizeof(std::uint32_t),
                    sizeof(nameRva)
                );
                std::memcpy(
                    &ordIdx, ordsView.data() + i * sizeof(std::uint16_t),
                    sizeof(ordIdx)
                );
                if (ordIdx >= numFuncs || !namesByFuncIndex[ordIdx].empty())
                {
                    continue;
                }
                namesByFuncIndex[ordIdx] = reader.ReadAscii(nameRva);
            }
        }
    }

    const std::uint64_t expEndRva =
        static_cast<std::uint64_t>(dir.VirtualAddress) + dir.Size;
    outMod.exports.reserve(numFuncs);

    for (std::uint32_t idx = 0; idx < numFuncs; ++idx)
    {
        std::uint32_t funcRva = 0;
        std::memcpy(
            &funcRva, funcsView.data() + idx * sizeof(std::uint32_t),
            sizeof(funcRva)
        );
        if (funcRva == 0)
        {
            continue;
        }

        const auto ordinal = static_cast<std::uint16_t>(expDir.Base + idx);
        const bool hasName = !namesByFuncIndex[idx].empty();
        const bool isForwarded =
            (funcRva >= dir.VirtualAddress &&
             static_cast<std::uint64_t>(funcRva) < expEndRva);

        std::string forwarder;
        if (isForwarded)
        {
            forwarder = reader.ReadAscii(funcRva);
        }

        outMod.exports.push_back(
            PeExportEntry{
                .name = hasName ? std::move(namesByFuncIndex[idx])
                                : std::format("#{}", ordinal),
                .forwarderName = std::move(forwarder),
                .ordinal = ordinal,
                .rva = funcRva,
                .va = isForwarded ? 0u : (baseAddress + funcRva),
                .hasName = hasName,
                .isForwarded = isForwarded
            }
        );
    }
}

[[nodiscard]] Rva ResolvePrimaryRuntimeFunctionBegin(
    MemoryPeReader& reader, const PeRuntimeFunctionRaw& entry
)
{
    const std::uint32_t sizeOfImage = reader.SizeOfImage();
    Rva primaryBegin = entry.beginAddress;
    std::uint32_t unwindRva = entry.unwindData;

    for (std::uint32_t hop = 0; hop < kMaxUnwindChainHops; ++hop)
    {
        // На Windows x64 установленный младший бит UnwindData указывает на
        // косвенный RUNTIME_FUNCTION.
        std::uint32_t indirectHops = 0;
        while ((unwindRva & 1u) != 0u && indirectHops < kMaxUnwindChainHops)
        {
            const Rva targetRfRva = unwindRva & ~1u;
            PeRuntimeFunctionRaw indirect{};
            if (targetRfRva == 0 || !reader.ReadStruct(targetRfRva, indirect) ||
                indirect.beginAddress == 0 ||
                indirect.endAddress <= indirect.beginAddress ||
                indirect.endAddress > sizeOfImage)
            {
                return primaryBegin;
            }
            primaryBegin = indirect.beginAddress;
            unwindRva = indirect.unwindData;
            ++indirectHops;
        }
        if ((unwindRva & 1u) != 0u || unwindRva == 0 ||
            unwindRva >= sizeOfImage || sizeOfImage - unwindRva < 4u)
        {
            break;
        }

        std::array<std::uint8_t, 4> header{};
        if (!reader.ReadStruct(unwindRva, header))
        {
            break;
        }

        const std::uint8_t version = header[0] & 0x07u;
        const auto flags = static_cast<std::uint8_t>((header[0] >> 3) & 0x1Fu);
        if ((version != 1u && version != 2u) ||
            (flags & kUnwFlagChainInfo) == 0u)
        {
            break;
        }

        const std::uint32_t countOfCodes = header[2];
        const std::uint32_t alignedCodesBytes =
            ((countOfCodes + 1u) & ~1u) * 2u;
        const std::uint64_t chainRfRva64 =
            static_cast<std::uint64_t>(unwindRva) + 4u + alignedCodesBytes;
        if (chainRfRva64 + sizeof(PeRuntimeFunctionRaw) > sizeOfImage)
        {
            break;
        }

        PeRuntimeFunctionRaw chained{};
        if (!reader.ReadStruct(static_cast<Rva>(chainRfRva64), chained) ||
            chained.beginAddress == 0 ||
            chained.endAddress <= chained.beginAddress ||
            chained.endAddress > sizeOfImage ||
            chained.beginAddress == primaryBegin ||
            chained.beginAddress == entry.beginAddress)
        {
            break;
        }

        primaryBegin = chained.beginAddress;
        unwindRva = chained.unwindData;
    }

    return primaryBegin;
}

void ParseRuntimeFunctions(
    MemoryPeReader& reader, const IMAGE_DATA_DIRECTORY& dir,
    ParsedModuleInfo& outMod
)
{
    const std::uint32_t sizeOfImage = reader.SizeOfImage();
    if (outMod.arch != Arch::X64 || dir.VirtualAddress == 0 ||
        dir.Size < sizeof(PeRuntimeFunctionRaw) ||
        dir.VirtualAddress >= sizeOfImage)
    {
        return;
    }

    const std::size_t maxAvail =
        static_cast<std::size_t>(sizeOfImage - dir.VirtualAddress);
    const std::size_t clampedBytes = std::min<std::size_t>(dir.Size, maxAvail);
    const std::size_t count = std::min<std::size_t>(
        clampedBytes / sizeof(PeRuntimeFunctionRaw), kMaxRuntimeFunctions
    );
    if (count == 0)
    {
        return;
    }

    std::vector<std::byte> scratch;
    std::span<const std::byte> view;
    if (!reader.ReadBytes(
            dir.VirtualAddress, count * sizeof(PeRuntimeFunctionRaw), scratch,
            view
        ))
    {
        return;
    }

    const std::size_t actualCount = view.size() / sizeof(PeRuntimeFunctionRaw);
    outMod.runtimeFunctions.reserve(actualCount);

    for (std::size_t i = 0; i < actualCount; ++i)
    {
        PeRuntimeFunctionRaw raw{};
        std::memcpy(
            &raw, view.data() + i * sizeof(PeRuntimeFunctionRaw), sizeof(raw)
        );
        if (raw.beginAddress == 0 || raw.endAddress <= raw.beginAddress ||
            raw.endAddress > sizeOfImage)
        {
            continue;
        }

        const Rva primaryBegin =
            outMod.isSystem ? raw.beginAddress
                            : ResolvePrimaryRuntimeFunctionBegin(reader, raw);
        outMod.runtimeFunctions.push_back(
            PeRuntimeFunction{
                .beginRva = raw.beginAddress,
                .endRva = raw.endAddress,
                .primaryBeginRva = primaryBegin,
                .isChained = (primaryBegin != raw.beginAddress)
            }
        );
    }

    std::sort(
        outMod.runtimeFunctions.begin(), outMod.runtimeFunctions.end(),
        [](const PeRuntimeFunction& a, const PeRuntimeFunction& b) noexcept
        {
            if (a.beginRva != b.beginRva)
            {
                return a.beginRva < b.beginRva;
            }
            return a.endRva > b.endRva;
        }
    );

    std::size_t writeIdx = 0;
    for (std::size_t readIdx = 0; readIdx < outMod.runtimeFunctions.size();
         ++readIdx)
    {
        if (writeIdx > 0 && outMod.runtimeFunctions[writeIdx - 1u].beginRva ==
                                outMod.runtimeFunctions[readIdx].beginRva)
        {
            continue;
        }
        if (writeIdx != readIdx)
        {
            outMod.runtimeFunctions[writeIdx] =
                outMod.runtimeFunctions[readIdx];
        }
        ++writeIdx;
    }
    outMod.runtimeFunctions.resize(writeIdx);
}

template <typename ThunkT, std::uint64_t OrdinalFlag>
void ParseThunkChainImpl(
    MemoryPeReader& reader, const std::string& dllName, Rva iatRva, Rva intRva,
    bool isDelayLoad, std::vector<PeImportEntry>& outImports
)
{
    const Address baseAddress = reader.BaseAddress();
    const std::uint32_t sizeOfImage = reader.SizeOfImage();
    if (iatRva == 0 || iatRva >= sizeOfImage)
    {
        return;
    }

    const bool hasInt = (intRva != 0 && intRva < sizeOfImage);
    std::uint32_t index = 0;
    std::vector<std::byte> iatScratch;
    std::vector<std::byte> intScratch;

    while (index < kMaxThunksPerDll)
    {
        const std::size_t slotOffset =
            static_cast<std::size_t>(index) * sizeof(ThunkT);
        if (slotOffset >= static_cast<std::size_t>(sizeOfImage - iatRva))
        {
            break;
        }
        const Rva curIatRva = iatRva + static_cast<Rva>(slotOffset);

        const std::size_t iatAvailSlots =
            static_cast<std::size_t>(sizeOfImage - curIatRva) / sizeof(ThunkT);
        const std::size_t batchCount =
            std::min(kThunkBatchCount, iatAvailSlots);
        if (batchCount == 0)
        {
            break;
        }

        std::span<const std::byte> iatView;
        if (!reader.ReadBytes(
                curIatRva, batchCount * sizeof(ThunkT), iatScratch, iatView
            ))
        {
            break;
        }
        const std::size_t readIatCount = iatView.size() / sizeof(ThunkT);
        if (readIatCount == 0)
        {
            break;
        }

        std::span<const std::byte> intView;
        std::size_t readIntCount = 0;
        if (hasInt &&
            slotOffset < static_cast<std::size_t>(sizeOfImage - intRva))
        {
            const Rva curIntRva = intRva + static_cast<Rva>(slotOffset);
            const std::size_t intAvail =
                static_cast<std::size_t>(sizeOfImage - curIntRva) /
                sizeof(ThunkT);
            const std::size_t intReadCount = std::min(readIatCount, intAvail);
            if (intReadCount > 0 &&
                reader.ReadBytes(
                    curIntRva, intReadCount * sizeof(ThunkT), intScratch,
                    intView
                ))
            {
                readIntCount = intView.size() / sizeof(ThunkT);
            }
        }

        bool reachedTerminator = false;
        for (std::size_t i = 0; i < readIatCount; ++i)
        {
            ThunkT iatThunk{};
            std::memcpy(
                &iatThunk, iatView.data() + i * sizeof(ThunkT), sizeof(iatThunk)
            );

            ThunkT intThunk{};
            const bool haveIntItem = (i < readIntCount);
            if (haveIntItem)
            {
                std::memcpy(
                    &intThunk, intView.data() + i * sizeof(ThunkT),
                    sizeof(intThunk)
                );
            }

            if (iatThunk.u1.Function == 0 &&
                (!haveIntItem || intThunk.u1.AddressOfData == 0))
            {
                reachedTerminator = true;
                break;
            }
            if (hasInt && haveIntItem && intThunk.u1.AddressOfData == 0)
            {
                reachedTerminator = true;
                break;
            }

            const Rva slotRva =
                curIatRva + static_cast<Rva>(i * sizeof(ThunkT));
            PeImportEntry entry;
            entry.dllName = dllName;
            entry.iatRva = slotRva;
            entry.iatVa = baseAddress + slotRva;
            entry.targetVa = static_cast<Address>(iatThunk.u1.Function);
            entry.isDelayLoad = isDelayLoad;

            if (haveIntItem && intThunk.u1.AddressOfData != 0)
            {
                if ((static_cast<std::uint64_t>(intThunk.u1.Ordinal) &
                     OrdinalFlag) != 0ull)
                {
                    entry.byOrdinal = true;
                    entry.ordinal = static_cast<std::uint16_t>(
                        intThunk.u1.Ordinal & 0xFFFFu
                    );
                    entry.functionName = std::format("#{}", entry.ordinal);
                }
                else
                {
                    (void)reader.ReadHintAndName(
                        static_cast<Rva>(intThunk.u1.AddressOfData), entry.hint,
                        entry.functionName
                    );
                }
            }

            outImports.push_back(std::move(entry));
        }

        if (reachedTerminator || readIatCount < batchCount)
        {
            break;
        }
        index += static_cast<std::uint32_t>(readIatCount);
    }
}

void ParseThunkChain(
    MemoryPeReader& reader, Arch arch, const std::string& dllName, Rva iatRva,
    Rva intRva, bool isDelayLoad, std::vector<PeImportEntry>& outImports
)
{
    if (arch == Arch::X64)
    {
        ParseThunkChainImpl<IMAGE_THUNK_DATA64, IMAGE_ORDINAL_FLAG64>(
            reader, dllName, iatRva, intRva, isDelayLoad, outImports
        );
    }
    else
    {
        ParseThunkChainImpl<IMAGE_THUNK_DATA32, IMAGE_ORDINAL_FLAG32>(
            reader, dllName, iatRva, intRva, isDelayLoad, outImports
        );
    }
}

void ParseImports(
    MemoryPeReader& reader, Arch arch, const IMAGE_DATA_DIRECTORY& dir,
    std::vector<PeImportEntry>& outImports
)
{
    const std::uint32_t sizeOfImage = reader.SizeOfImage();
    if (dir.VirtualAddress == 0 || dir.VirtualAddress >= sizeOfImage)
    {
        return;
    }

    for (std::uint32_t idx = 0; idx < kMaxImportDescriptors; ++idx)
    {
        const Rva descRva =
            dir.VirtualAddress +
            idx * static_cast<Rva>(sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (descRva >= sizeOfImage)
        {
            break;
        }

        IMAGE_IMPORT_DESCRIPTOR desc{};
        if (!reader.ReadStruct(descRva, desc))
        {
            break;
        }
        if (desc.Name == 0 && desc.FirstThunk == 0 &&
            desc.OriginalFirstThunk == 0)
        {
            break;
        }

        std::string dllName = reader.ReadAscii(desc.Name);
        if (dllName.empty())
        {
            dllName = "<unknown.dll>";
        }

        ParseThunkChain(
            reader, arch, dllName, desc.FirstThunk, desc.OriginalFirstThunk,
            false, outImports
        );
    }
}

[[nodiscard]] Rva NormalizeDelayFieldToRva(
    std::uint32_t rawValue, bool rvaBased, Address baseAddress,
    Address preferredBase, std::uint32_t sizeOfImage
) noexcept
{
    if (rawValue == 0)
    {
        return 0u;
    }
    if (rvaBased)
    {
        return (rawValue < sizeOfImage) ? rawValue : 0u;
    }
    const auto raw64 = static_cast<Address>(rawValue);
    if (raw64 >= baseAddress && (raw64 - baseAddress) < sizeOfImage)
    {
        return static_cast<Rva>(raw64 - baseAddress);
    }
    if (raw64 >= preferredBase && (raw64 - preferredBase) < sizeOfImage)
    {
        return static_cast<Rva>(raw64 - preferredBase);
    }
    return 0u;
}

void ParseDelayImports(
    MemoryPeReader& reader, Arch arch, Address preferredBase,
    const IMAGE_DATA_DIRECTORY& dir, std::vector<PeImportEntry>& outImports
)
{
    const Address baseAddress = reader.BaseAddress();
    const std::uint32_t sizeOfImage = reader.SizeOfImage();
    if (dir.VirtualAddress == 0 || dir.VirtualAddress >= sizeOfImage)
    {
        return;
    }

    for (std::uint32_t idx = 0; idx < kMaxImportDescriptors; ++idx)
    {
        const Rva descRva =
            dir.VirtualAddress +
            idx * static_cast<Rva>(sizeof(IMAGE_DELAYLOAD_DESCRIPTOR));
        if (descRva >= sizeOfImage)
        {
            break;
        }

        IMAGE_DELAYLOAD_DESCRIPTOR desc{};
        if (!reader.ReadStruct(descRva, desc))
        {
            break;
        }
        if (desc.DllNameRVA == 0 && desc.ImportAddressTableRVA == 0)
        {
            break;
        }

        const bool rvaBased = (desc.Attributes.AllAttributes & 1u) != 0;
        const Rva nameRva = NormalizeDelayFieldToRva(
            desc.DllNameRVA, rvaBased, baseAddress, preferredBase, sizeOfImage
        );
        const Rva iatRva = NormalizeDelayFieldToRva(
            desc.ImportAddressTableRVA, rvaBased, baseAddress, preferredBase,
            sizeOfImage
        );
        const Rva intRva = NormalizeDelayFieldToRva(
            desc.ImportNameTableRVA, rvaBased, baseAddress, preferredBase,
            sizeOfImage
        );

        if (iatRva == 0)
        {
            continue;
        }

        std::string dllName = reader.ReadAscii(nameRva);
        if (dllName.empty())
        {
            dllName = "<unknown.dll>";
        }

        ParseThunkChain(
            reader, arch, dllName, iatRva, intRva, true, outImports
        );
    }
}

void ParseAllImportDirs(
    MemoryPeReader& reader, const ParsedNtHeaders& nt,
    std::vector<PeImportEntry>& outImports
)
{
    if (IMAGE_DIRECTORY_ENTRY_IMPORT < nt.dirCount)
    {
        ParseImports(
            reader, nt.arch, nt.dataDirs[IMAGE_DIRECTORY_ENTRY_IMPORT],
            outImports
        );
    }
    if (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT < nt.dirCount)
    {
        ParseDelayImports(
            reader, nt.arch, nt.preferredImageBase,
            nt.dataDirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT], outImports
        );
    }
}

[[nodiscard]] std::uint64_t ComputeSectionLayoutHash(
    std::span<const PeSectionInfo> sections
) noexcept
{
    std::uint64_t hash = 14695981039346656037ULL;
    auto mixBytes = [&](const void* ptr, std::size_t len) noexcept
    {
        const auto* raw = static_cast<const std::uint8_t*>(ptr);
        for (std::size_t i = 0; i < len; ++i)
        {
            hash ^= raw[i];
            hash *= 1099511628211ULL;
        }
    };
    auto mixU32 = [&](std::uint32_t v) noexcept { mixBytes(&v, sizeof(v)); };

    mixU32(static_cast<std::uint32_t>(sections.size()));
    for (const auto& sec : sections)
    {
        mixU32(static_cast<std::uint32_t>(sec.name.size()));
        mixBytes(sec.name.data(), sec.name.size());
        mixU32(sec.startRva);
        mixU32(sec.virtualSize);
        mixU32(sec.rawSize);
        mixU32(sec.characteristics);
    }
    return hash;
}

}  // namespace

ParsedModuleInfo PeParser::ParseFromMemory(
    const IMemorySource& memory, Address baseAddress, std::string name,
    std::string fullPath, bool isSystem, bool parseImports
)
{
    ParsedModuleInfo result;
    result.baseAddress = baseAddress;
    result.name = std::move(name);
    result.fullPath = std::move(fullPath);
    result.isSystem = isSystem;

    if (baseAddress == 0)
    {
        return result;
    }

    std::vector<std::byte> headerBuf;
    Rva ntOffset = 0;
    ParsedNtHeaders nt{};
    if (!ReadPeNtHeaders(memory, baseAddress, headerBuf, ntOffset, nt))
    {
        return result;
    }

    result.arch = nt.arch;
    const std::uint32_t sizeOfImage = nt.sizeOfImage;
    result.size = sizeOfImage;
    if (nt.addressOfEntryPoint != 0 && nt.addressOfEntryPoint < sizeOfImage)
    {
        result.entryPoint = baseAddress + nt.addressOfEntryPoint;
    }

    if (IMAGE_DIRECTORY_ENTRY_IAT < nt.dirCount)
    {
        const auto& iatDir = nt.dataDirs[IMAGE_DIRECTORY_ENTRY_IAT];
        if (iatDir.VirtualAddress != 0 && iatDir.VirtualAddress < sizeOfImage)
        {
            result.iatDirStartRva = iatDir.VirtualAddress;
            result.iatDirSize = iatDir.Size;
        }
    }

    const Rva secTableRva =
        ntOffset + nt.optionalHeaderOffset + nt.sizeOfOptionalHeader;
    ParseSections(
        memory, baseAddress, headerBuf, secTableRva, nt.numberOfSections,
        result.sections
    );

    result.fingerprint.timeDateStamp = nt.timeDateStamp;
    result.fingerprint.sizeOfImage = sizeOfImage;
    result.fingerprint.checkSum = nt.checkSum;
    result.fingerprint.entryPointRva = nt.addressOfEntryPoint;
    result.fingerprint.sectionLayoutHash =
        ComputeSectionLayoutHash(result.sections);

    MemoryPeReader reader(memory, baseAddress, sizeOfImage);

    if (IMAGE_DIRECTORY_ENTRY_EXPORT < nt.dirCount)
    {
        ParseExports(reader, nt.dataDirs[IMAGE_DIRECTORY_ENTRY_EXPORT], result);
    }

    if (nt.arch == Arch::X64 && IMAGE_DIRECTORY_ENTRY_EXCEPTION < nt.dirCount)
    {
        ParseRuntimeFunctions(
            reader, nt.dataDirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION], result
        );
    }

    const bool hasImportDir =
        (IMAGE_DIRECTORY_ENTRY_IMPORT < nt.dirCount &&
         nt.dataDirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) ||
        (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT < nt.dirCount &&
         nt.dataDirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress != 0);

    if (parseImports || !hasImportDir)
    {
        ParseAllImportDirs(reader, nt, result.imports);
        result.importsParsed = true;
    }

    result.peParsed = true;
    return result;
}

bool PeParser::PopulateImports(
    const IMemorySource& memory, ParsedModuleInfo& module
)
{
    if (module.baseAddress == 0)
    {
        return false;
    }

    std::vector<std::byte> headerBuf;
    Rva ntOffset = 0;
    ParsedNtHeaders nt{};
    if (!ReadPeNtHeaders(memory, module.baseAddress, headerBuf, ntOffset, nt))
    {
        return false;
    }

    module.arch = nt.arch;
    module.imports.clear();
    MemoryPeReader reader(memory, module.baseAddress, nt.sizeOfImage);
    ParseAllImportDirs(reader, nt, module.imports);
    module.importsParsed = true;
    return true;
}

const PeRuntimeFunction* PeParser::FindRuntimeFunction(
    const ParsedModuleInfo& module, Rva rva
) noexcept
{
    if (module.runtimeFunctions.empty())
    {
        return nullptr;
    }

    auto it = std::upper_bound(
        module.runtimeFunctions.begin(), module.runtimeFunctions.end(), rva,
        [](Rva targetRva, const PeRuntimeFunction& rf) noexcept
        { return targetRva < rf.beginRva; }
    );
    if (it == module.runtimeFunctions.begin())
    {
        return nullptr;
    }
    --it;

    return (rva >= it->beginRva && rva < it->endRva) ? &(*it) : nullptr;
}

bool PeParser::FindLogicalFunctionRange(
    const ParsedModuleInfo& module, Rva rva, Rva& outBeginRva, Rva& outEndRva
) noexcept
{
    outBeginRva = 0;
    outEndRva = 0;
    const PeRuntimeFunction* rf = FindRuntimeFunction(module, rva);
    if (!rf)
    {
        return false;
    }

    const Rva primary = rf->primaryBeginRva;
    const PeRuntimeFunction* anchor = rf;
    if (rf->isChained && primary < rf->beginRva)
    {
        if (const PeRuntimeFunction* primaryRf =
                FindRuntimeFunction(module, primary);
            primaryRf && primaryRf->beginRva == primary)
        {
            bool contiguous = true;
            std::uint64_t curEnd = primaryRf->endRva;
            for (const PeRuntimeFunction* it = primaryRf + 1; it <= rf; ++it)
            {
                if (it->primaryBeginRva != primary ||
                    static_cast<std::uint64_t>(it->beginRva) > curEnd + 16ull)
                {
                    contiguous = false;
                    break;
                }
                curEnd = std::max<std::uint64_t>(curEnd, it->endRva);
            }
            if (contiguous)
            {
                anchor = primaryRf;
            }
        }
    }

    outBeginRva = anchor->beginRva;
    outEndRva = anchor->endRva;
    const PeRuntimeFunction* const endPtr =
        module.runtimeFunctions.data() + module.runtimeFunctions.size();
    for (const PeRuntimeFunction* it = anchor + 1; it < endPtr; ++it)
    {
        if (it->primaryBeginRva != primary ||
            static_cast<std::uint64_t>(it->beginRva) >
                static_cast<std::uint64_t>(outEndRva) + 16ull)
        {
            break;
        }
        outEndRva = std::max(outEndRva, it->endRva);
    }
    return true;
}

}  // namespace mdreloc