#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "mdreloc/BaseTypes.h"

namespace mdreloc
{

struct PeSectionInfo
{
    std::string name;
    Address startRva{0};
    Address startVa{0};
    std::uint32_t virtualSize{0};
    std::uint32_t rawSize{0};
    std::uint32_t characteristics{0};
    bool isCode{false};
    bool isExecutable{false};
    bool isReadable{false};
    bool isWritable{false};
};

struct PeImportEntry
{
    std::string dllName;
    std::string functionName;
    std::string resolvedTargetName;
    std::uint16_t ordinal{0};
    std::uint16_t hint{0};
    Address iatRva{0};
    Address iatVa{0};
    Address targetVa{0};
    bool byOrdinal{false};
    bool isDelayLoad{false};
    bool isHooked{false};
};

struct PeExportEntry
{
    std::string name;
    std::string forwarderName;
    std::uint16_t ordinal{0};
    Address rva{0};
    Address va{0};
    bool hasName{false};
    bool isForwarded{false};
};

struct ModuleFingerprint
{
    std::uint32_t timeDateStamp{0};
    std::uint32_t sizeOfImage{0};
    std::uint32_t checkSum{0};
    std::uint32_t entryPointRva{0};
    Address preferredImageBase{0};
    std::uint64_t sectionLayoutHash{0};

    [[nodiscard]] bool IsValid() const noexcept { return sizeOfImage != 0; }

    bool operator==(const ModuleFingerprint&) const = default;
};

struct ParsedModuleInfo
{
    Address baseAddress{0};
    std::uint32_t size{0};
    Address entryPoint{0};
    Address iatDirStartRva{0};
    std::uint32_t iatDirSize{0};
    ModuleFingerprint fingerprint;
    std::string name;
    std::string fullPath;
    std::string internalPeName;
    bool isSystem{false};
    bool peParsed{false};
    bool importsParsed{false};

    std::vector<PeSectionInfo> sections;
    std::vector<PeImportEntry> imports;
    std::vector<PeExportEntry> exports;
};

}  // namespace mdreloc