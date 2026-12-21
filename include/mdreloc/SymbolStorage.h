#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "mdreloc/PeTypes.h"
#include "mdreloc/SymbolTypes.h"

namespace mdreloc
{

struct LoadedModuleSymbols
{
    int schemaVersion{1};
    Arch arch{Arch::X86};
    std::string moduleName;
    ModuleFingerprint fingerprint;
    std::vector<SymbolEntry> entries;
    std::vector<SymbolEntry> unresolvedEntries;
};

class SymbolStorage
{
   public:
    [[nodiscard]] static std::filesystem::path BuildStoragePath(
        const std::filesystem::path& storageDir, std::string_view targetName
    );
    [[nodiscard]] static std::unordered_set<std::string> ScanKnownStorageFiles(
        const std::filesystem::path& storageDir
    );

    [[nodiscard]] static std::optional<LoadedModuleSymbols> Load(
        const std::filesystem::path& path, const std::string& moduleName,
        Address baseAddress
    );

    static bool Save(
        const std::filesystem::path& path, const std::string& moduleName,
        Arch arch, const ModuleFingerprint& fingerprint,
        const std::vector<SymbolEntry>& activeEntries,
        const std::vector<SymbolEntry>& unresolvedEntries
    );

    static bool CreateBackup(
        const std::filesystem::path& path, std::string_view reasonTag
    );
};

}  // namespace mdreloc