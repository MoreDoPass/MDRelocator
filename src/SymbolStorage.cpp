#include "mdreloc/SymbolStorage.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <format>
#include <fstream>
#include <nlohmann/json.hpp>
#include <system_error>
#include <utility>

#include "mdreloc/RelocationTypes.h"

namespace mdreloc
{
namespace
{

[[nodiscard]] std::string ToLowerAscii(std::string_view text)
{
    std::string out(text);
    std::transform(
        out.begin(), out.end(), out.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); }
    );
    return out;
}

[[nodiscard]] std::string SanitizeFilename(std::string_view name)
{
    std::string out;
    out.reserve(name.size());
    for (unsigned char c : name)
    {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
        {
            out.push_back(static_cast<char>(c));
        }
        else
        {
            out.push_back('_');
        }
    }
    return out.empty() ? std::string("default") : out;
}

[[nodiscard]] const char* ArchToString(Arch arch) noexcept
{
    return ArchName(arch);
}

[[nodiscard]] Arch ArchFromString(std::string_view text) noexcept
{
    const std::string lower = ToLowerAscii(text);
    if (lower == "x64" || lower == "amd64")
    {
        return Arch::X64;
    }
    return Arch::X86;
}

[[nodiscard]] const char* CallingConventionToString(
    CallingConvention cc
) noexcept
{
    switch (cc)
    {
        case CallingConvention::Cdecl:
            return "cdecl";
        case CallingConvention::Stdcall:
            return "stdcall";
        case CallingConvention::Thiscall:
            return "thiscall";
        case CallingConvention::Fastcall:
            return "fastcall";
        case CallingConvention::Unknown:
            break;
    }
    return "";
}

[[nodiscard]] CallingConvention CallingConventionFromString(
    const std::string& text
) noexcept
{
    const std::string lower = ToLowerAscii(text);
    if (lower == "cdecl" || lower == "__cdecl")
    {
        return CallingConvention::Cdecl;
    }
    if (lower == "stdcall" || lower == "__stdcall")
    {
        return CallingConvention::Stdcall;
    }
    if (lower == "thiscall" || lower == "__thiscall")
    {
        return CallingConvention::Thiscall;
    }
    if (lower == "fastcall" || lower == "__fastcall")
    {
        return CallingConvention::Fastcall;
    }
    return CallingConvention::Unknown;
}

[[nodiscard]] const char* LocatorKindToString(LocatorKind kind) noexcept
{
    switch (kind)
    {
        case LocatorKind::FunctionAob:
            return "function_aob";
        case LocatorKind::CodeXrefAob:
            return "code_xref_aob";
        case LocatorKind::InsideFunctionAob:
            return "inside_function_aob";
        case LocatorKind::StringXref:
            return "string_xref";
        case LocatorKind::ExportName:
            return "export_name";
    }
    return "function_aob";
}

[[nodiscard]] std::optional<LocatorKind> LocatorKindFromString(
    std::string_view text
) noexcept
{
    if (text == "function_aob")
    {
        return LocatorKind::FunctionAob;
    }
    if (text == "code_xref_aob")
    {
        return LocatorKind::CodeXrefAob;
    }
    if (text == "inside_function_aob")
    {
        return LocatorKind::InsideFunctionAob;
    }
    if (text == "string_xref")
    {
        return LocatorKind::StringXref;
    }
    if (text == "export_name")
    {
        return LocatorKind::ExportName;
    }
    return std::nullopt;
}

[[nodiscard]] bool HasEntryPayload(const SymbolEntry& entry) noexcept
{
    return !entry.name.empty() || !entry.comment.empty() ||
           !entry.dataType.empty() || entry.signature.has_value() ||
           !entry.typeAnnotations.empty();
}

[[nodiscard]] nlohmann::json SignatureToJson(const FunctionSignature& sig)
{
    nlohmann::json params = nlohmann::json::array();
    for (const auto& param : sig.params)
    {
        params.push_back({{"type", param.type}, {"name", param.name}});
    }

    return {
        {"cc", CallingConventionToString(sig.callingConvention)},
        {"ret", sig.returnType},
        {"params", std::move(params)},
        {"desc", sig.description}
    };
}

[[nodiscard]] FunctionSignature SignatureFromJson(const nlohmann::json& j)
{
    FunctionSignature sig;
    sig.callingConvention =
        CallingConventionFromString(j.value("cc", std::string{}));
    sig.returnType = j.value("ret", std::string{});
    sig.description = j.value("desc", std::string{});

    if (j.contains("params") && j["params"].is_array())
    {
        for (const auto& p : j["params"])
        {
            if (p.is_object())
            {
                sig.params.push_back(
                    FunctionParam{
                        .type = p.value("type", std::string{}),
                        .name = p.value("name", std::string{})
                    }
                );
            }
        }
    }
    return sig;
}

[[nodiscard]] nlohmann::json AnnotationsToJson(
    const std::vector<TypeAnnotation>& annotations
)
{
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& ann : annotations)
    {
        arr.push_back(
            {{"reg", ann.regName},
             {"type", ann.typeName},
             {"prop", ann.propagate}}
        );
    }
    return arr;
}

[[nodiscard]] std::vector<TypeAnnotation> AnnotationsFromJson(
    const nlohmann::json& j
)
{
    std::vector<TypeAnnotation> out;
    if (!j.is_array())
    {
        return out;
    }
    for (const auto& item : j)
    {
        if (!item.is_object())
        {
            continue;
        }
        TypeAnnotation ann{
            .regName = ToLowerAscii(item.value("reg", std::string{})),
            .typeName = item.value("type", std::string{}),
            .propagate = item.value("prop", true)
        };
        if (!ann.typeName.empty())
        {
            out.push_back(std::move(ann));
        }
    }
    return out;
}

[[nodiscard]] nlohmann::json LocatorsToJson(
    const std::vector<SymbolLocator>& locators
)
{
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& loc : locators)
    {
        nlohmann::json j = {{"kind", LocatorKindToString(loc.kind)}};
        if (loc.pattern.IsValid())
        {
            j["pattern"] = loc.pattern.ToIdaString();
        }
        if (loc.matchOffset != 0)
        {
            j["matchOffset"] = loc.matchOffset;
        }
        if (loc.kind == LocatorKind::CodeXrefAob)
        {
            j["operandOffset"] = loc.operandOffset;
            j["insnEndOffset"] = loc.insnEndOffset;
            j["operandIsRelative"] = loc.operandIsRelative;
        }
        if (loc.parentFunctionRva != 0)
        {
            j["parentFunctionRva"] = loc.parentFunctionRva;
        }
        if (!loc.anchorText.empty())
        {
            j["anchorText"] = loc.anchorText;
        }
        if (loc.expectedXrefCount != 0)
        {
            j["expectedXrefCount"] = loc.expectedXrefCount;
        }
        arr.push_back(std::move(j));
    }
    return arr;
}

[[nodiscard]] std::vector<SymbolLocator> LocatorsFromJson(
    const nlohmann::json& j
)
{
    std::vector<SymbolLocator> out;
    if (!j.is_array())
    {
        return out;
    }
    for (const auto& item : j)
    {
        if (!item.is_object())
        {
            continue;
        }
        const auto kind =
            LocatorKindFromString(item.value("kind", std::string{}));
        if (!kind)
        {
            continue;
        }

        SymbolLocator loc;
        loc.kind = *kind;
        loc.matchOffset = item.value("matchOffset", 0);
        loc.operandOffset =
            static_cast<std::uint8_t>(item.value("operandOffset", 0u));
        loc.insnEndOffset =
            static_cast<std::uint8_t>(item.value("insnEndOffset", 0u));
        loc.operandIsRelative = item.value("operandIsRelative", false);
        loc.parentFunctionRva = item.value("parentFunctionRva", 0u);
        loc.anchorText = item.value("anchorText", std::string{});
        loc.expectedXrefCount = item.value("expectedXrefCount", 0u);

        if (item.contains("pattern") && item["pattern"].is_string())
        {
            if (auto parsed = BytePattern::FromIdaString(
                    item["pattern"].get<std::string>()
                ))
            {
                loc.pattern = std::move(*parsed);
            }
        }

        const bool hasValidPayload =
            (loc.kind == LocatorKind::ExportName && !loc.anchorText.empty()) ||
            (loc.kind == LocatorKind::StringXref && !loc.anchorText.empty()) ||
            ((loc.kind == LocatorKind::FunctionAob ||
              loc.kind == LocatorKind::CodeXrefAob ||
              loc.kind == LocatorKind::InsideFunctionAob) &&
             loc.pattern.IsValid());

        if (hasValidPayload)
        {
            out.push_back(std::move(loc));
        }
    }
    return out;
}

[[nodiscard]] nlohmann::json FingerprintToJson(const ModuleFingerprint& fp)
{
    return {
        {"timeDateStamp", fp.timeDateStamp},
        {"sizeOfImage", fp.sizeOfImage},
        {"checkSum", fp.checkSum},
        {"entryPointRva", fp.entryPointRva},
        {"sectionLayoutHash", fp.sectionLayoutHash}
    };
}

[[nodiscard]] ModuleFingerprint FingerprintFromJson(const nlohmann::json& j)
{
    ModuleFingerprint fp;
    if (!j.is_object())
    {
        return fp;
    }
    fp.timeDateStamp = j.value("timeDateStamp", 0u);
    fp.sizeOfImage = j.value("sizeOfImage", 0u);
    fp.checkSum = j.value("checkSum", 0u);
    fp.entryPointRva = j.value("entryPointRva", 0u);
    fp.sectionLayoutHash = j.value("sectionLayoutHash", std::uint64_t{0});
    return fp;
}

[[nodiscard]] nlohmann::json EntryToJson(const SymbolEntry& entry)
{
    nlohmann::json item = {
        {"rva", entry.rva},
        {"endRva", entry.endRva},
        {"name", entry.name},
        {"comment", entry.comment},
        {"isFunction", entry.isFunction}
    };
    if (!entry.dataType.empty())
    {
        item["dataType"] = entry.dataType;
    }
    if (entry.signature)
    {
        item["signature"] = SignatureToJson(*entry.signature);
    }
    if (!entry.typeAnnotations.empty())
    {
        item["typeAnnotations"] = AnnotationsToJson(entry.typeAnnotations);
    }
    if (!entry.locators.empty())
    {
        item["locators"] = LocatorsToJson(entry.locators);
    }
    return item;
}

[[nodiscard]] std::optional<SymbolEntry> EntryFromJson(
    const nlohmann::json& item, const std::string& moduleName,
    Address baseAddress, int schemaVersion, bool allowZeroRva
)
{
    if (!item.is_object())
    {
        return std::nullopt;
    }
    const Rva rva = item.value("rva", Rva{0});
    if (rva == 0 && !allowZeroRva)
    {
        return std::nullopt;
    }

    SymbolEntry entry;
    entry.moduleName = moduleName;
    entry.rva = rva;
    entry.endRva =
        (schemaVersion >= 2 && rva != 0) ? item.value("endRva", 0u) : 0u;
    entry.address = (rva != 0 && baseAddress != 0) ? (baseAddress + rva) : 0u;
    entry.endAddress = (entry.endRva != 0 && baseAddress != 0)
                           ? (baseAddress + entry.endRva)
                           : 0u;
    entry.name = item.value("name", std::string{});
    entry.comment = item.value("comment", std::string{});
    entry.isFunction = item.value("isFunction", true);
    entry.dataType = item.value("dataType", std::string{});

    if (item.contains("signature") && item["signature"].is_object())
    {
        entry.signature = SignatureFromJson(item["signature"]);
    }
    if (item.contains("typeAnnotations"))
    {
        entry.typeAnnotations = AnnotationsFromJson(item["typeAnnotations"]);
    }
    if (item.contains("locators"))
    {
        entry.locators = LocatorsFromJson(item["locators"]);
    }

    if (!HasEntryPayload(entry) && entry.locators.empty())
    {
        return std::nullopt;
    }
    return entry;
}

}  // namespace

std::filesystem::path SymbolStorage::BuildStoragePath(
    const std::filesystem::path& storageDir, std::string_view targetName
)
{
    return storageDir / (SanitizeFilename(targetName) + ".json");
}

std::unordered_set<std::string> SymbolStorage::ScanKnownStorageFiles(
    const std::filesystem::path& storageDir
)
{
    std::unordered_set<std::string> files;
    std::error_code ec;
    if (storageDir.empty() || !std::filesystem::exists(storageDir, ec))
    {
        return files;
    }

    for (const auto& entry :
         std::filesystem::directory_iterator(storageDir, ec))
    {
        if (ec)
        {
            break;
        }
        if (entry.is_regular_file(ec))
        {
            files.insert(ToLowerAscii(entry.path().filename().string()));
        }
    }
    return files;
}

std::optional<LoadedModuleSymbols> SymbolStorage::Load(
    const std::filesystem::path& path, const std::string& moduleName,
    Address baseAddress
)
{
    std::ifstream file(path);
    if (!file.is_open())
    {
        return std::nullopt;
    }

    try
    {
        nlohmann::json root;
        file >> root;
        if (!root.is_object() || !root.contains("symbols") ||
            !root["symbols"].is_array())
        {
            return std::nullopt;
        }

        LoadedModuleSymbols loaded;
        loaded.schemaVersion = root.value("schemaVersion", 1);
        loaded.arch = (loaded.schemaVersion >= 4 && root.contains("arch") &&
                       root["arch"].is_string())
                          ? ArchFromString(root["arch"].get<std::string>())
                          : Arch::X86;
        loaded.moduleName = moduleName;
        if (loaded.schemaVersion >= 3 && root.contains("fingerprint"))
        {
            loaded.fingerprint = FingerprintFromJson(root["fingerprint"]);
        }

        for (const auto& item : root["symbols"])
        {
            if (auto entry = EntryFromJson(
                    item, moduleName, baseAddress, loaded.schemaVersion, false
                ))
            {
                loaded.entries.push_back(std::move(*entry));
            }
        }

        if (loaded.schemaVersion >= 3 && root.contains("unresolvedSymbols") &&
            root["unresolvedSymbols"].is_array())
        {
            for (const auto& item : root["unresolvedSymbols"])
            {
                if (auto entry = EntryFromJson(
                        item, moduleName, 0u, loaded.schemaVersion, true
                    ))
                {
                    entry->endRva = 0;
                    entry->address = 0;
                    entry->endAddress = 0;
                    loaded.unresolvedEntries.push_back(std::move(*entry));
                }
            }
        }

        return loaded;
    }
    catch (...)
    {
        return std::nullopt;
    }
}

bool SymbolStorage::Save(
    const std::filesystem::path& path, const std::string& moduleName, Arch arch,
    const ModuleFingerprint& fingerprint,
    const std::vector<SymbolEntry>& activeEntries,
    const std::vector<SymbolEntry>& unresolvedEntries
)
{
    if (path.empty())
    {
        return false;
    }

    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);

    nlohmann::json activeArr = nlohmann::json::array();
    for (const auto& entry : activeEntries)
    {
        activeArr.push_back(EntryToJson(entry));
    }

    nlohmann::json unresolvedArr = nlohmann::json::array();
    for (const auto& entry : unresolvedEntries)
    {
        SymbolEntry copy = entry;
        copy.endRva = 0;
        copy.address = 0;
        copy.endAddress = 0;
        unresolvedArr.push_back(EntryToJson(copy));
    }

    nlohmann::json root = {
        {"schemaVersion", 4},
        {"arch", ArchToString(arch)},
        {"module", moduleName},
        {"symbols", std::move(activeArr)}
    };
    if (fingerprint.IsValid())
    {
        root["fingerprint"] = FingerprintToJson(fingerprint);
    }
    if (!unresolvedArr.empty())
    {
        root["unresolvedSymbols"] = std::move(unresolvedArr);
    }

    std::ofstream file(path, std::ios::trunc);
    if (!file.is_open())
    {
        return false;
    }

    file << root.dump(2);
    return file.good();
}

bool SymbolStorage::CreateBackup(
    const std::filesystem::path& path, std::string_view reasonTag
)
{
    std::error_code ec;
    if (path.empty() || !std::filesystem::exists(path, ec))
    {
        return false;
    }

    const auto stamp = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch()
    )
                           .count();
    const std::string tag = SanitizeFilename(reasonTag);
    const std::filesystem::path backupDir = path.parent_path() / "backups";
    std::filesystem::create_directories(backupDir, ec);

    const std::filesystem::path backupPath =
        backupDir /
        std::format("{}.{}.{}.json", path.stem().string(), tag, stamp);
    return std::filesystem::copy_file(
        path, backupPath, std::filesystem::copy_options::overwrite_existing, ec
    );
}

}  // namespace mdreloc