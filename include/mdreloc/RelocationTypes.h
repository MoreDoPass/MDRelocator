#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "mdreloc/BaseTypes.h"
#include "mdreloc/PeTypes.h"

namespace mdreloc
{

struct BytePattern
{
    std::vector<std::uint8_t> bytes;
    std::vector<std::uint8_t> mask;

    [[nodiscard]] bool IsValid() const noexcept;
    [[nodiscard]] std::size_t FixedByteCount() const noexcept;
    [[nodiscard]] std::string ToIdaString() const;
    [[nodiscard]] static std::optional<BytePattern> FromIdaString(
        std::string_view text
    );
};

enum class LocatorKind : std::uint8_t
{
    FunctionAob,
    CodeXrefAob,
    InsideFunctionAob,
    StringXref,
    ExportName
};

struct SymbolLocator
{
    LocatorKind kind{LocatorKind::FunctionAob};
    BytePattern pattern;
    std::int32_t matchOffset{0};
    std::uint8_t operandOffset{0};
    std::uint8_t insnEndOffset{0};
    bool operandIsRelative{false};
    Address parentFunctionRva{0};
    std::string anchorText;
    std::uint32_t expectedXrefCount{0};
};

enum class RelocationStatus : std::uint8_t
{
    Unchanged,
    Resolved,
    Ambiguous,
    Missing,
    Deferred
};

struct RelocationItemReport
{
    Address oldRva{0};
    Address newRva{0};
    Address newEndRva{0};
    std::string name;
    bool isFunction{true};
    RelocationStatus status{RelocationStatus::Missing};
    std::optional<LocatorKind> matchedBy;
    std::uint32_t candidateCount{0};
    std::vector<Address> candidateRvas;
};

struct ModuleRelocationReport
{
    std::string moduleName;
    ModuleFingerprint previousFingerprint;
    ModuleFingerprint currentFingerprint;
    std::uint32_t elapsedMs{0};
    std::size_t unchangedCount{0};
    std::size_t resolvedCount{0};
    std::size_t ambiguousCount{0};
    std::size_t missingCount{0};
    std::vector<RelocationItemReport> items;
};

enum class ModuleSymbolSyncState : std::uint8_t
{
    None,
    Matched,
    LegacyUnverified,
    VersionMismatch,
    Relocated
};

struct ModuleSymbolSyncStatus
{
    std::string moduleName;
    Address moduleBase{0};
    ModuleSymbolSyncState state{ModuleSymbolSyncState::None};
    std::size_t activeCount{0};
    std::size_t staleCount{0};
    std::size_t unresolvedCount{0};
    std::size_t missingLocatorCount{0};
};

}  // namespace mdreloc