#pragma once

#include <optional>
#include <vector>

#include "mdreloc/BaseTypes.h"
#include "mdreloc/RelocationTypes.h"
#include "mdreloc/SymbolTypes.h"

namespace mdreloc
{

class Disassembler;
class IMemorySource;
struct ModuleFingerprint;
struct ParsedModuleInfo;

struct RelocationOutput
{
    ModuleRelocationReport report;
    std::vector<SymbolEntry> resolvedEntries;
    std::vector<SymbolEntry> unresolvedEntries;
};

struct RelocationOptions
{
    bool computeFunctionEndRvas{true};
};

class IFunctionBoundsResolver
{
   public:
    virtual ~IFunctionBoundsResolver() = default;

    [[nodiscard]] virtual std::optional<Address> FindFunctionEndVa(
        Address funcStartVa
    ) const = 0;
    [[nodiscard]] virtual Address FindProbableFunctionStartVa(
        Address codeVa
    ) const = 0;
};

class SymbolRelocator
{
   public:
    [[nodiscard]] static RelocationOutput RelocateModule(
        const ParsedModuleInfo& module,
        const ModuleFingerprint& previousFingerprint,
        std::vector<SymbolEntry> entries, const IMemorySource& memory,
        const Disassembler& disassembler,
        const IFunctionBoundsResolver* boundsResolver = nullptr,
        RelocationOptions options = {}
    );
};

}  // namespace mdreloc