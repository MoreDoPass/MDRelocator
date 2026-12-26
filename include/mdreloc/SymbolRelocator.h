#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "mdreloc/BaseTypes.h"
#include "mdreloc/RelocationTypes.h"
#include "mdreloc/SymbolTypes.h"

namespace mdreloc
{

struct DecodedInsn;
class Disassembler;
class IMemorySource;
struct ModuleFingerprint;
struct ParsedModuleInfo;

struct FunctionAnalysisOptions
{
    Address upperOverride{0};
    std::size_t maxFunctionBytes{65536u};
    std::size_t maxInstructions{16384u};
    bool exactBounds{false};
};

struct AnalyzedFunctionResult
{
    Address startAddress{0};
    Address endAddress{0};
    bool reachedEnd{false};
    std::vector<DecodedInsn> lines;
};

struct JumpTableScanResult
{
    Address tableAddress{0};
    std::uint8_t entrySize{4};
    std::vector<Address> targets;
    Address indexTableAddress{0};
    std::uint32_t indexTableSize{0};
};

class FunctionAnalyzer
{
   public:
    [[nodiscard]] static AnalyzedFunctionResult AnalyzeFunction(
        const IMemorySource& memory, const Disassembler& disassembler,
        const ParsedModuleInfo* module, Arch arch, Address startAddr,
        FunctionAnalysisOptions options = {}
    );

    [[nodiscard]] static Address FindProbableFunctionStart(
        const IMemorySource& memory, const Disassembler& disassembler,
        const ParsedModuleInfo* module, Arch arch, Address address
    );

    [[nodiscard]] static std::optional<JumpTableScanResult> TryResolveJumpTable(
        const IMemorySource& memory, const Disassembler& disassembler,
        const ParsedModuleInfo* module, Arch arch,
        std::span<const DecodedInsn> contextWindow, std::size_t jmpIndex,
        Address boundLo, Address boundHi
    );
};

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