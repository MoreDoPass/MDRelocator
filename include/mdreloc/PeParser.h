#pragma once

#include <string>

#include "mdreloc/PeTypes.h"

namespace mdreloc
{

class IMemorySource;

class PeParser
{
   public:
    [[nodiscard]] static ParsedModuleInfo ParseFromMemory(
        const IMemorySource& memory, Address baseAddress, std::string name,
        std::string fullPath, bool isSystem, bool parseImports = true
    );

    static bool PopulateImports(
        const IMemorySource& memory, ParsedModuleInfo& module
    );

    [[nodiscard]] static const PeRuntimeFunction* FindRuntimeFunction(
        const ParsedModuleInfo& module, Rva rva
    ) noexcept;

    [[nodiscard]] static bool FindLogicalFunctionRange(
        const ParsedModuleInfo& module, Rva rva, Rva& outBeginRva,
        Rva& outEndRva
    ) noexcept;
};

}  // namespace mdreloc