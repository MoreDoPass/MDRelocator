#pragma once

#include <optional>
#include <string>
#include <vector>

#include "mdreloc/BaseTypes.h"
#include "mdreloc/RelocationTypes.h"

namespace mdreloc
{

enum class CallingConvention
{
    Unknown,
    Cdecl,
    Stdcall,
    Thiscall,
    Fastcall
};

struct FunctionParam
{
    std::string type;
    std::string name;
};

struct FunctionSignature
{
    CallingConvention callingConvention{CallingConvention::Unknown};
    std::string returnType;
    std::vector<FunctionParam> params;
    std::string description;
};

struct TypeAnnotation
{
    std::string regName;
    std::string typeName;
    bool propagate{true};
};

struct SymbolEntry
{
    std::string moduleName;
    Address rva{0};
    Address endRva{0};
    Address address{0};
    Address endAddress{0};
    std::string name;
    std::string comment;
    bool isFunction{true};
    std::string dataType;
    std::optional<FunctionSignature> signature;
    std::vector<TypeAnnotation> typeAnnotations;
    std::vector<SymbolLocator> locators;
};

}  // namespace mdreloc