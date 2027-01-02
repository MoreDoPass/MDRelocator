#include "mdreloc/SymbolRelocator.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "mdreloc/Disassembler.h"
#include "mdreloc/IMemorySource.h"
#include "mdreloc/PatternScanner.h"
#include "mdreloc/PeParser.h"
#include "mdreloc/PeTypes.h"

namespace mdreloc
{
namespace
{

constexpr std::size_t kFunctionChunkBytes = 8192u;
constexpr std::size_t kMaxJumpTableEntries = 256u;

class ModuleCodeImageSource final : public IMemorySource
{
   public:
    explicit ModuleCodeImageSource(const ModuleCodeImage& image) noexcept
        : image_(image)
    {
    }

    [[nodiscard]] std::vector<std::byte> ReadMemory(
        Address baseAddress, std::size_t size
    ) const override
    {
        return image_.ReadBytes(baseAddress, size);
    }

    [[nodiscard]] std::vector<MemoryChunk> ReadCommittedChunks(
        Address startAddress, std::uint32_t span
    ) const override
    {
        std::vector<MemoryChunk> out;
        const std::uint64_t end64 =
            static_cast<std::uint64_t>(startAddress) + span;
        for (const auto& slice : image_.Slices())
        {
            const std::uint64_t sliceEnd =
                slice.baseAddress + slice.bytes.size();
            const Address lo = std::max(slice.baseAddress, startAddress);
            const std::uint64_t hi = std::min(sliceEnd, end64);
            if (hi <= lo)
            {
                continue;
            }
            const auto off = static_cast<std::size_t>(lo - slice.baseAddress);
            const auto len = static_cast<std::size_t>(hi - lo);
            out.push_back(
                MemoryChunk{
                    .baseAddress = lo,
                    .bytes = std::vector<std::byte>(
                        slice.bytes.begin() + static_cast<std::ptrdiff_t>(off),
                        slice.bytes.begin() +
                            static_cast<std::ptrdiff_t>(off + len)
                    )
                }
            );
        }
        return out;
    }

   private:
    const ModuleCodeImage& image_;
};

struct RelocatedFuncRange
{
    Rva newStartRva{0};
    Rva newEndRva{0};
};

struct LocatorEvalResult
{
    RelocationStatus status{RelocationStatus::Missing};
    Rva resolvedRva{0};
    std::vector<Rva> candidateRvas;
};

[[nodiscard]] bool IsInsideFunctionEntry(const SymbolEntry& entry) noexcept
{
    if (entry.isFunction || entry.locators.empty())
    {
        return false;
    }
    return std::all_of(
        entry.locators.begin(), entry.locators.end(),
        [](const SymbolLocator& loc)
        { return loc.kind == LocatorKind::InsideFunctionAob; }
    );
}

[[nodiscard]] bool IsRvaInModule(
    Address va, const ParsedModuleInfo& module, Rva& outRva
) noexcept
{
    if (module.size == 0 || va < module.baseAddress)
    {
        return false;
    }
    const std::uint64_t diff = va - module.baseAddress;
    if (diff == 0 || diff >= module.size)
    {
        return false;
    }
    outRva = static_cast<Rva>(diff);
    return true;
}

[[nodiscard]] const PeSectionInfo* FindSectionInModule(
    const ParsedModuleInfo& module, Address va
) noexcept
{
    if (va < module.baseAddress || module.size == 0 ||
        (va - module.baseAddress) >= module.size)
    {
        return nullptr;
    }
    const auto rva = static_cast<Rva>(va - module.baseAddress);
    for (const auto& sec : module.sections)
    {
        const std::uint32_t span = std::max(sec.virtualSize, sec.rawSize);
        if (span > 0 && rva >= sec.startRva && rva < sec.startRva + span)
        {
            return &sec;
        }
    }
    return nullptr;
}

[[nodiscard]] std::string_view CanonicalReg64Name(std::string_view reg) noexcept
{
    if (reg == "eax" || reg == "rax")
    {
        return "rax";
    }
    if (reg == "ebx" || reg == "rbx")
    {
        return "rbx";
    }
    if (reg == "ecx" || reg == "rcx")
    {
        return "rcx";
    }
    if (reg == "edx" || reg == "rdx")
    {
        return "rdx";
    }
    if (reg == "esi" || reg == "rsi")
    {
        return "rsi";
    }
    if (reg == "edi" || reg == "rdi")
    {
        return "rdi";
    }
    if (reg == "ebp" || reg == "rbp")
    {
        return "rbp";
    }
    if (reg == "esp" || reg == "rsp")
    {
        return "rsp";
    }
    if (reg.size() >= 2 && reg[0] == 'r')
    {
        const bool isR8R9 = (reg[1] >= '8' && reg[1] <= '9');
        const bool isR10R15 =
            (reg.size() >= 3 && reg[1] == '1' && reg[2] >= '0' &&
             reg[2] <= '5');
        if (isR8R9 || isR10R15)
        {
            if (reg.back() == 'd' || reg.back() == 'w' || reg.back() == 'b')
            {
                return reg.substr(0, reg.size() - 1u);
            }
        }
    }
    return reg;
}

[[nodiscard]] bool IsExecutableTarget(
    const ParsedModuleInfo* module, Address va
) noexcept
{
    if (!module)
    {
        return true;
    }
    const PeSectionInfo* sec = FindSectionInModule(*module, va);
    return sec && sec->isExecutable;
}

[[nodiscard]] std::optional<JumpTableScanResult> ValidateJumpTableEntries(
    const IMemorySource& memory, const ParsedModuleInfo* module,
    Address tableAddress, std::uint8_t entrySize, Address entryBase,
    bool signedRel32, Address boundLo, Address boundHi
)
{
    if (tableAddress == 0 || (entrySize != 4u && entrySize != 8u))
    {
        return std::nullopt;
    }

    const std::vector<std::byte> buf =
        memory.ReadMemory(tableAddress, kMaxJumpTableEntries * entrySize);
    if (buf.size() < 2u * entrySize)
    {
        return std::nullopt;
    }

    JumpTableScanResult res;
    res.tableAddress = tableAddress;
    res.entrySize = entrySize;

    for (std::size_t off = 0; off + entrySize <= buf.size(); off += entrySize)
    {
        Address target = 0;
        if (entrySize == 8u)
        {
            std::uint64_t val64 = 0;
            std::memcpy(&val64, buf.data() + off, sizeof(val64));
            target = val64;
        }
        else if (entryBase == 0)
        {
            std::uint32_t val32 = 0;
            std::memcpy(&val32, buf.data() + off, sizeof(val32));
            target = val32;
        }
        else if (signedRel32)
        {
            std::int32_t rel32 = 0;
            std::memcpy(&rel32, buf.data() + off, sizeof(rel32));
            const std::int64_t resolved =
                static_cast<std::int64_t>(entryBase) + rel32;
            if (resolved <= 0)
            {
                break;
            }
            target = static_cast<Address>(resolved);
        }
        else
        {
            std::uint32_t rva32 = 0;
            std::memcpy(&rva32, buf.data() + off, sizeof(rva32));
            target = entryBase + rva32;
        }

        if (target < boundLo || target >= boundHi ||
            !IsExecutableTarget(module, target))
        {
            break;
        }
        res.targets.push_back(target);
    }

    if (res.targets.size() < 2u)
    {
        return std::nullopt;
    }
    return res;
}

void TryPopulateIndexTable(
    const IMemorySource& memory, std::span<const DetailedInsn> detailed,
    std::size_t loadIdx, std::string_view baseReg64,
    std::string_view tableIndexReg64, Address leaBase, Address boundLo,
    Address boundHi, JumpTableScanResult& inOutResult
)
{
    if (inOutResult.targets.empty() || inOutResult.targets.size() > 256u)
    {
        return;
    }

    const std::size_t minIdxScan = (loadIdx > 8u) ? (loadIdx - 8u) : 0u;
    std::size_t movzxIdx = detailed.size();
    InsnOperand idxMemOp{};
    for (std::size_t k = loadIdx; k > minIdxScan; --k)
    {
        const DetailedInsn& insn = detailed[k - 1u];
        if (insn.line.mnemonic == "movzx" && insn.operands.size() == 2u &&
            insn.operands[0].kind == InsnOpKind::Reg &&
            CanonicalReg64Name(insn.operands[0].regName) == tableIndexReg64 &&
            insn.operands[1].kind == InsnOpKind::Mem &&
            insn.operands[1].size == 1u && insn.operands[1].scale == 1 &&
            !insn.operands[1].indexReg.empty() &&
            CanonicalReg64Name(insn.operands[1].baseReg) == baseReg64)
        {
            movzxIdx = k - 1u;
            idxMemOp = insn.operands[1];
            break;
        }
    }
    if (movzxIdx >= detailed.size())
    {
        return;
    }

    const std::int64_t idxAddrSigned =
        static_cast<std::int64_t>(leaBase) + idxMemOp.disp;
    if (idxAddrSigned <= 0)
    {
        return;
    }
    const auto idxTableVa = static_cast<Address>(idxAddrSigned);
    if (idxTableVa < boundLo || idxTableVa >= boundHi)
    {
        return;
    }

    // Отслеживаем регистр индекса через mov/movsxd/movzx обратно до cmp reg,
    // imm.
    std::string_view rawIdxReg64 = CanonicalReg64Name(idxMemOp.indexReg);
    std::uint32_t expectedCount = 0;
    const std::size_t minCmpScan = (movzxIdx > 8u) ? (movzxIdx - 8u) : 0u;
    for (std::size_t k = movzxIdx; k > minCmpScan; --k)
    {
        const DetailedInsn& insn = detailed[k - 1u];
        if ((insn.line.mnemonic == "mov" || insn.line.mnemonic == "movsxd" ||
             insn.line.mnemonic == "movzx") &&
            insn.operands.size() == 2u &&
            insn.operands[0].kind == InsnOpKind::Reg &&
            insn.operands[1].kind == InsnOpKind::Reg &&
            CanonicalReg64Name(insn.operands[0].regName) == rawIdxReg64)
        {
            rawIdxReg64 = CanonicalReg64Name(insn.operands[1].regName);
            continue;
        }
        if (insn.line.mnemonic == "cmp" && insn.operands.size() == 2u &&
            insn.operands[0].kind == InsnOpKind::Reg &&
            CanonicalReg64Name(insn.operands[0].regName) == rawIdxReg64 &&
            insn.operands[1].kind == InsnOpKind::Imm &&
            insn.operands[1].imm > 0 && insn.operands[1].imm < 4096)
        {
            expectedCount =
                static_cast<std::uint32_t>(insn.operands[1].imm) + 1u;
            break;
        }
    }

    const std::size_t caseCount = inOutResult.targets.size();
    const std::size_t maxAvail = static_cast<std::size_t>(boundHi - idxTableVa);
    if (expectedCount > 0 && expectedCount <= maxAvail)
    {
        const std::vector<std::byte> buf =
            memory.ReadMemory(idxTableVa, expectedCount);
        if (buf.size() == expectedCount)
        {
            const bool allValid = std::all_of(
                buf.begin(), buf.end(), [caseCount](std::byte b) noexcept
                { return static_cast<std::uint8_t>(b) < caseCount; }
            );
            if (allValid)
            {
                inOutResult.indexTableAddress = idxTableVa;
                inOutResult.indexTableSize = expectedCount;
                return;
            }
        }
    }

    const std::size_t probeCount = std::min<std::size_t>(maxAvail, 512u);
    const std::vector<std::byte> buf =
        memory.ReadMemory(idxTableVa, probeCount);
    std::uint32_t validLen = 0;
    for (const std::byte b : buf)
    {
        if (static_cast<std::uint8_t>(b) >= caseCount)
        {
            break;
        }
        ++validLen;
    }
    if (validLen >= caseCount)
    {
        inOutResult.indexTableAddress = idxTableVa;
        inOutResult.indexTableSize = validLen;
    }
}

[[nodiscard]] bool IsFreshFunctionPrologue(
    std::span<const DecodedInsn> lines, std::size_t idx, Arch arch
) noexcept
{
    if (idx >= lines.size())
    {
        return false;
    }

    const DecodedInsn& l0 = lines[idx];
    if (arch == Arch::X64)
    {
        if (l0.mnemonic == "push" && l0.operands == "rbp" &&
            idx + 1u < lines.size())
        {
            const DecodedInsn& l1 = lines[idx + 1u];
            if (l1.mnemonic == "mov" && l1.operands == "rbp, rsp")
            {
                return true;
            }
        }
        if ((l0.address & 0xFu) == 0u && l0.mnemonic == "mov" &&
            (l0.operands == "qword ptr [rsp + 8], rbx" ||
             l0.operands == "qword ptr [rsp + 8], rbp" ||
             l0.operands == "qword ptr [rsp + 8], rsi" ||
             l0.operands == "qword ptr [rsp + 8], rdi" ||
             l0.operands == "qword ptr [rsp + 0x10], rbx" ||
             l0.operands == "qword ptr [rsp + 0x10], rbp" ||
             l0.operands == "qword ptr [rsp + 0x10], rsi" ||
             l0.operands == "qword ptr [rsp + 0x10], rdi"))
        {
            return true;
        }
        return false;
    }

    if (l0.mnemonic == "push" && l0.operands == "ebp" &&
        idx + 1u < lines.size())
    {
        const DecodedInsn& l1 = lines[idx + 1u];
        if (l1.mnemonic == "mov" && l1.operands == "ebp, esp")
        {
            return true;
        }
    }

    if (l0.mnemonic == "mov" && l0.operands == "edi, edi" &&
        idx + 2u < lines.size())
    {
        const DecodedInsn& l1 = lines[idx + 1u];
        const DecodedInsn& l2 = lines[idx + 2u];
        if (l1.mnemonic == "push" && l1.operands == "ebp" &&
            l2.mnemonic == "mov" && l2.operands == "ebp, esp")
        {
            return true;
        }
    }

    return false;
}

[[nodiscard]] bool IsInlineHookEntry(
    std::span<const DecodedInsn> allLines, const ParsedModuleInfo* module,
    Address startAddr, std::size_t maxFunctionBytes, Arch arch,
    std::size_t& outResumeIndex
) noexcept
{
    if (allLines.size() < 2u || allLines[0].mnemonic != "jmp" ||
        allLines[0].targetIsIndirect)
    {
        return false;
    }

    const bool isFarOrExternal =
        !allLines[0].targetAddress || *allLines[0].targetAddress < startAddr ||
        *allLines[0].targetAddress >= startAddr + maxFunctionBytes;
    if (!isFarOrExternal)
    {
        return false;
    }

    std::size_t idx = 1u;
    std::size_t paddingBytes = 0u;
    while (idx < allLines.size() && allLines[idx].mnemonic == "nop")
    {
        paddingBytes += allLines[idx].bytes.size();
        if (paddingBytes > 15u)
        {
            return false;
        }
        ++idx;
    }

    if (idx >= allLines.size() || allLines[idx].mnemonic == "int3")
    {
        return false;
    }

    if (module && module->arch == Arch::X64 &&
        allLines[idx].address >= module->baseAddress &&
        (allLines[idx].address - module->baseAddress) < module->size)
    {
        const auto nextRva =
            static_cast<Rva>(allLines[idx].address - module->baseAddress);
        if (const PeRuntimeFunction* rf =
                PeParser::FindRuntimeFunction(*module, nextRva);
            rf && rf->beginRva == nextRva)
        {
            return false;
        }
    }

    const DecodedInsn& nextReal = allLines[idx];
    if (nextReal.bytes.size() == 2u && nextReal.bytes[0] == 0 &&
        nextReal.bytes[1] == 0)
    {
        return false;
    }
    if (nextReal.mnemonic == "jmp" || IsRetMnemonic(nextReal.mnemonic))
    {
        return false;
    }
    if (IsFreshFunctionPrologue(allLines, idx, arch))
    {
        return false;
    }

    outResumeIndex = idx;
    return true;
}

[[nodiscard]] std::optional<Address> VerifyStringXrefInsnAtOperand(
    const Disassembler& disassembler, const ModuleCodeImage& image,
    Address opAddr, Address targetStrVa
)
{
    for (const auto& s : image.Slices())
    {
        if (!s.isExecutable)
        {
            continue;
        }
        const std::uint64_t end64 = s.baseAddress + s.bytes.size();
        if (opAddr >= s.baseAddress && opAddr + 4u <= end64)
        {
            const auto detailed = disassembler.VerifyInsnAtOperand(
                s.bytes, s.baseAddress, opAddr, targetStrVa
            );
            return detailed ? std::optional<Address>(detailed->line.address)
                            : std::nullopt;
        }
    }
    return std::nullopt;
}

[[nodiscard]] std::vector<Address> FindRipRelativeHits(
    const ModuleCodeImage& image, Address targetVa, std::size_t maxHits
)
{
    std::vector<Address> hits;
    for (const auto& slice : image.Slices())
    {
        if (!slice.isExecutable || slice.bytes.size() < 4u)
        {
            continue;
        }
        const auto* raw = slice.bytes.data();
        const std::size_t limit = slice.bytes.size() - 4u;
        for (std::size_t i = 0; i <= limit; ++i)
        {
            const Address nextIp =
                slice.baseAddress + static_cast<Address>(i + 4u);
            const std::int64_t diff = static_cast<std::int64_t>(targetVa) -
                                      static_cast<std::int64_t>(nextIp);
            if (diff < INT32_MIN || diff > INT32_MAX)
            {
                continue;
            }
            std::int32_t disp32 = 0;
            std::memcpy(&disp32, raw + i, sizeof(disp32));
            if (disp32 == static_cast<std::int32_t>(diff))
            {
                hits.push_back(slice.baseAddress + static_cast<Address>(i));
                if (hits.size() >= maxHits)
                {
                    return hits;
                }
            }
        }
    }
    return hits;
}

[[nodiscard]] LocatorEvalResult EvaluateExportLocator(
    const SymbolLocator& loc, const ParsedModuleInfo& module
)
{
    LocatorEvalResult res;
    for (const auto& exp : module.exports)
    {
        if (!exp.isForwarded && exp.hasName && exp.name == loc.anchorText &&
            exp.rva != 0)
        {
            res.candidateRvas.push_back(exp.rva);
        }
    }
    if (res.candidateRvas.size() == 1u)
    {
        res.status = RelocationStatus::Resolved;
        res.resolvedRva = res.candidateRvas.front();
    }
    else if (res.candidateRvas.size() > 1u)
    {
        res.status = RelocationStatus::Ambiguous;
    }
    return res;
}

[[nodiscard]] bool TryShiftAddress(
    Address base, std::int32_t offset, Arch arch, Address& outAddr
) noexcept
{
    const std::int64_t shifted = static_cast<std::int64_t>(base) + offset;
    if (shifted <= 0 ||
        static_cast<std::uint64_t>(shifted) > MaxUserAddress(arch))
    {
        return false;
    }
    outAddr = static_cast<Address>(shifted);
    return true;
}

[[nodiscard]] LocatorEvalResult EvaluateFunctionAobLocator(
    const SymbolLocator& loc, const ParsedModuleInfo& module,
    const ModuleCodeImage& image
)
{
    LocatorEvalResult res;
    const auto matches = image.FindPattern(loc.pattern, 8u, true);
    for (const Address m : matches)
    {
        Address shifted = 0;
        Rva rva = 0;
        if (TryShiftAddress(m, loc.matchOffset, module.arch, shifted) &&
            IsRvaInModule(shifted, module, rva))
        {
            res.candidateRvas.push_back(rva);
        }
    }
    if (res.candidateRvas.size() == 1u)
    {
        res.status = RelocationStatus::Resolved;
        res.resolvedRva = res.candidateRvas.front();
    }
    else if (res.candidateRvas.size() > 1u)
    {
        res.status = RelocationStatus::Ambiguous;
    }
    return res;
}

[[nodiscard]] LocatorEvalResult EvaluateCodeXrefAobLocator(
    const SymbolLocator& loc, const ParsedModuleInfo& module,
    const ModuleCodeImage& image
)
{
    LocatorEvalResult res;
    if (loc.operandOffset + 4u > loc.pattern.bytes.size())
    {
        return res;
    }

    const auto matches = image.FindPattern(loc.pattern, 8u, true);
    std::unordered_set<Rva> uniqueTargets;

    for (const Address m : matches)
    {
        const std::vector<std::byte> raw =
            image.ReadBytes(m + loc.operandOffset, sizeof(std::uint32_t));
        if (raw.size() < sizeof(std::uint32_t))
        {
            continue;
        }

        Address targetVa = 0;
        if (loc.operandIsRelative)
        {
            std::int32_t rel32 = 0;
            std::memcpy(&rel32, raw.data(), sizeof(rel32));
            if (!TryShiftAddress(
                    m + loc.insnEndOffset, rel32, module.arch, targetVa
                ))
            {
                continue;
            }
        }
        else
        {
            std::uint32_t abs32 = 0;
            std::memcpy(&abs32, raw.data(), sizeof(abs32));
            targetVa = abs32;
        }

        Rva rva = 0;
        if (IsRvaInModule(targetVa, module, rva) &&
            uniqueTargets.insert(rva).second)
        {
            res.candidateRvas.push_back(rva);
        }
    }

    if (res.candidateRvas.size() == 1u)
    {
        res.status = RelocationStatus::Resolved;
        res.resolvedRva = res.candidateRvas.front();
    }
    else if (res.candidateRvas.size() > 1u)
    {
        res.status = RelocationStatus::Ambiguous;
    }
    return res;
}

[[nodiscard]] LocatorEvalResult EvaluateStringXrefLocator(
    const SymbolLocator& loc, const ParsedModuleInfo& module,
    const ModuleCodeImage& image, const Disassembler& disassembler,
    const IFunctionBoundsResolver* boundsResolver
)
{
    LocatorEvalResult res;
    if (loc.anchorText.empty())
    {
        return res;
    }

    BytePattern strPat;
    strPat.bytes.reserve(loc.anchorText.size() + 1u);
    strPat.mask.assign(loc.anchorText.size() + 1u, 1u);
    for (const char ch : loc.anchorText)
    {
        strPat.bytes.push_back(static_cast<std::uint8_t>(ch));
    }
    strPat.bytes.push_back(0u);

    const auto strMatches = image.FindPattern(strPat, 4u, false);
    if (strMatches.size() != 1u)
    {
        return res;
    }

    const Address targetStrVa = strMatches.front();
    std::vector<Address> rawHits;
    if (module.arch == Arch::X64)
    {
        rawHits = FindRipRelativeHits(image, targetStrVa, 128u);
    }
    else
    {
        const auto targetStrVa32 = static_cast<std::uint32_t>(targetStrVa);
        BytePattern vaPat;
        vaPat.bytes.resize(sizeof(targetStrVa32));
        vaPat.mask.assign(sizeof(targetStrVa32), 1u);
        std::memcpy(vaPat.bytes.data(), &targetStrVa32, sizeof(targetStrVa32));
        rawHits = image.FindPattern(vaPat, 128u, true);
    }

    if (rawHits.empty())
    {
        return res;
    }

    std::unordered_set<Rva> uniqueFuncs;
    for (const Address hitVa : rawHits)
    {
        const auto insnVa = VerifyStringXrefInsnAtOperand(
            disassembler, image, hitVa, targetStrVa
        );
        if (!insnVa)
        {
            continue;
        }
        const ModuleCodeImageSource imageSource(image);
        const Address fnVa =
            boundsResolver
                ? boundsResolver->FindProbableFunctionStartVa(*insnVa)
                : FunctionAnalyzer::FindProbableFunctionStart(
                      imageSource, disassembler, &module, module.arch, *insnVa
                  );
        Rva rva = 0;
        if (fnVa != 0 && IsRvaInModule(fnVa, module, rva) &&
            uniqueFuncs.insert(rva).second)
        {
            res.candidateRvas.push_back(rva);
        }
    }

    if (res.candidateRvas.size() == 1u)
    {
        res.status = RelocationStatus::Resolved;
        res.resolvedRva = res.candidateRvas.front();
    }
    else if (res.candidateRvas.size() > 1u)
    {
        res.status = RelocationStatus::Ambiguous;
    }
    return res;
}

[[nodiscard]] LocatorEvalResult EvaluateInsideFunctionLocator(
    const SymbolLocator& loc, const ParsedModuleInfo& module,
    const ModuleCodeImage& image, const RelocatedFuncRange& parentRange
)
{
    LocatorEvalResult res;
    if (parentRange.newStartRva == 0)
    {
        res.status = RelocationStatus::Deferred;
        return res;
    }

    const Address startVa = module.baseAddress + parentRange.newStartRva;
    const Address endVa = (parentRange.newEndRva > parentRange.newStartRva)
                              ? (module.baseAddress + parentRange.newEndRva)
                              : (startVa + 0x2000u);

    const auto matches =
        image.FindPatternInRange(loc.pattern, startVa, endVa, 8u);
    for (const Address m : matches)
    {
        Address shifted = 0;
        Rva rva = 0;
        if (TryShiftAddress(m, loc.matchOffset, module.arch, shifted) &&
            IsRvaInModule(shifted, module, rva))
        {
            res.candidateRvas.push_back(rva);
        }
    }

    if (res.candidateRvas.size() == 1u)
    {
        res.status = RelocationStatus::Resolved;
        res.resolvedRva = res.candidateRvas.front();
    }
    else if (res.candidateRvas.size() > 1u)
    {
        res.status = RelocationStatus::Ambiguous;
    }
    return res;
}

}  // namespace

std::optional<JumpTableScanResult> FunctionAnalyzer::TryResolveJumpTable(
    const IMemorySource& memory, const Disassembler& disassembler,
    const ParsedModuleInfo* module, Arch arch,
    std::span<const DecodedInsn> contextWindow, std::size_t jmpIndex,
    Address boundLo, Address boundHi
)
{
    if (jmpIndex >= contextWindow.size())
    {
        return std::nullopt;
    }

    const DecodedInsn& jmpInsn = contextWindow[jmpIndex];
    if (jmpInsn.mnemonic != "jmp")
    {
        return std::nullopt;
    }

    if (jmpInsn.jumpTableAddress)
    {
        const std::uint8_t entrySize = (arch == Arch::X64) ? 8u : 4u;
        return ValidateJumpTableEntries(
            memory, module, *jmpInsn.jumpTableAddress, entrySize, 0u, false,
            boundLo, boundHi
        );
    }

    if (arch != Arch::X64 || jmpInsn.targetAddress.has_value() ||
        jmpInsn.targetIsIndirect)
    {
        return std::nullopt;
    }

    const Address jmpEnd =
        jmpInsn.address + static_cast<Address>(jmpInsn.bytes.size());
    const Address probeBase =
        (jmpInsn.address > boundLo + 256u) ? (jmpInsn.address - 256u) : boundLo;
    if (jmpEnd <= probeBase)
    {
        return std::nullopt;
    }

    const std::vector<std::byte> buf = memory.ReadMemory(
        probeBase, static_cast<std::size_t>(jmpEnd - probeBase)
    );
    if (buf.empty())
    {
        return std::nullopt;
    }

    const Address alignedStart =
        disassembler.FindAlignedBackwardStart(buf, probeBase, jmpInsn.address);
    const std::size_t startOff =
        (alignedStart >= probeBase && alignedStart <= jmpInsn.address)
            ? static_cast<std::size_t>(alignedStart - probeBase)
            : 0u;
    const auto detailed = disassembler.DisassembleDetailed(
        std::span<const std::byte>(buf).subspan(startOff),
        probeBase + static_cast<Address>(startOff), 128u
    );
    if (detailed.empty() || detailed.back().line.address != jmpInsn.address)
    {
        return std::nullopt;
    }

    const DetailedInsn& lastJmp = detailed.back();
    if (!lastJmp.isUncondJump || lastJmp.operands.size() != 1u ||
        lastJmp.operands[0].kind != InsnOpKind::Reg)
    {
        return std::nullopt;
    }

    std::size_t loadIdx = detailed.size();
    InsnOperand tableMemOp{};
    const std::size_t minScan =
        (detailed.size() > 32u) ? (detailed.size() - 32u) : 0u;
    for (std::size_t k = detailed.size() - 1u; k > minScan; --k)
    {
        const DetailedInsn& insn = detailed[k - 1u];
        if ((insn.line.mnemonic == "mov" || insn.line.mnemonic == "movsxd") &&
            insn.operands.size() == 2u &&
            insn.operands[1].kind == InsnOpKind::Mem &&
            insn.operands[1].scale == 4 && !insn.operands[1].indexReg.empty() &&
            !insn.operands[1].baseReg.empty())
        {
            loadIdx = k - 1u;
            tableMemOp = insn.operands[1];
            break;
        }
    }
    if (loadIdx >= detailed.size())
    {
        return std::nullopt;
    }

    const std::string_view baseReg64 = CanonicalReg64Name(tableMemOp.baseReg);
    std::optional<Address> leaTarget;
    for (std::size_t k = loadIdx; k > minScan; --k)
    {
        const DetailedInsn& insn = detailed[k - 1u];
        if (insn.line.mnemonic == "lea" && insn.operands.size() == 2u &&
            insn.operands[0].kind == InsnOpKind::Reg &&
            CanonicalReg64Name(insn.operands[0].regName) == baseReg64 &&
            insn.line.targetAddress)
        {
            leaTarget = *insn.line.targetAddress;
            break;
        }
    }

    const std::string_view indexReg64 = CanonicalReg64Name(tableMemOp.indexReg);
    if (leaTarget)
    {
        if (tableMemOp.disp != 0)
        {
            const std::int64_t tableSigned =
                static_cast<std::int64_t>(*leaTarget) + tableMemOp.disp;
            if (tableSigned > 0)
            {
                if (auto res = ValidateJumpTableEntries(
                        memory, module, static_cast<Address>(tableSigned), 4u,
                        *leaTarget, false, boundLo, boundHi
                    ))
                {
                    TryPopulateIndexTable(
                        memory, detailed, loadIdx, baseReg64, indexReg64,
                        *leaTarget, boundLo, boundHi, *res
                    );
                    return res;
                }
            }
        }
        else
        {
            if (auto res = ValidateJumpTableEntries(
                    memory, module, *leaTarget, 4u, *leaTarget, true, boundLo,
                    boundHi
                ))
            {
                TryPopulateIndexTable(
                    memory, detailed, loadIdx, baseReg64, indexReg64,
                    *leaTarget, boundLo, boundHi, *res
                );
                return res;
            }
            if (module && *leaTarget >= module->baseAddress)
            {
                if (auto res = ValidateJumpTableEntries(
                        memory, module, *leaTarget, 4u, module->baseAddress,
                        false, boundLo, boundHi
                    ))
                {
                    TryPopulateIndexTable(
                        memory, detailed, loadIdx, baseReg64, indexReg64,
                        *leaTarget, boundLo, boundHi, *res
                    );
                    return res;
                }
            }
        }
    }

    if (module && tableMemOp.disp >= 0x1000LL &&
        static_cast<std::uint64_t>(tableMemOp.disp) < module->size)
    {
        const Address candidateTableVa =
            module->baseAddress + static_cast<Rva>(tableMemOp.disp);
        if (auto res = ValidateJumpTableEntries(
                memory, module, candidateTableVa, 4u, module->baseAddress,
                false, boundLo, boundHi
            ))
        {
            return res;
        }
    }

    return std::nullopt;
}

AnalyzedFunctionResult FunctionAnalyzer::AnalyzeFunction(
    const IMemorySource& memory, const Disassembler& disassembler,
    const ParsedModuleInfo* module, Arch arch, Address startAddr,
    FunctionAnalysisOptions options
)
{
    AnalyzedFunctionResult result;
    result.startAddress = startAddr;
    if (startAddr == 0)
    {
        return result;
    }

    constexpr std::size_t kMaxExactFunctionBytes = 1024u * 1024u;
    const std::size_t effectiveMaxBytes =
        options.exactBounds
            ? std::max(options.maxFunctionBytes, kMaxExactFunctionBytes)
            : options.maxFunctionBytes;
    const Address maxUser = MaxUserAddress(arch);
    Address upperLimit = startAddr + effectiveMaxBytes;
    if (upperLimit < startAddr || upperLimit > maxUser)
    {
        upperLimit = maxUser;
    }
    if (module)
    {
        if (const PeSectionInfo* sec = FindSectionInModule(*module, startAddr))
        {
            const std::uint64_t secEnd64 =
                sec->startVa + std::max(sec->virtualSize, sec->rawSize);
            const Address secEnd = (secEnd64 > maxUser) ? maxUser : secEnd64;
            if (secEnd > startAddr && secEnd < upperLimit)
            {
                upperLimit = secEnd;
            }
        }
    }
    if (options.upperOverride > startAddr && options.upperOverride < upperLimit)
    {
        upperLimit = options.upperOverride;
    }

    Address cursor = startAddr;
    Address maxBranchTarget = startAddr;
    bool prevWasCallOrTerm = false;
    bool prevWasStrictTerm = false;
    bool startsWithInlineHook = false;
    std::size_t consecutiveZeroAdd = 0u;
    std::size_t consecutiveInt3 = 0u;

    while (cursor < upperLimit && result.lines.size() < options.maxInstructions)
    {
        const std::size_t remainingBudget =
            static_cast<std::size_t>(upperLimit - cursor);
        const std::size_t chunkReadSize =
            std::min(kFunctionChunkBytes, remainingBudget);
        if (chunkReadSize == 0u)
        {
            break;
        }

        const std::vector<std::byte> codeBuf =
            memory.ReadMemory(cursor, chunkReadSize);
        if (codeBuf.empty())
        {
            break;
        }

        const std::size_t remainingInsnBudget =
            options.maxInstructions - result.lines.size();
        auto chunkLines =
            disassembler.Disassemble(codeBuf, cursor, remainingInsnBudget);
        if (chunkLines.empty())
        {
            break;
        }

        std::size_t hookResumeIndex = 0u;
        if (!options.exactBounds && result.lines.empty())
        {
            startsWithInlineHook = IsInlineHookEntry(
                chunkLines, module, startAddr, options.maxFunctionBytes, arch,
                hookResumeIndex
            );
        }

        const bool keepTailOverlap = (codeBuf.size() == chunkReadSize) &&
                                     (remainingBudget > chunkReadSize);
        const Address safeChunkLimit =
            keepTailOverlap
                ? (cursor + static_cast<Address>(chunkReadSize - 16u))
                : 0u;

        bool stopAnalysis = false;
        for (std::size_t i = 0; i < chunkLines.size(); ++i)
        {
            auto& line = chunkLines[i];
            if (keepTailOverlap && !result.lines.empty() &&
                line.address >= safeChunkLimit)
            {
                break;
            }
            if (options.upperOverride > startAddr &&
                line.address >= options.upperOverride)
            {
                result.reachedEnd = true;
                stopAnalysis = true;
                break;
            }

            if (options.exactBounds)
            {
                result.lines.push_back(std::move(line));
                continue;
            }

            if (line.bytes.size() == 2u && line.bytes[0] == 0 &&
                line.bytes[1] == 0)
            {
                ++consecutiveZeroAdd;
                if (consecutiveZeroAdd >= 6u && !result.lines.empty())
                {
                    for (std::size_t k = 1u;
                         k < consecutiveZeroAdd && !result.lines.empty(); ++k)
                    {
                        result.lines.pop_back();
                    }
                    result.reachedEnd = true;
                    stopAnalysis = true;
                    break;
                }
            }
            else
            {
                consecutiveZeroAdd = 0u;
            }

            if (line.mnemonic == "int3")
            {
                ++consecutiveInt3;
                const std::size_t minSafeLines =
                    startsWithInlineHook ? (hookResumeIndex + 1u) : 2u;
                if (consecutiveInt3 >= 2u &&
                    result.lines.size() >= minSafeLines &&
                    line.address >= maxBranchTarget)
                {
                    for (std::size_t k = 1u;
                         k < consecutiveInt3 && !result.lines.empty(); ++k)
                    {
                        result.lines.pop_back();
                    }
                    result.reachedEnd = true;
                    stopAnalysis = true;
                    break;
                }
            }
            else
            {
                consecutiveInt3 = 0u;
            }

            if ((line.mnemonic == "int3" || line.mnemonic == "nop") &&
                !result.lines.empty() && line.address >= maxBranchTarget &&
                prevWasCallOrTerm)
            {
                result.reachedEnd = true;
                stopAnalysis = true;
                break;
            }

            if (i > 0 && !result.lines.empty() &&
                line.address >= maxBranchTarget && prevWasCallOrTerm &&
                IsFreshFunctionPrologue(chunkLines, i, arch))
            {
                result.reachedEnd = true;
                stopAnalysis = true;
                break;
            }

            const bool isEntryThunkInt3 =
                result.lines.empty() && !startsWithInlineHook &&
                line.mnemonic == "jmp" && !line.targetIsIndirect &&
                i + 1u < chunkLines.size() &&
                chunkLines[i + 1u].mnemonic == "int3";

            if (!isEntryThunkInt3 && !line.mnemonic.empty() &&
                line.mnemonic[0] == 'j' && !line.targetIsIndirect &&
                line.targetAddress)
            {
                const Address target = *line.targetAddress;
                if (target >= startAddr && target < upperLimit &&
                    target > maxBranchTarget)
                {
                    maxBranchTarget = target;
                }
            }

            bool hasJumpTableTargets = false;
            if (line.mnemonic == "jmp")
            {
                if (const auto jt = TryResolveJumpTable(
                        memory, disassembler, module, arch, chunkLines, i,
                        startAddr, upperLimit
                    ))
                {
                    hasJumpTableTargets = true;
                    for (const Address target : jt->targets)
                    {
                        if (target > maxBranchTarget)
                        {
                            maxBranchTarget = target;
                        }
                    }
                }
            }

            const bool isRet = IsRetMnemonic(line.mnemonic);
            const bool isFatalTrap =
                (line.mnemonic == "ud2" || line.mnemonic == "hlt" ||
                 (line.mnemonic == "int" && line.operands == "0x29"));
            const bool isUncondJmp = (line.mnemonic == "jmp");
            const bool isTailJump =
                isEntryThunkInt3 ||
                (isUncondJmp && !hasJumpTableTargets &&
                 (!line.targetAddress || *line.targetAddress < startAddr ||
                  *line.targetAddress >= upperLimit));

            prevWasCallOrTerm =
                (line.mnemonic == "call" || isRet || isFatalTrap ||
                 isUncondJmp);
            if (line.mnemonic != "int3")
            {
                prevWasStrictTerm = (isRet || isFatalTrap || isUncondJmp);
            }

            const Address addr = line.address;
            const bool isFirstInsn = result.lines.empty();
            result.lines.push_back(std::move(line));

            if (isFirstInsn && startsWithInlineHook)
            {
                for (std::size_t pad = 1u; pad < hookResumeIndex; ++pad)
                {
                    result.lines.push_back(std::move(chunkLines[pad]));
                }
                prevWasCallOrTerm = false;
                prevWasStrictTerm = false;
                i = hookResumeIndex - 1u;
                continue;
            }

            if ((isRet || isFatalTrap || isTailJump) && addr >= maxBranchTarget)
            {
                result.reachedEnd = true;
                stopAnalysis = true;
                break;
            }
        }

        if (stopAnalysis)
        {
            break;
        }

        const auto& lastChunkLine = result.lines.back();
        const Address nextCursor =
            lastChunkLine.address +
            static_cast<Address>(lastChunkLine.bytes.size());
        if (nextCursor <= cursor)
        {
            break;
        }
        cursor = nextCursor;

        if (options.upperOverride > startAddr &&
            cursor >= options.upperOverride)
        {
            result.reachedEnd = true;
            break;
        }

        if (codeBuf.size() < chunkReadSize)
        {
            break;
        }
    }

    if (!result.lines.empty())
    {
        const auto& last = result.lines.back();
        result.endAddress =
            last.address + static_cast<Address>(last.bytes.size());
    }
    return result;
}

Address FunctionAnalyzer::FindProbableFunctionStart(
    const IMemorySource& memory, const Disassembler& disassembler,
    const ParsedModuleInfo* module, Arch arch, Address address
)
{
    if (address == 0)
    {
        return 0;
    }

    if (module && module->arch == Arch::X64 && address >= module->baseAddress &&
        (address - module->baseAddress) < module->size)
    {
        const auto addrRva = static_cast<Rva>(address - module->baseAddress);
        if (const PeRuntimeFunction* rt =
                PeParser::FindRuntimeFunction(*module, addrRva))
        {
            return module->baseAddress + rt->primaryBeginRva;
        }
    }

    Address lowerBound = (address > 8192u) ? (address - 8192u) : 0x10000u;
    if (module)
    {
        if (module->baseAddress > lowerBound)
        {
            lowerBound = module->baseAddress;
        }
        if (const PeSectionInfo* sec = FindSectionInModule(*module, address))
        {
            if (!sec->isExecutable)
            {
                return 0;
            }
            if (sec->startVa > lowerBound)
            {
                lowerBound = sec->startVa;
            }
        }
    }
    if (lowerBound > address)
    {
        return address;
    }

    const std::size_t readLen =
        static_cast<std::size_t>(address - lowerBound) + 16u;
    const std::vector<std::byte> buf = memory.ReadMemory(lowerBound, readLen);
    if (buf.size() <= static_cast<std::size_t>(address - lowerBound))
    {
        return address;
    }

    const std::size_t targetOff =
        static_cast<std::size_t>(address - lowerBound);
    auto byteAt = [&](std::size_t idx) noexcept -> std::uint8_t
    { return static_cast<std::uint8_t>(buf[idx]); };

    auto sliceContainsAddress = [&](Address cand) -> bool
    {
        const auto slice =
            AnalyzeFunction(memory, disassembler, module, arch, cand);
        if (slice.lines.empty() || address < slice.startAddress ||
            address >= slice.endAddress)
        {
            return false;
        }
        return std::any_of(
            slice.lines.begin(), slice.lines.end(),
            [address](const DecodedInsn& l) { return l.address == address; }
        );
    };

    if (module)
    {
        const PeExportEntry* nearestExp = nullptr;
        for (const auto& exp : module->exports)
        {
            if (!exp.isForwarded && exp.va >= lowerBound && exp.va <= address &&
                (address - exp.va) <= 0x4000u)
            {
                if (!nearestExp || exp.va > nearestExp->va)
                {
                    nearestExp = &exp;
                }
            }
        }
        if (nearestExp && sliceContainsAddress(nearestExp->va))
        {
            return nearestExp->va;
        }
    }

    std::vector<Address> strongCandidates;
    std::vector<Address> alignedCandidates;

    for (std::size_t i = targetOff + 1u; i > 0; --i)
    {
        const std::size_t off = i - 1u;
        const Address cand = lowerBound + static_cast<Address>(off);
        const std::uint8_t b0 = byteAt(off);
        if (b0 == 0xCCu || b0 == 0x90u)
        {
            continue;
        }

        bool isKnownPrologue = false;
        if (arch == Arch::X64)
        {
            const bool isAlignedCand = ((cand & 0xFu) == 0u);
            const bool hasBoundaryBefore =
                (off > 0 &&
                 (byteAt(off - 1u) == 0xCCu || byteAt(off - 1u) == 0x90u ||
                  byteAt(off - 1u) == 0xC3u));
            const bool isHomeReg =
                (off + 5u <= buf.size() && b0 == 0x48u &&
                 byteAt(off + 1u) == 0x89u &&
                 (byteAt(off + 2u) == 0x4Cu || byteAt(off + 2u) == 0x54u ||
                  byteAt(off + 2u) == 0x5Cu || byteAt(off + 2u) == 0x6Cu ||
                  byteAt(off + 2u) == 0x74u || byteAt(off + 2u) == 0x7Cu) &&
                 byteAt(off + 3u) == 0x24u);
            const bool isSaveFrame =
                (off + 4u <= buf.size() &&
                 ((b0 == 0x40u &&
                   (byteAt(off + 1u) == 0x53u || byteAt(off + 1u) == 0x55u ||
                    byteAt(off + 1u) == 0x56u || byteAt(off + 1u) == 0x57u)) ||
                  (b0 == 0x48u &&
                   (byteAt(off + 1u) == 0x83u || byteAt(off + 1u) == 0x81u) &&
                   byteAt(off + 2u) == 0xECu) ||
                  (b0 == 0x48u && byteAt(off + 1u) == 0x8Bu &&
                   byteAt(off + 2u) == 0xC4u)));
            const bool isPlainSavePush =
                (off + 4u <= buf.size() &&
                 (b0 == 0x53u || b0 == 0x55u || b0 == 0x56u || b0 == 0x57u) &&
                 byteAt(off + 1u) == 0x48u &&
                 (byteAt(off + 2u) == 0x83u || byteAt(off + 2u) == 0x81u ||
                  byteAt(off + 2u) == 0x8Bu));
            isKnownPrologue = (isAlignedCand || hasBoundaryBefore) &&
                              (isHomeReg || isSaveFrame || isPlainSavePush);
        }
        else
        {
            const bool isPushEbpPrologue =
                (off + 3u <= buf.size() && b0 == 0x55u &&
                 ((byteAt(off + 1u) == 0x8Bu && byteAt(off + 2u) == 0xECu) ||
                  (byteAt(off + 1u) == 0x89u && byteAt(off + 2u) == 0xE5u)));
            const bool isHotpatchPrologue =
                (off + 5u <= buf.size() && b0 == 0x8Bu &&
                 byteAt(off + 1u) == 0xFFu && byteAt(off + 2u) == 0x55u &&
                 byteAt(off + 3u) == 0x8Bu && byteAt(off + 4u) == 0xECu);
            isKnownPrologue = isPushEbpPrologue || isHotpatchPrologue;
        }

        const bool realInt3Boundary =
            (off > 0 && byteAt(off - 1u) == 0xCCu) &&
            (((cand & 0xFu) == 0u) ||
             (off >= 2u &&
              (byteAt(off - 2u) == 0xCCu || byteAt(off - 2u) == 0xC3u)) ||
             (off >= 4u && byteAt(off - 4u) == 0xC2u));
        const bool alignedAfterTerm =
            ((cand & 0xFu) == 0u) && off > 0 &&
            (byteAt(off - 1u) == 0xCCu || byteAt(off - 1u) == 0x90u ||
             byteAt(off - 1u) == 0xC3u ||
             (off >= 3u && byteAt(off - 3u) == 0xC2u));

        if (isKnownPrologue || realInt3Boundary || alignedAfterTerm)
        {
            strongCandidates.push_back(cand);
        }
        else if (
            (off > 0 && byteAt(off - 1u) == 0xCCu) ||
            (arch == Arch::X64 && (cand & 0xFu) == 0u && b0 == 0xE9u)
        )
        {
            alignedCandidates.push_back(cand);
        }
    }

    auto isX64SubRspCandidate = [&](Address cand) noexcept -> bool
    {
        if (arch != Arch::X64 || cand < lowerBound)
        {
            return false;
        }
        const std::size_t off = static_cast<std::size_t>(cand - lowerBound);
        return off + 3u <= buf.size() && byteAt(off) == 0x48u &&
               (byteAt(off + 1u) == 0x83u || byteAt(off + 1u) == 0x81u) &&
               byteAt(off + 2u) == 0xECu;
    };

    for (std::size_t idx = 0; idx < strongCandidates.size() && idx < 10u; ++idx)
    {
        const Address cand = strongCandidates[idx];
        if (!sliceContainsAddress(cand))
        {
            continue;
        }
        if (isX64SubRspCandidate(cand))
        {
            Address outermost = cand;
            for (std::size_t back = idx + 1u;
                 back < strongCandidates.size() && back < 10u; ++back)
            {
                const Address earlier = strongCandidates[back];
                if (cand - earlier > 32u)
                {
                    break;
                }
                if (sliceContainsAddress(earlier))
                {
                    outermost = earlier;
                }
            }
            return outermost;
        }
        return cand;
    }
    for (std::size_t idx = 0; idx < alignedCandidates.size() && idx < 8u; ++idx)
    {
        if (sliceContainsAddress(alignedCandidates[idx]))
        {
            return alignedCandidates[idx];
        }
    }

    return address;
}

RelocationOutput SymbolRelocator::RelocateModule(
    const ParsedModuleInfo& module,
    const ModuleFingerprint& previousFingerprint,
    std::vector<SymbolEntry> entries, const IMemorySource& memory,
    const Disassembler& disassembler,
    const IFunctionBoundsResolver* boundsResolver, RelocationOptions options
)
{
    const auto t0 = std::chrono::steady_clock::now();

    RelocationOutput output;
    output.report.moduleName = module.name;
    output.report.previousFingerprint = previousFingerprint;
    output.report.currentFingerprint = module.fingerprint;

    if (module.baseAddress == 0 || entries.empty())
    {
        return output;
    }

    const ModuleCodeImage image =
        ModuleCodeImage::Capture(memory, module, false);
    if (image.Empty())
    {
        return output;
    }

    std::vector<SymbolEntry> pass1Entries;
    std::vector<SymbolEntry> pass2Entries;
    pass1Entries.reserve(entries.size());

    for (auto& entry : entries)
    {
        if (IsInsideFunctionEntry(entry))
        {
            pass2Entries.push_back(std::move(entry));
        }
        else
        {
            pass1Entries.push_back(std::move(entry));
        }
    }

    std::unordered_map<Rva, RelocatedFuncRange> relocatedFuncMap;
    std::vector<Rva> resolvedFuncRvas;

    for (auto& entry : pass1Entries)
    {
        const Rva oldRva = entry.rva;
        RelocationItemReport item{
            .oldRva = oldRva,
            .newRva = 0,
            .newEndRva = 0,
            .name = entry.name,
            .isFunction = entry.isFunction,
            .status = RelocationStatus::Missing
        };

        std::optional<LocatorKind> matchedKind;
        std::vector<Rva> ambiguousCandidates;
        Rva resolvedRva = 0;

        auto tryEvaluateKind = [&](LocatorKind kind) -> bool
        {
            for (const auto& loc : entry.locators)
            {
                if (loc.kind != kind)
                {
                    continue;
                }
                LocatorEvalResult eval;
                switch (kind)
                {
                    case LocatorKind::ExportName:
                        eval = EvaluateExportLocator(loc, module);
                        break;
                    case LocatorKind::FunctionAob:
                        eval = EvaluateFunctionAobLocator(loc, module, image);
                        break;
                    case LocatorKind::CodeXrefAob:
                        eval = EvaluateCodeXrefAobLocator(loc, module, image);
                        break;
                    case LocatorKind::StringXref:
                        eval = EvaluateStringXrefLocator(
                            loc, module, image, disassembler, boundsResolver
                        );
                        break;
                    case LocatorKind::InsideFunctionAob:
                        break;
                }

                if (eval.status == RelocationStatus::Resolved)
                {
                    resolvedRva = eval.resolvedRva;
                    matchedKind = kind;
                    return true;
                }
                if (eval.status == RelocationStatus::Ambiguous &&
                    ambiguousCandidates.empty())
                {
                    ambiguousCandidates = std::move(eval.candidateRvas);
                }
            }
            return false;
        };

        const bool found = tryEvaluateKind(LocatorKind::ExportName) ||
                           tryEvaluateKind(LocatorKind::FunctionAob) ||
                           tryEvaluateKind(LocatorKind::CodeXrefAob) ||
                           tryEvaluateKind(LocatorKind::StringXref);

        if (found)
        {
            entry.rva = resolvedRva;
            entry.address = module.baseAddress + resolvedRva;
            entry.endRva = 0;
            entry.endAddress = 0;

            item.newRva = resolvedRva;
            item.matchedBy = matchedKind;
            item.candidateCount = 1u;
            item.status = (oldRva != 0 && resolvedRva == oldRva)
                              ? RelocationStatus::Unchanged
                              : RelocationStatus::Resolved;
            if (item.status == RelocationStatus::Unchanged)
            {
                ++output.report.unchangedCount;
            }
            else
            {
                ++output.report.resolvedCount;
            }

            if (entry.isFunction)
            {
                if (oldRva != 0)
                {
                    relocatedFuncMap[oldRva] = RelocatedFuncRange{
                        .newStartRva = resolvedRva, .newEndRva = 0
                    };
                }
                resolvedFuncRvas.push_back(resolvedRva);
            }

            output.resolvedEntries.push_back(std::move(entry));
        }
        else if (!ambiguousCandidates.empty())
        {
            item.status = RelocationStatus::Ambiguous;
            item.candidateCount =
                static_cast<std::uint32_t>(ambiguousCandidates.size());
            item.candidateRvas = std::move(ambiguousCandidates);
            ++output.report.ambiguousCount;
            output.unresolvedEntries.push_back(std::move(entry));
        }
        else
        {
            item.status = RelocationStatus::Missing;
            ++output.report.missingCount;
            output.unresolvedEntries.push_back(std::move(entry));
        }

        output.report.items.push_back(std::move(item));
    }

    if (options.computeFunctionEndRvas || !pass2Entries.empty())
    {
        std::sort(resolvedFuncRvas.begin(), resolvedFuncRvas.end());
        resolvedFuncRvas.erase(
            std::unique(resolvedFuncRvas.begin(), resolvedFuncRvas.end()),
            resolvedFuncRvas.end()
        );

        std::unordered_set<Rva> neededParentStarts;
        if (!options.computeFunctionEndRvas)
        {
            for (const auto& entry : pass2Entries)
            {
                for (const auto& loc : entry.locators)
                {
                    if (loc.kind == LocatorKind::InsideFunctionAob)
                    {
                        if (const auto pIt =
                                relocatedFuncMap.find(loc.parentFunctionRva);
                            pIt != relocatedFuncMap.end())
                        {
                            neededParentStarts.insert(pIt->second.newStartRva);
                        }
                    }
                }
            }
        }

        std::unordered_map<Rva, Rva> analyzedEndByNewRva;
        for (std::size_t i = 0; i < resolvedFuncRvas.size(); ++i)
        {
            const Rva fnRva = resolvedFuncRvas[i];
            if (!options.computeFunctionEndRvas &&
                !neededParentStarts.contains(fnRva))
            {
                continue;
            }

            const Rva nextFnRva = (i + 1u < resolvedFuncRvas.size())
                                      ? resolvedFuncRvas[i + 1u]
                                      : 0u;
            const Address fnVa = module.baseAddress + fnRva;

            Rva endRva = 0;
            if (boundsResolver)
            {
                if (const auto endVa = boundsResolver->FindFunctionEndVa(fnVa);
                    endVa && *endVa > fnVa &&
                    (*endVa - module.baseAddress) <= module.size)
                {
                    endRva = static_cast<Rva>(*endVa - module.baseAddress);
                }
            }
            else
            {
                const ModuleCodeImageSource imageSource(image);
                const Address upperVa =
                    (nextFnRva > fnRva) ? (module.baseAddress + nextFnRva) : 0u;
                const auto bounds = FunctionAnalyzer::AnalyzeFunction(
                    imageSource, disassembler, &module, module.arch, fnVa,
                    FunctionAnalysisOptions{.upperOverride = upperVa}
                );
                if (bounds.reachedEnd && bounds.endAddress > fnVa &&
                    (bounds.endAddress - module.baseAddress) <= module.size)
                {
                    endRva = static_cast<Rva>(
                        bounds.endAddress - module.baseAddress
                    );
                }
            }

            if (endRva != 0 && nextFnRva > fnRva && endRva > nextFnRva)
            {
                endRva = nextFnRva;
            }
            analyzedEndByNewRva[fnRva] = endRva;
        }

        if (options.computeFunctionEndRvas)
        {
            for (auto& resolved : output.resolvedEntries)
            {
                if (!resolved.isFunction)
                {
                    continue;
                }
                if (const auto endIt = analyzedEndByNewRva.find(resolved.rva);
                    endIt != analyzedEndByNewRva.end())
                {
                    resolved.endRva = endIt->second;
                    resolved.endAddress =
                        (resolved.endRva != 0)
                            ? (module.baseAddress + resolved.endRva)
                            : 0u;
                }
            }

            for (auto& item : output.report.items)
            {
                if (item.isFunction && item.newRva != 0)
                {
                    if (const auto endIt =
                            analyzedEndByNewRva.find(item.newRva);
                        endIt != analyzedEndByNewRva.end())
                    {
                        item.newEndRva = endIt->second;
                    }
                }
            }
        }

        for (auto& [oldFuncRva, range] : relocatedFuncMap)
        {
            Rva boundEndRva = 0;
            if (const auto endIt = analyzedEndByNewRva.find(range.newStartRva);
                endIt != analyzedEndByNewRva.end() &&
                endIt->second > range.newStartRva)
            {
                boundEndRva = endIt->second;
            }
            else
            {
                const auto nextIt = std::upper_bound(
                    resolvedFuncRvas.begin(), resolvedFuncRvas.end(),
                    range.newStartRva
                );
                if (nextIt != resolvedFuncRvas.end() &&
                    (*nextIt - range.newStartRva) <= 0x4000u)
                {
                    boundEndRva = *nextIt;
                }
            }
            range.newEndRva = boundEndRva;
        }
    }

    for (auto& entry : pass2Entries)
    {
        const Rva oldRva = entry.rva;
        RelocationItemReport item{
            .oldRva = oldRva,
            .newRva = 0,
            .newEndRva = 0,
            .name = entry.name.empty() ? entry.comment : entry.name,
            .isFunction = false,
            .status = RelocationStatus::Missing
        };

        bool resolvedOk = false;
        std::vector<Rva> ambiguousCandidates;
        for (auto& loc : entry.locators)
        {
            if (loc.kind != LocatorKind::InsideFunctionAob)
            {
                continue;
            }
            const auto parentIt = relocatedFuncMap.find(loc.parentFunctionRva);
            if (parentIt == relocatedFuncMap.end())
            {
                item.status = RelocationStatus::Deferred;
                continue;
            }

            auto eval = EvaluateInsideFunctionLocator(
                loc, module, image, parentIt->second
            );
            if (eval.status == RelocationStatus::Resolved)
            {
                const Rva oldParentRva = loc.parentFunctionRva;
                for (auto& updateLoc : entry.locators)
                {
                    if (updateLoc.kind == LocatorKind::InsideFunctionAob &&
                        updateLoc.parentFunctionRva == oldParentRva)
                    {
                        updateLoc.parentFunctionRva =
                            parentIt->second.newStartRva;
                    }
                }
                entry.rva = eval.resolvedRva;
                entry.address = module.baseAddress + eval.resolvedRva;
                item.newRva = eval.resolvedRva;
                item.matchedBy = LocatorKind::InsideFunctionAob;
                item.candidateCount = 1u;
                item.status = (oldRva != 0 && eval.resolvedRva == oldRva)
                                  ? RelocationStatus::Unchanged
                                  : RelocationStatus::Resolved;
                if (item.status == RelocationStatus::Unchanged)
                {
                    ++output.report.unchangedCount;
                }
                else
                {
                    ++output.report.resolvedCount;
                }
                output.resolvedEntries.push_back(std::move(entry));
                resolvedOk = true;
                break;
            }
            if (eval.status == RelocationStatus::Ambiguous &&
                ambiguousCandidates.empty())
            {
                ambiguousCandidates = std::move(eval.candidateRvas);
            }
        }

        if (!resolvedOk)
        {
            if (!ambiguousCandidates.empty())
            {
                item.status = RelocationStatus::Ambiguous;
                item.candidateCount =
                    static_cast<std::uint32_t>(ambiguousCandidates.size());
                item.candidateRvas = std::move(ambiguousCandidates);
                ++output.report.ambiguousCount;
            }
            else
            {
                ++output.report.missingCount;
            }
            output.unresolvedEntries.push_back(std::move(entry));
        }

        output.report.items.push_back(std::move(item));
    }

    const auto t1 = std::chrono::steady_clock::now();
    output.report.elapsedMs = static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count()
    );
    return output;
}

}  // namespace mdreloc