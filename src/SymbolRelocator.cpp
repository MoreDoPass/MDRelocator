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
#include "mdreloc/PeTypes.h"

namespace mdreloc
{
namespace
{

constexpr std::size_t kMaxFunctionBytes = 65536u;
constexpr std::size_t kMaxFunctionInstructions = 16384u;

struct RelocatedFuncRange
{
    Address newStartRva{0};
    Address newEndRva{0};
};

struct LocatorEvalResult
{
    RelocationStatus status{RelocationStatus::Missing};
    Address resolvedRva{0};
    std::vector<Address> candidateRvas;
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
    Address va, const ParsedModuleInfo& module, Address& outRva
) noexcept
{
    if (module.size == 0 || va < module.baseAddress)
    {
        return false;
    }
    const std::uint64_t diff = static_cast<std::uint64_t>(va) -
                               static_cast<std::uint64_t>(module.baseAddress);
    if (diff == 0 || diff >= module.size)
    {
        return false;
    }
    outRva = static_cast<Address>(diff);
    return true;
}

[[nodiscard]] const PeSectionInfo* FindSectionInModule(
    const ParsedModuleInfo& module, Address va
) noexcept
{
    if (va < module.baseAddress)
    {
        return nullptr;
    }
    const Address rva = va - module.baseAddress;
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

[[nodiscard]] bool IsFreshFunctionPrologue(
    std::span<const DecodedInsn> lines, std::size_t idx
) noexcept
{
    if (idx >= lines.size())
    {
        return false;
    }

    const DecodedInsn& l0 = lines[idx];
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
    std::span<const DecodedInsn> allLines, Address startAddr,
    std::size_t& outResumeIndex
) noexcept
{
    if (allLines.size() < 2u || allLines[0].mnemonic != "jmp")
    {
        return false;
    }

    const bool isFarOrExternal =
        !allLines[0].targetAddress || *allLines[0].targetAddress < startAddr ||
        *allLines[0].targetAddress >= startAddr + kMaxFunctionBytes;
    if (!isFarOrExternal)
    {
        return false;
    }

    std::size_t idx = 1u;
    std::size_t paddingBytes = 0u;
    while (idx < allLines.size() && (allLines[idx].mnemonic == "int3" ||
                                     allLines[idx].mnemonic == "nop"))
    {
        paddingBytes += allLines[idx].bytes.size();
        if (paddingBytes > 7u)
        {
            return false;
        }
        ++idx;
    }

    if (idx >= allLines.size())
    {
        return false;
    }

    const DecodedInsn& nextReal = allLines[idx];
    if (nextReal.bytes.size() == 2u && nextReal.bytes[0] == 0 &&
        nextReal.bytes[1] == 0)
    {
        return false;
    }
    if (nextReal.mnemonic == "jmp" || nextReal.mnemonic == "ret" ||
        nextReal.mnemonic == "retn" || nextReal.mnemonic == "retf")
    {
        return false;
    }
    if (IsFreshFunctionPrologue(allLines, idx))
    {
        return false;
    }

    outResumeIndex = idx;
    return true;
}

struct AnalyzedFunctionBounds
{
    Address endAddress{0};
    bool reachedEnd{false};
    std::vector<Address> insnAddresses;
};

[[nodiscard]] AnalyzedFunctionBounds AnalyzeFunctionInImage(
    const ModuleCodeImage& image, const Disassembler& disassembler,
    const ParsedModuleInfo& module, Address startAddr, Address upperOverride = 0
)
{
    AnalyzedFunctionBounds result;
    if (startAddr == 0 || image.Empty())
    {
        return result;
    }

    Address upperLimit = startAddr + static_cast<Address>(kMaxFunctionBytes);
    if (upperLimit < startAddr)
    {
        upperLimit = 0xFFFFFFFFu;
    }
    if (const PeSectionInfo* sec = FindSectionInModule(module, startAddr))
    {
        const std::uint64_t secEnd64 =
            static_cast<std::uint64_t>(sec->startVa) +
            std::max(sec->virtualSize, sec->rawSize);
        const Address secEnd = (secEnd64 > 0xFFFFFFFFull)
                                   ? 0xFFFFFFFFu
                                   : static_cast<Address>(secEnd64);
        if (secEnd > startAddr && secEnd < upperLimit)
        {
            upperLimit = secEnd;
        }
    }
    if (upperOverride > startAddr && upperOverride < upperLimit)
    {
        upperLimit = upperOverride;
    }

    const std::size_t readLen =
        static_cast<std::size_t>(upperLimit - startAddr);
    const std::vector<std::byte> codeBuf = image.ReadBytes(startAddr, readLen);
    if (codeBuf.empty())
    {
        return result;
    }

    auto lines =
        disassembler.Disassemble(codeBuf, startAddr, kMaxFunctionInstructions);
    if (lines.empty())
    {
        return result;
    }

    std::size_t hookResumeIndex = 0u;
    const bool startsWithInlineHook =
        IsInlineHookEntry(lines, startAddr, hookResumeIndex);

    Address maxBranchTarget = startAddr;
    bool prevWasCallOrTerm = false;
    bool prevWasStrictTerm = false;
    std::size_t consecutiveZeroAdd = 0u;
    std::size_t consecutiveInt3 = 0u;
    std::vector<DecodedInsn> kept;
    kept.reserve(lines.size());

    for (std::size_t i = 0; i < lines.size(); ++i)
    {
        const auto& line = lines[i];

        if (line.bytes.size() == 2u && line.bytes[0] == 0 && line.bytes[1] == 0)
        {
            ++consecutiveZeroAdd;
            if (consecutiveZeroAdd >= 6u && !kept.empty())
            {
                for (std::size_t k = 1u;
                     k < consecutiveZeroAdd && !kept.empty(); ++k)
                {
                    kept.pop_back();
                }
                result.reachedEnd = true;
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
            if (consecutiveInt3 >= 2u && kept.size() >= minSafeLines &&
                (line.address >= maxBranchTarget || prevWasStrictTerm))
            {
                for (std::size_t k = 1u; k < consecutiveInt3 && !kept.empty();
                     ++k)
                {
                    kept.pop_back();
                }
                result.reachedEnd = true;
                break;
            }
        }
        else
        {
            consecutiveInt3 = 0u;
        }

        if ((line.mnemonic == "int3" || line.mnemonic == "nop") &&
            !kept.empty() && line.address >= maxBranchTarget &&
            prevWasCallOrTerm)
        {
            result.reachedEnd = true;
            break;
        }

        if (i > 0 && !kept.empty() && line.address >= maxBranchTarget &&
            prevWasCallOrTerm && IsFreshFunctionPrologue(lines, i))
        {
            result.reachedEnd = true;
            break;
        }

        if (!line.mnemonic.empty() && line.mnemonic[0] == 'j' &&
            !line.targetIsIndirect && line.targetAddress)
        {
            const Address target = *line.targetAddress;
            if (target >= startAddr && target < upperLimit &&
                target > maxBranchTarget)
            {
                maxBranchTarget = target;
            }
        }

        bool hasJumpTableTargets = false;
        if (line.mnemonic == "jmp" && line.jumpTableAddress)
        {
            const auto tableBuf =
                image.ReadBytes(*line.jumpTableAddress, 1024u);
            for (std::size_t off = 0; off + 4u <= tableBuf.size(); off += 4u)
            {
                Address target = 0;
                std::memcpy(&target, tableBuf.data() + off, sizeof(target));
                if (target < startAddr || target >= upperLimit)
                {
                    break;
                }
                hasJumpTableTargets = true;
                if (target > maxBranchTarget)
                {
                    maxBranchTarget = target;
                }
            }
        }

        const bool isRet =
            (line.mnemonic == "ret" || line.mnemonic == "retn" ||
             line.mnemonic == "retf");
        const bool isFatalTrap =
            (line.mnemonic == "ud2" || line.mnemonic == "hlt" ||
             (line.mnemonic == "int" && line.operands == "0x29"));
        const bool isUncondJmp = (line.mnemonic == "jmp");
        const bool isTailJump =
            isUncondJmp && !hasJumpTableTargets &&
            (!line.targetAddress || *line.targetAddress < startAddr ||
             *line.targetAddress >= upperLimit);

        prevWasCallOrTerm =
            (line.mnemonic == "call" || isRet || isFatalTrap || isUncondJmp);
        if (line.mnemonic != "int3")
        {
            prevWasStrictTerm = (isRet || isFatalTrap || isUncondJmp);
        }

        const Address addr = line.address;
        const bool isFirstInsn = kept.empty();
        kept.push_back(line);

        if (isFirstInsn && startsWithInlineHook)
        {
            for (std::size_t pad = 1u; pad < hookResumeIndex; ++pad)
            {
                kept.push_back(lines[pad]);
            }
            prevWasCallOrTerm = false;
            prevWasStrictTerm = false;
            i = hookResumeIndex - 1u;
            continue;
        }

        if ((isRet || isFatalTrap || isTailJump) && addr >= maxBranchTarget)
        {
            result.reachedEnd = true;
            break;
        }
    }

    if (!kept.empty())
    {
        const auto& last = kept.back();
        result.endAddress =
            last.address + static_cast<Address>(last.bytes.size());
        result.insnAddresses.reserve(kept.size());
        for (const auto& l : kept)
        {
            result.insnAddresses.push_back(l.address);
        }
    }
    return result;
}

[[nodiscard]] Address FindProbableFunctionStartInImage(
    const ModuleCodeImage& image, const Disassembler& disassembler,
    const ParsedModuleInfo& module, Address address
)
{
    if (address == 0 || image.Empty())
    {
        return 0;
    }

    Address lowerBound =
        (address > 8192u) ? (address - 8192u) : module.baseAddress;
    if (const PeSectionInfo* sec = FindSectionInModule(module, address))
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
    if (lowerBound > address)
    {
        return address;
    }

    const std::size_t readLen =
        static_cast<std::size_t>(address - lowerBound) + 16u;
    const std::vector<std::byte> buf = image.ReadBytes(lowerBound, readLen);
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
        const auto bounds =
            AnalyzeFunctionInImage(image, disassembler, module, cand);
        if (bounds.insnAddresses.empty() || address < cand ||
            address >= bounds.endAddress)
        {
            return false;
        }
        return std::find(
                   bounds.insnAddresses.begin(), bounds.insnAddresses.end(),
                   address
               ) != bounds.insnAddresses.end();
    };

    const PeExportEntry* nearestExp = nullptr;
    for (const auto& exp : module.exports)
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

        const bool isPushEbpPrologue =
            (off + 3u <= buf.size() && b0 == 0x55u &&
             ((byteAt(off + 1u) == 0x8Bu && byteAt(off + 2u) == 0xECu) ||
              (byteAt(off + 1u) == 0x89u && byteAt(off + 2u) == 0xE5u)));
        const bool isHotpatchPrologue =
            (off + 5u <= buf.size() && b0 == 0x8Bu &&
             byteAt(off + 1u) == 0xFFu && byteAt(off + 2u) == 0x55u &&
             byteAt(off + 3u) == 0x8Bu && byteAt(off + 4u) == 0xECu);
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

        if (isPushEbpPrologue || isHotpatchPrologue || realInt3Boundary ||
            alignedAfterTerm)
        {
            strongCandidates.push_back(cand);
        }
        else if (off > 0 && byteAt(off - 1u) == 0xCCu)
        {
            alignedCandidates.push_back(cand);
        }
    }

    for (std::size_t idx = 0; idx < strongCandidates.size() && idx < 10u; ++idx)
    {
        if (sliceContainsAddress(strongCandidates[idx]))
        {
            return strongCandidates[idx];
        }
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

[[nodiscard]] bool OperandMatchesTarget(
    const InsnOperand& op, Address target
) noexcept
{
    if (op.kind == InsnOpKind::Imm)
    {
        return static_cast<Address>(static_cast<std::uint64_t>(op.imm)) ==
               target;
    }
    if (op.kind == InsnOpKind::Mem)
    {
        if (op.disp >= 0x10000LL || op.disp < -0x10000LL)
        {
            return static_cast<Address>(static_cast<std::int64_t>(op.disp)) ==
                   target;
        }
    }
    return false;
}

[[nodiscard]] std::optional<Address> VerifyStringXrefInsnAtImm(
    const Disassembler& disassembler, const ModuleCodeImage& image,
    Address immAddr, Address targetStrVa
)
{
    const ModuleMemorySlice* ownerSlice = nullptr;
    for (const auto& s : image.Slices())
    {
        if (!s.isExecutable)
        {
            continue;
        }
        const std::uint64_t end64 =
            static_cast<std::uint64_t>(s.baseAddress) + s.bytes.size();
        if (immAddr >= s.baseAddress &&
            static_cast<std::uint64_t>(immAddr) + 4u <= end64)
        {
            ownerSlice = &s;
            break;
        }
    }
    if (!ownerSlice)
    {
        return std::nullopt;
    }

    const std::span<const std::byte> sliceSpan(ownerSlice->bytes);
    const std::size_t immOff =
        static_cast<std::size_t>(immAddr - ownerSlice->baseAddress);
    const std::size_t baseBack = std::min<std::size_t>(immOff, 128u);
    const std::size_t maxShifts =
        (immOff < 16u) ? 1u : std::min<std::size_t>(15u, baseBack + 1u);

    for (std::size_t shift = 0; shift < maxShifts; ++shift)
    {
        const std::size_t startOff =
            (immOff < 16u) ? 0u : (immOff - baseBack + shift);
        const Address startVa =
            ownerSlice->baseAddress + static_cast<Address>(startOff);
        const std::size_t sliceLen = std::min<std::size_t>(
            ownerSlice->bytes.size() - startOff, (immOff - startOff) + 16u
        );
        const auto lines = disassembler.Disassemble(
            sliceSpan.subspan(startOff, sliceLen), startVa, 0
        );

        for (const auto& line : lines)
        {
            if (line.address < immAddr &&
                line.address + line.bytes.size() >= immAddr + 4u)
            {
                const std::size_t insnOff = static_cast<std::size_t>(
                    line.address - ownerSlice->baseAddress
                );
                const auto detailed = disassembler.DisassembleDetailed(
                    sliceSpan.subspan(
                        insnOff, std::min<std::size_t>(
                                     ownerSlice->bytes.size() - insnOff, 16u
                                 )
                    ),
                    line.address, 1
                );
                if (detailed.empty() ||
                    detailed.front().line.address != line.address)
                {
                    break;
                }
                for (const auto& op : detailed.front().operands)
                {
                    if (OperandMatchesTarget(op, targetStrVa))
                    {
                        return line.address;
                    }
                }
                break;
            }
            if (line.address >= immAddr)
            {
                break;
            }
        }
    }

    return std::nullopt;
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

[[nodiscard]] LocatorEvalResult EvaluateFunctionAobLocator(
    const SymbolLocator& loc, const ParsedModuleInfo& module,
    const ModuleCodeImage& image
)
{
    LocatorEvalResult res;
    const auto matches = image.FindPattern(loc.pattern, 8u, true);
    for (const Address m : matches)
    {
        const std::int64_t shifted =
            static_cast<std::int64_t>(m) + loc.matchOffset;
        if (shifted <= 0 || shifted > 0xFFFFFFFFLL)
        {
            continue;
        }
        Address rva = 0;
        if (IsRvaInModule(static_cast<Address>(shifted), module, rva))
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
    std::unordered_set<Address> uniqueTargets;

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
            const std::int64_t target64 =
                static_cast<std::int64_t>(m + loc.insnEndOffset) + rel32;
            if (target64 <= 0 || target64 > 0xFFFFFFFFLL)
            {
                continue;
            }
            targetVa = static_cast<Address>(target64);
        }
        else
        {
            std::memcpy(&targetVa, raw.data(), sizeof(targetVa));
        }

        Address rva = 0;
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
    BytePattern vaPat;
    vaPat.bytes.resize(4u);
    vaPat.mask.assign(4u, 1u);
    std::memcpy(vaPat.bytes.data(), &targetStrVa, sizeof(targetStrVa));

    const auto rawImmHits = image.FindPattern(vaPat, 128u, true);
    if (rawImmHits.empty())
    {
        return res;
    }

    std::unordered_set<Address> uniqueFuncs;
    for (const Address immVa : rawImmHits)
    {
        const auto insnVa =
            VerifyStringXrefInsnAtImm(disassembler, image, immVa, targetStrVa);
        if (!insnVa)
        {
            continue;
        }
        const Address fnVa =
            boundsResolver
                ? boundsResolver->FindProbableFunctionStartVa(*insnVa)
                : FindProbableFunctionStartInImage(
                      image, disassembler, module, *insnVa
                  );
        Address rva = 0;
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
        const std::int64_t shifted =
            static_cast<std::int64_t>(m) + loc.matchOffset;
        if (shifted <= 0 || shifted > 0xFFFFFFFFLL)
        {
            continue;
        }
        Address rva = 0;
        if (IsRvaInModule(static_cast<Address>(shifted), module, rva))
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

    std::unordered_map<Address, RelocatedFuncRange> relocatedFuncMap;
    std::vector<Address> resolvedFuncRvas;

    for (auto& entry : pass1Entries)
    {
        const Address oldRva = entry.rva;
        RelocationItemReport item{
            .oldRva = oldRva,
            .newRva = 0,
            .newEndRva = 0,
            .name = entry.name,
            .isFunction = entry.isFunction,
            .status = RelocationStatus::Missing
        };

        std::optional<LocatorKind> matchedKind;
        std::vector<Address> ambiguousCandidates;
        Address resolvedRva = 0;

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

        std::unordered_set<Address> neededParentStarts;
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

        std::unordered_map<Address, Address> analyzedEndByNewRva;
        for (std::size_t i = 0; i < resolvedFuncRvas.size(); ++i)
        {
            const Address fnRva = resolvedFuncRvas[i];
            if (!options.computeFunctionEndRvas &&
                !neededParentStarts.contains(fnRva))
            {
                continue;
            }

            const Address nextFnRva = (i + 1u < resolvedFuncRvas.size())
                                          ? resolvedFuncRvas[i + 1u]
                                          : 0u;
            const Address fnVa = module.baseAddress + fnRva;

            Address endRva = 0;
            if (boundsResolver)
            {
                if (const auto endVa = boundsResolver->FindFunctionEndVa(fnVa);
                    endVa && *endVa > fnVa)
                {
                    endRva = *endVa - module.baseAddress;
                }
            }
            else
            {
                const Address upperVa =
                    (nextFnRva > fnRva) ? (module.baseAddress + nextFnRva) : 0u;
                const auto bounds = AnalyzeFunctionInImage(
                    image, disassembler, module, fnVa, upperVa
                );
                if (bounds.reachedEnd && bounds.endAddress > fnVa)
                {
                    endRva = bounds.endAddress - module.baseAddress;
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
            Address boundEndRva = 0;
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
        const Address oldRva = entry.rva;
        RelocationItemReport item{
            .oldRva = oldRva,
            .newRva = 0,
            .newEndRva = 0,
            .name = entry.name.empty() ? entry.comment : entry.name,
            .isFunction = false,
            .status = RelocationStatus::Missing
        };

        bool resolvedOk = false;
        std::vector<Address> ambiguousCandidates;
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
                const Address oldParentRva = loc.parentFunctionRva;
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