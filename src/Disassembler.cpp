#include "mdreloc/Disassembler.h"

#include <capstone/capstone.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string_view>

namespace mdreloc
{
namespace
{

[[nodiscard]] std::optional<Address> ExtractTargetAddress(
    const cs_insn* insn, Arch arch, bool& outIsIndirect
) noexcept
{
    outIsIndirect = false;
    if (!insn || !insn->detail)
    {
        return std::nullopt;
    }

    const cs_x86& x86 = insn->detail->x86;
    const std::string_view mnemonic(insn->mnemonic);
    const bool isBranch =
        (!mnemonic.empty() && mnemonic[0] == 'j') || (mnemonic == "call");
    const bool isLea = (mnemonic == "lea");
    const Address maxAddr = MaxUserAddress(arch);

    for (std::uint8_t i = 0; i < x86.op_count; ++i)
    {
        const cs_x86_op& op = x86.operands[i];
        if (op.type == X86_OP_IMM)
        {
            const std::uint64_t val =
                (arch == Arch::X86)
                    ? (static_cast<std::uint64_t>(op.imm) & 0xFFFFFFFFull)
                    : static_cast<std::uint64_t>(op.imm);
            if (val <= maxAddr && (isBranch || val >= 0x00010000ull))
            {
                outIsIndirect = false;
                return val;
            }
        }
        else if (op.type == X86_OP_MEM)
        {
            if (arch == Arch::X64 && op.mem.base == X86_REG_RIP &&
                op.mem.index == X86_REG_INVALID)
            {
                const std::int64_t nextIp =
                    static_cast<std::int64_t>(insn->address) +
                    static_cast<std::int64_t>(insn->size);
                const std::int64_t target64 = nextIp + op.mem.disp;
                if (target64 >= 0x00010000LL &&
                    static_cast<std::uint64_t>(target64) <= maxAddr)
                {
                    outIsIndirect = !isLea;
                    return static_cast<Address>(target64);
                }
            }
            else if (
                op.mem.base == X86_REG_INVALID &&
                op.mem.index == X86_REG_INVALID
            )
            {
                const std::uint64_t rawDisp =
                    (arch == Arch::X86)
                        ? (static_cast<std::uint64_t>(op.mem.disp) &
                           0xFFFFFFFFull)
                        : static_cast<std::uint64_t>(op.mem.disp);
                if (rawDisp >= 0x00010000ull && rawDisp <= maxAddr)
                {
                    outIsIndirect = !isLea;
                    return rawDisp;
                }
            }
        }
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<Address> ExtractJumpTableAddress(
    const cs_insn* insn, Arch arch
) noexcept
{
    if (!insn || !insn->detail || std::string_view(insn->mnemonic) != "jmp")
    {
        return std::nullopt;
    }

    const cs_x86& x86 = insn->detail->x86;
    if (x86.op_count == 1 && x86.operands[0].type == X86_OP_MEM)
    {
        const cs_x86_op& op = x86.operands[0];
        const int expectedScale = (arch == Arch::X64) ? 8 : 4;
        if (op.mem.base == X86_REG_INVALID && op.mem.index != X86_REG_INVALID &&
            op.mem.scale == expectedScale)
        {
            const Address tableVa =
                static_cast<Address>(op.mem.disp) & AddressMask(arch);
            if (tableVa >= 0x00010000ull && tableVa <= MaxUserAddress(arch))
            {
                return tableVa;
            }
        }
    }
    return std::nullopt;
}

void PopulateDecodedInsn(DecodedInsn& line, const cs_insn* insn, Arch arch)
{
    line.address = static_cast<Address>(insn->address);
    line.bytes.assign(insn->bytes, insn->bytes + insn->size);
    line.mnemonic = insn->mnemonic;
    line.operands = insn->op_str;
    line.targetAddress =
        ExtractTargetAddress(insn, arch, line.targetIsIndirect);
    line.jumpTableAddress = ExtractJumpTableAddress(insn, arch);
}

struct CapstonePair
{
    csh handle{0};
    cs_insn* insn{nullptr};
};

[[nodiscard]] CapstonePair OpenCapstone(Arch arch)
{
    const cs_mode mode = (arch == Arch::X64) ? CS_MODE_64 : CS_MODE_32;
    CapstonePair pair;
    if (cs_open(CS_ARCH_X86, mode, &pair.handle) != CS_ERR_OK)
    {
        throw std::runtime_error(
            (arch == Arch::X64) ? "Failed to initialize Capstone x86-64"
                                : "Failed to initialize Capstone x86-32"
        );
    }
    cs_option(pair.handle, CS_OPT_SKIPDATA, CS_OPT_ON);
    cs_option(pair.handle, CS_OPT_DETAIL, CS_OPT_ON);
    pair.insn = cs_malloc(pair.handle);
    if (!pair.insn)
    {
        cs_close(&pair.handle);
        throw std::runtime_error(
            "Failed to allocate Capstone instruction buffer"
        );
    }
    return pair;
}

}  // namespace

struct Disassembler::Impl
{
    Arch arch{Arch::X86};
    csh handle{0};
    cs_insn* insn{nullptr};

    explicit Impl(Arch initialArch)
        : arch((initialArch == Arch::X64) ? Arch::X64 : Arch::X86)
    {
        const CapstonePair pair = OpenCapstone(arch);
        handle = pair.handle;
        insn = pair.insn;
    }

    ~Impl()
    {
        if (insn)
        {
            cs_free(insn, 1);
        }
        if (handle)
        {
            cs_close(&handle);
        }
    }

    void SwitchArch(Arch nextArch)
    {
        const Arch normalized = (nextArch == Arch::X64) ? Arch::X64 : Arch::X86;
        if (normalized == arch)
        {
            return;
        }
        const CapstonePair pair = OpenCapstone(normalized);
        if (insn)
        {
            cs_free(insn, 1);
        }
        if (handle)
        {
            cs_close(&handle);
        }
        handle = pair.handle;
        insn = pair.insn;
        arch = normalized;
    }

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
};

Disassembler::Disassembler(Arch arch)
    : impl_(std::make_unique<Impl>(arch))
{
}

Disassembler::~Disassembler() = default;
Disassembler::Disassembler(Disassembler&&) noexcept = default;
Disassembler& Disassembler::operator=(Disassembler&&) noexcept = default;

void Disassembler::SetArch(Arch arch)
{
    if (impl_)
    {
        impl_->SwitchArch(arch);
    }
}

Arch Disassembler::GetArch() const noexcept
{
    return impl_ ? impl_->arch : Arch::Unknown;
}

std::vector<DecodedInsn> Disassembler::Disassemble(
    std::span<const std::byte> code, Address baseAddress,
    std::size_t maxInstructions
) const
{
    std::vector<DecodedInsn> lines;
    if (!impl_ || code.empty())
    {
        return lines;
    }

    const auto* codePtr = reinterpret_cast<const std::uint8_t*>(code.data());
    std::size_t remaining = code.size();
    std::uint64_t address = baseAddress;

    while (remaining > 0)
    {
        if (maxInstructions > 0 && lines.size() >= maxInstructions)
        {
            break;
        }
        if (!cs_disasm_iter(
                impl_->handle, &codePtr, &remaining, &address, impl_->insn
            ))
        {
            break;
        }

        DecodedInsn line;
        PopulateDecodedInsn(line, impl_->insn, impl_->arch);
        lines.push_back(std::move(line));
    }

    return lines;
}

std::vector<DetailedInsn> Disassembler::DisassembleDetailed(
    std::span<const std::byte> code, Address baseAddress,
    std::size_t maxInstructions
) const
{
    std::vector<DetailedInsn> result;
    if (!impl_ || code.empty())
    {
        return result;
    }

    const auto* codePtr = reinterpret_cast<const std::uint8_t*>(code.data());
    std::size_t remaining = code.size();
    std::uint64_t address = baseAddress;

    while (remaining > 0)
    {
        if (maxInstructions > 0 && result.size() >= maxInstructions)
        {
            break;
        }
        if (!cs_disasm_iter(
                impl_->handle, &codePtr, &remaining, &address, impl_->insn
            ))
        {
            break;
        }

        DetailedInsn detailed;
        PopulateDecodedInsn(detailed.line, impl_->insn, impl_->arch);

        const std::string_view mnemonic(impl_->insn->mnemonic);
        detailed.isCall = (mnemonic == "call");
        detailed.isRet =
            (mnemonic == "ret" || mnemonic == "retn" || mnemonic == "retf");
        detailed.isUncondJump = (mnemonic == "jmp");
        detailed.isCondJump =
            (!mnemonic.empty() && mnemonic[0] == 'j' && !detailed.isUncondJump);

        if (impl_->insn->detail)
        {
            const cs_x86& x86 = impl_->insn->detail->x86;
            detailed.encoding.dispOffset = x86.encoding.disp_offset;
            detailed.encoding.dispSize = x86.encoding.disp_size;
            detailed.encoding.immOffset = x86.encoding.imm_offset;
            detailed.encoding.immSize = x86.encoding.imm_size;
            detailed.operands.reserve(x86.op_count);
            for (std::uint8_t i = 0; i < x86.op_count; ++i)
            {
                const cs_x86_op& op = x86.operands[i];
                InsnOperand outOp;
                outOp.size = op.size;
                if (op.type == X86_OP_REG)
                {
                    outOp.kind = InsnOpKind::Reg;
                    if (const char* rn = cs_reg_name(impl_->handle, op.reg))
                    {
                        outOp.regName = rn;
                    }
                }
                else if (op.type == X86_OP_IMM)
                {
                    outOp.kind = InsnOpKind::Imm;
                    outOp.imm = op.imm;
                }
                else if (op.type == X86_OP_MEM)
                {
                    outOp.kind = InsnOpKind::Mem;
                    outOp.scale = op.mem.scale;
                    outOp.disp = op.mem.disp;
                    if (op.mem.base != X86_REG_INVALID)
                    {
                        if (const char* bn =
                                cs_reg_name(impl_->handle, op.mem.base))
                        {
                            outOp.baseReg = bn;
                        }
                    }
                    if (op.mem.index != X86_REG_INVALID)
                    {
                        if (const char* in =
                                cs_reg_name(impl_->handle, op.mem.index))
                        {
                            outOp.indexReg = in;
                        }
                    }
                }
                detailed.operands.push_back(std::move(outOp));
            }

            cs_regs regsRead{};
            cs_regs regsWrite{};
            std::uint8_t readCount = 0;
            std::uint8_t writeCount = 0;
            if (cs_regs_access(
                    impl_->handle, impl_->insn, regsRead, &readCount, regsWrite,
                    &writeCount
                ) == CS_ERR_OK)
            {
                detailed.regsWritten.reserve(writeCount);
                for (std::uint8_t i = 0; i < writeCount; ++i)
                {
                    if (const char* rn =
                            cs_reg_name(impl_->handle, regsWrite[i]))
                    {
                        detailed.regsWritten.emplace_back(rn);
                    }
                }
            }
        }

        result.push_back(std::move(detailed));
    }

    return result;
}

std::optional<TraceInsnInfo> Disassembler::DecodeTraceInsn(
    std::span<const std::byte> code, Address address
) const
{
    if (!impl_ || code.empty())
    {
        return std::nullopt;
    }

    const auto* codePtr = reinterpret_cast<const std::uint8_t*>(code.data());
    std::size_t remaining = code.size();
    std::uint64_t addr64 = address;
    if (!cs_disasm_iter(
            impl_->handle, &codePtr, &remaining, &addr64, impl_->insn
        ))
    {
        return std::nullopt;
    }

    const std::string_view mnemonic(impl_->insn->mnemonic);
    const std::string_view operands(impl_->insn->op_str);

    TraceInsnInfo info;
    info.address = static_cast<Address>(impl_->insn->address);
    info.length = static_cast<std::uint8_t>(impl_->insn->size);
    info.isCall = (mnemonic == "call");
    info.isRet =
        (mnemonic == "ret" || mnemonic == "retn" || mnemonic == "retf" ||
         mnemonic == "iret" || mnemonic == "iretd" || mnemonic == "iretq");
    info.isUncondJump = (mnemonic == "jmp");
    info.isJump = (!mnemonic.empty() && mnemonic[0] == 'j');
    info.isCondJump = info.isJump && !info.isUncondJump;
    info.isRep = mnemonic.starts_with("rep");
    info.targetAddress =
        ExtractTargetAddress(impl_->insn, impl_->arch, info.targetIsIndirect);

    info.text.reserve(
        mnemonic.size() + (operands.empty() ? 0 : operands.size() + 1)
    );
    info.text.assign(mnemonic);
    if (!operands.empty())
    {
        info.text.push_back(' ');
        info.text.append(operands);
    }

    return info;
}

Address Disassembler::FindAlignedBackwardStart(
    std::span<const std::byte> window, Address windowBase, Address targetAddr
) const
{
    if (!impl_ || window.empty() || targetAddr <= windowBase)
    {
        return targetAddr;
    }

    const std::size_t targetOffset =
        static_cast<std::size_t>(targetAddr - windowBase);
    if (targetOffset >= window.size())
    {
        return targetAddr;
    }

    const std::size_t maxBack = std::min<std::size_t>(targetOffset, 512);
    for (std::size_t back = maxBack; back >= 8; --back)
    {
        const Address candidate = targetAddr - static_cast<Address>(back);
        const std::size_t startIdx =
            static_cast<std::size_t>(candidate - windowBase);
        const auto* codePtr =
            reinterpret_cast<const std::uint8_t*>(window.data() + startIdx);
        std::size_t remaining = window.size() - startIdx;
        std::uint64_t address = candidate;
        std::size_t count = 0;
        bool clean = true;
        bool hitTarget = false;

        while (remaining > 0 && address <= targetAddr)
        {
            if (!cs_disasm_iter(
                    impl_->handle, &codePtr, &remaining, &address, impl_->insn
                ))
            {
                clean = false;
                break;
            }
            if (impl_->insn->id == 0 ||
                std::string_view(impl_->insn->mnemonic) == ".byte")
            {
                clean = false;
                break;
            }
            ++count;
            if (impl_->insn->address == targetAddr)
            {
                hitTarget = true;
                break;
            }
            if (impl_->insn->address > targetAddr)
            {
                break;
            }
        }

        if (clean && hitTarget && count >= 3)
        {
            return candidate;
        }
    }

    return targetAddr;
}

std::optional<DetailedInsn> Disassembler::VerifyInsnAtOperand(
    std::span<const std::byte> codeSlice, Address sliceBase,
    Address operandAddr, Address expectedTarget, std::size_t* outMatchedOpIndex
) const
{
    if (!impl_ || codeSlice.empty() || operandAddr < sliceBase)
    {
        return std::nullopt;
    }

    const std::size_t immOff =
        static_cast<std::size_t>(operandAddr - sliceBase);
    if (immOff + 4u > codeSlice.size())
    {
        return std::nullopt;
    }

    const Address addrMask = AddressMask(impl_->arch);
    const std::size_t baseBack = std::min<std::size_t>(immOff, 128u);
    const std::size_t maxShifts =
        (immOff < 16u) ? 1u : std::min<std::size_t>(15u, baseBack + 1u);

    for (std::size_t shift = 0; shift < maxShifts; ++shift)
    {
        const std::size_t startOff =
            (immOff < 16u) ? 0u : (immOff - baseBack + shift);
        const Address startVa = sliceBase + static_cast<Address>(startOff);
        const std::size_t sliceLen = std::min<std::size_t>(
            codeSlice.size() - startOff, (immOff - startOff) + 16u
        );
        const auto lines =
            Disassemble(codeSlice.subspan(startOff, sliceLen), startVa, 0);

        for (const auto& line : lines)
        {
            if (line.address < operandAddr &&
                line.address + line.bytes.size() >= operandAddr + 4u)
            {
                const std::size_t insnOff =
                    static_cast<std::size_t>(line.address - sliceBase);
                const auto detailed = DisassembleDetailed(
                    codeSlice.subspan(
                        insnOff,
                        std::min<std::size_t>(codeSlice.size() - insnOff, 16u)
                    ),
                    line.address, 1
                );
                if (detailed.empty() ||
                    detailed.front().line.address != line.address)
                {
                    break;
                }

                const DetailedInsn& insn = detailed.front();
                for (std::size_t opIdx = 0; opIdx < insn.operands.size();
                     ++opIdx)
                {
                    const InsnOperand& op = insn.operands[opIdx];
                    bool matched = false;
                    if (op.kind == InsnOpKind::Imm)
                    {
                        matched = (static_cast<Address>(op.imm) & addrMask) ==
                                  expectedTarget;
                    }
                    else if (op.kind == InsnOpKind::Mem)
                    {
                        if (op.baseReg == "rip" && insn.line.targetAddress &&
                            *insn.line.targetAddress == expectedTarget)
                        {
                            matched = true;
                        }
                        else if (op.baseReg.empty() && op.indexReg.empty())
                        {
                            matched = (static_cast<Address>(op.disp) &
                                       addrMask) == expectedTarget;
                        }
                    }

                    if (matched)
                    {
                        if (outMatchedOpIndex)
                        {
                            *outMatchedOpIndex = opIdx;
                        }
                        return insn;
                    }
                }

                if (!outMatchedOpIndex && insn.line.targetAddress &&
                    *insn.line.targetAddress == expectedTarget)
                {
                    return insn;
                }
                break;
            }
            if (line.address >= operandAddr)
            {
                break;
            }
        }
    }

    return std::nullopt;
}

}  // namespace mdreloc