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
    const cs_insn* insn, bool& outIsIndirect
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

    for (std::uint8_t i = 0; i < x86.op_count; ++i)
    {
        const cs_x86_op& op = x86.operands[i];
        if (op.type == X86_OP_IMM)
        {
            const auto val = static_cast<std::uint64_t>(op.imm);
            if (val <= 0xFFFFFFFFull && (isBranch || val >= 0x00010000ull))
            {
                outIsIndirect = false;
                return static_cast<Address>(val);
            }
        }
        else if (op.type == X86_OP_MEM)
        {
            const auto addr32 = static_cast<Address>(op.mem.disp);
            if (op.mem.base == X86_REG_INVALID &&
                op.mem.index == X86_REG_INVALID && addr32 >= 0x00010000u)
            {
                outIsIndirect = true;
                return addr32;
            }
        }
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<Address> ExtractJumpTableAddress(
    const cs_insn* insn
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
        if (op.mem.base == X86_REG_INVALID && op.mem.index != X86_REG_INVALID &&
            op.mem.scale == 4 && op.mem.disp >= 0x00010000LL &&
            op.mem.disp <= 0xFFFFFFFFLL)
        {
            return static_cast<Address>(op.mem.disp);
        }
    }
    return std::nullopt;
}

void PopulateDecodedInsn(DecodedInsn& line, const cs_insn* insn)
{
    line.address = static_cast<Address>(insn->address);
    line.bytes.assign(insn->bytes, insn->bytes + insn->size);
    line.mnemonic = insn->mnemonic;
    line.operands = insn->op_str;
    line.targetAddress = ExtractTargetAddress(insn, line.targetIsIndirect);
    line.jumpTableAddress = ExtractJumpTableAddress(insn);
}

}  // namespace

struct Disassembler::Impl
{
    csh handle{0};
    cs_insn* insn{nullptr};

    Impl()
    {
        if (cs_open(CS_ARCH_X86, CS_MODE_32, &handle) != CS_ERR_OK)
        {
            throw std::runtime_error("Failed to initialize Capstone x86-32");
        }
        cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);
        cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
        insn = cs_malloc(handle);
        if (!insn)
        {
            cs_close(&handle);
            throw std::runtime_error(
                "Failed to allocate Capstone instruction buffer"
            );
        }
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

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
};

Disassembler::Disassembler()
    : impl_(std::make_unique<Impl>())
{
}

Disassembler::~Disassembler() = default;
Disassembler::Disassembler(Disassembler&&) noexcept = default;
Disassembler& Disassembler::operator=(Disassembler&&) noexcept = default;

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
        PopulateDecodedInsn(line, impl_->insn);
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
        PopulateDecodedInsn(detailed.line, impl_->insn);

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
         mnemonic == "iret" || mnemonic == "iretd");
    info.isUncondJump = (mnemonic == "jmp");
    info.isJump = (!mnemonic.empty() && mnemonic[0] == 'j');
    info.isCondJump = info.isJump && !info.isUncondJump;
    info.isRep = mnemonic.starts_with("rep");
    info.targetAddress =
        ExtractTargetAddress(impl_->insn, info.targetIsIndirect);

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

    const std::size_t targetOffset = targetAddr - windowBase;
    if (targetOffset >= window.size())
    {
        return targetAddr;
    }

    const std::size_t maxBack = std::min<std::size_t>(targetOffset, 512);
    for (std::size_t back = maxBack; back >= 8; --back)
    {
        const Address candidate = targetAddr - static_cast<Address>(back);
        const std::size_t startIdx = candidate - windowBase;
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

}  // namespace mdreloc