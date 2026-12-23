#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "mdreloc/BaseTypes.h"

namespace mdreloc
{

struct DecodedInsn
{
    Address address{0};
    std::vector<std::uint8_t> bytes;
    std::string mnemonic;
    std::string operands;
    std::optional<Address> targetAddress;
    bool targetIsIndirect{false};
    std::optional<Address> jumpTableAddress;
};

enum class InsnOpKind : std::uint8_t
{
    None,
    Reg,
    Imm,
    Mem
};

struct InsnOperand
{
    InsnOpKind kind{InsnOpKind::None};
    std::uint8_t size{0};
    std::string regName;
    std::string baseReg;
    std::string indexReg;
    std::int32_t scale{1};
    std::int64_t disp{0};
    std::int64_t imm{0};
};

struct InsnEncodingInfo
{
    std::uint8_t dispOffset{0};
    std::uint8_t dispSize{0};
    std::uint8_t immOffset{0};
    std::uint8_t immSize{0};
};

struct DetailedInsn
{
    DecodedInsn line;
    std::vector<InsnOperand> operands;
    std::vector<std::string> regsWritten;
    InsnEncodingInfo encoding;
    bool isCall{false};
    bool isRet{false};
    bool isUncondJump{false};
    bool isCondJump{false};
};

struct TraceInsnInfo
{
    Address address{0};
    std::uint8_t length{0};
    bool isCall{false};
    bool isRet{false};
    bool isJump{false};
    bool isUncondJump{false};
    bool isCondJump{false};
    bool isRep{false};
    bool targetIsIndirect{false};
    std::optional<Address> targetAddress;
    std::string text;
};

class Disassembler
{
   public:
    explicit Disassembler(Arch arch = Arch::X86);
    ~Disassembler();

    Disassembler(const Disassembler&) = delete;
    Disassembler& operator=(const Disassembler&) = delete;
    Disassembler(Disassembler&&) noexcept;
    Disassembler& operator=(Disassembler&&) noexcept;

    void SetArch(Arch arch);
    [[nodiscard]] Arch GetArch() const noexcept;

    [[nodiscard]] std::vector<DecodedInsn> Disassemble(
        std::span<const std::byte> code, Address baseAddress,
        std::size_t maxInstructions = 0
    ) const;

    [[nodiscard]] std::vector<DetailedInsn> DisassembleDetailed(
        std::span<const std::byte> code, Address baseAddress,
        std::size_t maxInstructions = 0
    ) const;

    [[nodiscard]] std::optional<TraceInsnInfo> DecodeTraceInsn(
        std::span<const std::byte> code, Address address
    ) const;

    [[nodiscard]] Address FindAlignedBackwardStart(
        std::span<const std::byte> window, Address windowBase,
        Address targetAddr
    ) const;

    [[nodiscard]] std::optional<DetailedInsn> VerifyInsnAtOperand(
        std::span<const std::byte> codeSlice, Address sliceBase,
        Address operandAddr, Address expectedTarget,
        std::size_t* outMatchedOpIndex = nullptr
    ) const;

   private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace mdreloc