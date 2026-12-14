#include "mdreloc/RelocationTypes.h"

#include <charconv>
#include <format>

namespace mdreloc
{

bool BytePattern::IsValid() const noexcept
{
    return !bytes.empty() && bytes.size() == mask.size() &&
           FixedByteCount() > 0;
}

std::size_t BytePattern::FixedByteCount() const noexcept
{
    const std::size_t countLimit =
        (bytes.size() < mask.size()) ? bytes.size() : mask.size();
    std::size_t count = 0;
    for (std::size_t i = 0; i < countLimit; ++i)
    {
        if (mask[i] != 0)
        {
            ++count;
        }
    }
    return count;
}

std::string BytePattern::ToIdaString() const
{
    if (bytes.empty() || bytes.size() != mask.size())
    {
        return {};
    }

    std::string out;
    out.reserve(bytes.size() * 3u);
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        if (i > 0)
        {
            out.push_back(' ');
        }
        if (mask[i] == 0)
        {
            out += "??";
        }
        else
        {
            out += std::format("{:02X}", bytes[i]);
        }
    }
    return out;
}

std::optional<BytePattern> BytePattern::FromIdaString(std::string_view text)
{
    BytePattern result;
    std::size_t pos = 0;

    while (pos < text.size())
    {
        while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t' ||
                                     text[pos] == '\r' || text[pos] == '\n'))
        {
            ++pos;
        }
        if (pos >= text.size())
        {
            break;
        }

        std::size_t end = pos;
        while (end < text.size() && text[end] != ' ' && text[end] != '\t' &&
               text[end] != '\r' && text[end] != '\n')
        {
            ++end;
        }

        const std::string_view token = text.substr(pos, end - pos);
        pos = end;

        if (token == "?" || token == "??" || token == "*" || token == "**")
        {
            result.bytes.push_back(0);
            result.mask.push_back(0);
            continue;
        }

        if (token.size() != 2u)
        {
            return std::nullopt;
        }

        std::uint8_t value = 0;
        const auto [ptr, ec] = std::from_chars(
            token.data(), token.data() + token.size(), value, 16
        );
        if (ec != std::errc{} || ptr != token.data() + token.size())
        {
            return std::nullopt;
        }

        result.bytes.push_back(value);
        result.mask.push_back(1);
    }

    if (!result.IsValid())
    {
        return std::nullopt;
    }

    return result;
}

}  // namespace mdreloc