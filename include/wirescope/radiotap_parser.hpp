#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wirescope {

enum class RadiotapParseStatus {
    Ok,
    Truncated,
    InvalidHeader,
    UnsupportedField,
};

struct RadiotapField {
    // Standard radiotap field number. Namespace and vendor markers use 29 and 30.
    std::uint16_t index{};
    std::size_t offset{};
    std::size_t length{};
};

struct RadiotapHeader {
    RadiotapParseStatus status{RadiotapParseStatus::InvalidHeader};
    std::uint8_t version{};
    std::uint16_t length{};
    std::size_t payload_offset{};
    std::vector<std::uint32_t> present_words;
    std::vector<RadiotapField> fields;
    std::string error;
};

// Parses the radiotap header at the start of a captured frame. Field offsets are
// relative to the start of `bytes`; the 802.11 frame begins at payload_offset.
// Unknown field layouts are reported as UnsupportedField without guessing their size.
[[nodiscard]] RadiotapHeader parse_radiotap(std::span<const std::uint8_t> bytes);

} // namespace wirescope
