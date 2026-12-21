#include "wirescope/radiotap_parser.hpp"

#include <array>
#include <limits>

namespace wirescope {
namespace {

struct FieldLayout {
    std::size_t alignment;
    std::size_t length;
};

// Radiotap standard fields 0 through 27. Field 28 (TLV) is handled separately.
constexpr std::array<FieldLayout, 29> field_layouts{{
    {8U, 8U},  // TSFT
    {1U, 1U},  // Flags
    {1U, 1U},  // Rate
    {2U, 4U},  // Channel
    {2U, 2U},  // FHSS
    {1U, 1U},  // dBm signal
    {1U, 1U},  // dBm noise
    {2U, 2U},  // Lock quality
    {2U, 2U},  // TX attenuation
    {2U, 2U},  // dB TX attenuation
    {1U, 1U},  // dBm TX power
    {1U, 1U},  // Antenna
    {1U, 1U},  // dB signal
    {1U, 1U},  // dB noise
    {2U, 2U},  // RX flags
    {2U, 2U},  // TX flags
    {1U, 1U},  // RTS retries
    {1U, 1U},  // Data retries
    {4U, 8U},  // XChannel
    {1U, 3U},  // MCS
    {4U, 8U},  // AMPDU status
    {2U, 12U}, // VHT
    {8U, 12U}, // Timestamp
    {2U, 12U}, // HE
    {2U, 12U}, // HE-MU
    {2U, 6U},  // HE-MU-other-user
    {1U, 1U},  // Zero-length PSDU
    {2U, 4U},  // L-SIG
    {4U, 0U},  // TLV (variable length)
}};

[[nodiscard]] bool has_bytes(std::span<const std::uint8_t> bytes,
                             std::size_t offset, std::size_t count) noexcept {
    return offset <= bytes.size() && count <= bytes.size() - offset;
}

[[nodiscard]] std::uint16_t read_u16(std::span<const std::uint8_t> bytes,
                                     std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(bytes[offset]) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[offset + 1U]) << 8U));
}

[[nodiscard]] std::uint32_t read_u32(std::span<const std::uint8_t> bytes,
                                     std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3U]) << 24U);
}

[[nodiscard]] bool align_offset(std::size_t value, std::size_t alignment,
                                std::size_t& aligned) noexcept {
    const std::size_t remainder = value % alignment;
    const std::size_t padding = remainder == 0U ? 0U : alignment - remainder;
    if (padding > std::numeric_limits<std::size_t>::max() - value) return false;
    aligned = value + padding;
    return true;
}

void fail(RadiotapHeader& result, RadiotapParseStatus status, const char* message) {
    result.status = status;
    result.error = message;
}

} // namespace

RadiotapHeader parse_radiotap(std::span<const std::uint8_t> bytes) {
    RadiotapHeader result;
    if (!has_bytes(bytes, 0U, 8U)) {
        fail(result, RadiotapParseStatus::Truncated, "truncated radiotap base header");
        return result;
    }

    result.version = bytes[0U];
    if (result.version != 0U) {
        fail(result, RadiotapParseStatus::InvalidHeader, "unsupported radiotap version");
        return result;
    }
    result.length = read_u16(bytes, 2U);
    if (result.length < 8U) {
        fail(result, RadiotapParseStatus::InvalidHeader, "radiotap header length is smaller than its fixed fields");
        return result;
    }
    if (result.length > bytes.size()) {
        fail(result, RadiotapParseStatus::Truncated, "radiotap header exceeds captured bytes");
        return result;
    }

    std::size_t bitmap_offset = 4U;
    bool has_extension = true;
    while (has_extension) {
        if (!has_bytes(bytes.first(result.length), bitmap_offset, 4U)) {
            fail(result, RadiotapParseStatus::Truncated, "truncated radiotap present bitmap");
            return result;
        }
        const std::uint32_t word = read_u32(bytes, bitmap_offset);
        result.present_words.push_back(word);
        has_extension = (word & 0x80000000U) != 0U;
        bitmap_offset += 4U;
    }
    result.payload_offset = result.length;

    std::size_t cursor = bitmap_offset;
    std::size_t namespace_index_base = 0U;
    bool vendor_namespace_active = false;
    for (std::size_t word_index = 0U; word_index < result.present_words.size(); ++word_index) {
        const std::uint32_t word = result.present_words[word_index];
        bool reset_index_from_this_bitmap = false;
        for (std::size_t bit = 0U; bit < 31U; ++bit) {
            if ((word & (std::uint32_t{1U} << bit)) == 0U) continue;

            if (bit == 29U) {
                result.fields.push_back(RadiotapField{29U, cursor, 0U});
                reset_index_from_this_bitmap = true;
                vendor_namespace_active = false;
                continue;
            }
            if (bit == 30U) {
                std::size_t aligned{};
                if (!align_offset(cursor, 2U, aligned) ||
                    !has_bytes(bytes.first(result.length), aligned, 6U)) {
                    fail(result, RadiotapParseStatus::Truncated, "truncated radiotap vendor namespace header");
                    return result;
                }
                const std::size_t vendor_length = read_u16(bytes, aligned + 4U);
                if (!has_bytes(bytes.first(result.length), aligned + 6U, vendor_length)) {
                    fail(result, RadiotapParseStatus::Truncated, "truncated radiotap vendor namespace data");
                    return result;
                }
                result.fields.push_back(RadiotapField{30U, aligned, 6U + vendor_length});
                cursor = aligned + 6U + vendor_length;
                reset_index_from_this_bitmap = true;
                vendor_namespace_active = true;
                continue;
            }
            if (vendor_namespace_active) {
                fail(result, RadiotapParseStatus::UnsupportedField,
                     "radiotap vendor namespace fields are not decoded");
                return result;
            }
            const std::size_t field_number = namespace_index_base + bit;
            if (field_number >= field_layouts.size()) {
                fail(result, RadiotapParseStatus::UnsupportedField,
                     "radiotap field layout is unknown");
                return result;
            }

            const FieldLayout layout = field_layouts[field_number];
            std::size_t aligned{};
            if (!align_offset(cursor, layout.alignment, aligned)) {
                fail(result, RadiotapParseStatus::InvalidHeader, "radiotap field offset overflow");
                return result;
            }
            std::size_t field_length = layout.length;
            if (field_number == 28U) {
                if (!has_bytes(bytes.first(result.length), aligned, 4U)) {
                    fail(result, RadiotapParseStatus::Truncated, "truncated radiotap TLV header");
                    return result;
                }
                field_length = 4U + read_u16(bytes, aligned + 2U);
            }
            if (!has_bytes(bytes.first(result.length), aligned, field_length)) {
                fail(result, RadiotapParseStatus::Truncated, "radiotap field exceeds declared header length");
                return result;
            }
            result.fields.push_back(RadiotapField{
                static_cast<std::uint16_t>(field_number), aligned, field_length});
            cursor = aligned + field_length;
        }
        if (word_index + 1U < result.present_words.size()) {
            if (reset_index_from_this_bitmap) {
                namespace_index_base = 0U;
            } else {
                namespace_index_base += 32U;
            }
        }
    }

    if (cursor > result.length) {
        fail(result, RadiotapParseStatus::InvalidHeader, "radiotap fields exceed declared header length");
        return result;
    }
    result.status = RadiotapParseStatus::Ok;
    return result;
}

} // namespace wirescope
