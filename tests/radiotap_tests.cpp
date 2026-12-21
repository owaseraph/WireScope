#include "wirescope/radiotap_parser.hpp"

#include <cassert>
#include <array>
#include <cstdint>
#include <iostream>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

void test_empty_header() {
    const Bytes bytes{0U, 0U, 8U, 0U, 0U, 0U, 0U, 0U, 0x08U, 0x00U};
    const auto result = wirescope::parse_radiotap(bytes);
    assert(result.status == wirescope::RadiotapParseStatus::Ok);
    assert(result.version == 0U);
    assert(result.length == 8U);
    assert(result.payload_offset == 8U);
    assert(result.present_words.size() == 1U);
    assert(result.fields.empty());
}

void test_field_alignment() {
    // Flags is byte aligned; Channel must start at offset 10, aligned to two bytes.
    const Bytes bytes{
        0U, 0U, 14U, 0U, 0x0aU, 0U, 0U, 0U,
        0x10U, 0U, 0x6cU, 0x09U, 0xa0U, 0U,
        0x08U, 0x00U,
    };
    const auto result = wirescope::parse_radiotap(bytes);
    assert(result.status == wirescope::RadiotapParseStatus::Ok);
    assert(result.fields.size() == 2U);
    assert(result.fields[0U].index == 1U);
    assert(result.fields[0U].offset == 8U);
    assert(result.fields[0U].length == 1U);
    assert(result.fields[1U].index == 3U);
    assert(result.fields[1U].offset == 10U);
    assert(result.fields[1U].length == 4U);
    assert(result.payload_offset == 14U);
}

void test_known_fixed_field_layouts() {
    constexpr std::array<std::size_t, 28> alignments{
        8U, 1U, 1U, 2U, 2U, 1U, 1U, 2U, 2U, 2U, 1U, 1U, 1U, 1U,
        2U, 2U, 1U, 1U, 4U, 1U, 4U, 2U, 8U, 2U, 2U, 2U, 1U, 2U};
    constexpr std::array<std::size_t, 28> lengths{
        8U, 1U, 1U, 4U, 2U, 1U, 1U, 2U, 2U, 2U, 1U, 1U, 1U, 1U,
        2U, 2U, 1U, 1U, 8U, 3U, 8U, 12U, 12U, 12U, 12U, 6U, 1U, 4U};

    for (std::size_t field = 0U; field < alignments.size(); ++field) {
        const std::size_t alignment = alignments[field];
        const std::size_t field_offset = 8U + ((alignment - (8U % alignment)) % alignment);
        const std::size_t header_length = field_offset + lengths[field];
        Bytes bytes(header_length, 0U);
        bytes[2U] = static_cast<std::uint8_t>(header_length & 0xffU);
        bytes[3U] = static_cast<std::uint8_t>((header_length >> 8U) & 0xffU);
        bytes[4U + (field / 8U)] = static_cast<std::uint8_t>(1U << (field % 8U));
        const auto result = wirescope::parse_radiotap(bytes);
        assert(result.status == wirescope::RadiotapParseStatus::Ok);
        assert(result.fields.size() == 1U);
        assert(result.fields[0U].index == field);
        assert(result.fields[0U].offset == field_offset);
        assert(result.fields[0U].length == lengths[field]);
    }
}

void test_extended_present_bitmap() {
    const Bytes bytes{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x80U,
                      0U, 0U, 0U, 0U, 0x08U};
    const auto result = wirescope::parse_radiotap(bytes);
    assert(result.status == wirescope::RadiotapParseStatus::Ok);
    assert(result.present_words.size() == 2U);
    assert(result.present_words[0U] == 0x80000000U);
    assert(result.present_words[1U] == 0U);
    assert(result.payload_offset == 12U);

    // The Radiotap namespace marker is also reserved in every extended word.
    const Bytes extended_namespace{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x80U,
                                   0U, 0U, 0U, 0x20U};
    const auto namespace_result = wirescope::parse_radiotap(extended_namespace);
    assert(namespace_result.status == wirescope::RadiotapParseStatus::Ok);
    assert(namespace_result.fields.size() == 1U);
    assert(namespace_result.fields[0U].index == 29U);

    // A namespace marker resets the field index for the following bitmap.
    const Bytes reset_namespace{
        0U, 0U, 24U, 0U, 0U, 0U, 0U, 0xa0U,
        1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    const auto reset_result = wirescope::parse_radiotap(reset_namespace);
    assert(reset_result.status == wirescope::RadiotapParseStatus::Ok);
    assert(reset_result.fields.size() == 2U);
    assert(reset_result.fields[1U].index == 0U);
    assert(reset_result.fields[1U].offset == 16U);

    const Bytes unknown_extended{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x80U,
                                 1U, 0U, 0U, 0U};
    assert(wirescope::parse_radiotap(unknown_extended).status ==
           wirescope::RadiotapParseStatus::UnsupportedField);
}

void test_variable_tlv_field() {
    // TLV starts at offset 8; its four-byte header declares a two-byte value.
    const Bytes bytes{0U, 0U, 14U, 0U, 0U, 0U, 0U, 0x10U,
                      1U, 0U, 2U, 0U, 0xaaU, 0xbbU};
    const auto result = wirescope::parse_radiotap(bytes);
    assert(result.status == wirescope::RadiotapParseStatus::Ok);
    assert(result.fields.size() == 1U);
    assert(result.fields[0U].index == 28U);
    assert(result.fields[0U].offset == 8U);
    assert(result.fields[0U].length == 6U);

    // A TLV following a one-byte field is aligned to four bytes.
    const Bytes aligned_bytes{
        0U, 0U, 18U, 0U, 2U, 0U, 0U, 0x10U,
        0x10U, 0U, 0U, 0U, 1U, 0U, 2U, 0U, 0xaaU, 0xbbU};
    const auto aligned = wirescope::parse_radiotap(aligned_bytes);
    assert(aligned.status == wirescope::RadiotapParseStatus::Ok);
    assert(aligned.fields.size() == 2U);
    assert(aligned.fields[0U].offset == 8U);
    assert(aligned.fields[1U].index == 28U);
    assert(aligned.fields[1U].offset == 12U);
}

void test_malformed_and_unsupported_headers() {
    assert(wirescope::parse_radiotap(Bytes{0U, 0U, 8U}).status ==
           wirescope::RadiotapParseStatus::Truncated);
    assert(wirescope::parse_radiotap(Bytes{0U, 0U, 7U, 0U, 0U, 0U, 0U, 0U}).status ==
           wirescope::RadiotapParseStatus::InvalidHeader);
    assert(wirescope::parse_radiotap(Bytes{1U, 0U, 8U, 0U, 0U, 0U, 0U, 0U}).status ==
           wirescope::RadiotapParseStatus::InvalidHeader);
    assert(wirescope::parse_radiotap(Bytes{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x80U}).status ==
           wirescope::RadiotapParseStatus::Truncated);

    // A known field whose data is absent is truncated at the declared boundary.
    const auto truncated_field = wirescope::parse_radiotap(
        Bytes{0U, 0U, 8U, 0U, 0x20U, 0U, 0U, 0U});
    assert(truncated_field.status == wirescope::RadiotapParseStatus::Truncated);

    const auto truncated_tlv = wirescope::parse_radiotap(
        Bytes{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x10U, 1U, 0U, 4U, 0U});
    assert(truncated_tlv.status == wirescope::RadiotapParseStatus::Truncated);

    const auto truncated_vendor = wirescope::parse_radiotap(
        Bytes{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x40U, 0U, 0U, 0U, 0U});
    assert(truncated_vendor.status == wirescope::RadiotapParseStatus::Truncated);

    const auto vendor = wirescope::parse_radiotap(
        Bytes{0U, 0U, 14U, 0U, 0U, 0U, 0U, 0x40U, 0U, 0U, 0U, 0U, 0U, 0U});
    assert(vendor.status == wirescope::RadiotapParseStatus::Ok);
    assert(vendor.fields.size() == 1U);
    assert(vendor.fields[0U].index == 30U);

    const Bytes vendor_followed_by_extension{
        0U, 0U, 18U, 0U, 0U, 0U, 0U, 0xc0U,
        1U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U};
    const auto vendor_extension = wirescope::parse_radiotap(vendor_followed_by_extension);
    assert(vendor_extension.status == wirescope::RadiotapParseStatus::UnsupportedField);
}

} // namespace

int main() {
    test_empty_header();
    test_field_alignment();
    test_known_fixed_field_layouts();
    test_extended_present_bitmap();
    test_variable_tlv_field();
    test_malformed_and_unsupported_headers();
    std::cout << "Radiotap parser tests passed.\n";
}
