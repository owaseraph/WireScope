#include "wirescope/ieee80211_parser.hpp"

#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;
using wirescope::Ieee80211FrameType;
using wirescope::Ieee80211ParseStatus;
using wirescope::InterpretationStatus;

void put_address(Bytes& bytes, std::size_t offset, std::uint8_t first) {
    for (std::size_t i = 0U; i < 6U; ++i) {
        bytes[offset + i] = static_cast<std::uint8_t>(first + i);
    }
}

Bytes make_management(std::uint8_t subtype, std::size_t fixed_length,
                      Bytes information_elements = {}) {
    Bytes bytes(24U + fixed_length, 0U);
    const auto control = static_cast<std::uint16_t>(subtype << 4U);
    bytes[0U] = static_cast<std::uint8_t>(control & 0xffU);
    bytes[1U] = static_cast<std::uint8_t>(control >> 8U);
    put_address(bytes, 4U, 0x10U);
    put_address(bytes, 10U, 0x20U);
    put_address(bytes, 16U, 0x30U);
    bytes.insert(bytes.end(), information_elements.begin(), information_elements.end());
    return bytes;
}

Bytes make_data(std::uint16_t control, std::size_t header_length) {
    Bytes bytes(header_length, 0U);
    bytes[0U] = static_cast<std::uint8_t>(control & 0xffU);
    bytes[1U] = static_cast<std::uint8_t>(control >> 8U);
    put_address(bytes, 4U, 0x10U);
    put_address(bytes, 10U, 0x20U);
    put_address(bytes, 16U, 0x30U);
    if ((control & 0x0300U) == 0x0300U && header_length >= 30U) {
        put_address(bytes, 24U, 0x40U);
    }
    return bytes;
}

void test_management_frame_and_ssid() {
    const Bytes bytes = make_management(8U, 12U,
                                        Bytes{0U, 3U, 'a', 0U, 'p', 1U, 1U, 0x82U});
    const auto frame = wirescope::parse_ieee80211_frame(bytes);
    assert(frame.status == Ieee80211ParseStatus::Ok);
    assert(frame.type == Ieee80211FrameType::Management);
    assert(frame.subtype == 8U);
    assert(frame.header_length == 24U);
    assert(frame.receiver == wirescope::MacAddress{0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U});
    assert(frame.transmitter == wirescope::MacAddress{0x20U, 0x21U, 0x22U, 0x23U, 0x24U, 0x25U});
    assert(frame.bssid == wirescope::MacAddress{0x30U, 0x31U, 0x32U, 0x33U, 0x34U, 0x35U});
    assert(frame.ssid == std::vector<std::uint8_t>({'a', 0U, 'p'}));
}

void test_management_fixed_fields_and_probe_roles() {
    auto response = make_management(1U, 6U);
    response[26U] = 0U;
    response[27U] = 0U;
    const auto parsed_response = wirescope::parse_ieee80211_frame(response);
    assert(parsed_response.status == Ieee80211ParseStatus::Ok);
    assert(parsed_response.management_status_code == 0U);
    assert(parsed_response.sequence_number == 0U);
    assert(parsed_response.fragment_number == 0U);

    auto authentication = make_management(11U, 6U);
    authentication[24U] = 2U;
    authentication[26U] = 3U;
    authentication[28U] = 0U;
    const auto parsed_authentication = wirescope::parse_ieee80211_frame(authentication);
    assert(parsed_authentication.status == Ieee80211ParseStatus::Ok);
    assert(parsed_authentication.authentication_algorithm == 2U);
    assert(parsed_authentication.authentication_transaction == 3U);
    assert(parsed_authentication.management_status_code == 0U);

    auto wildcard_probe = make_management(4U, 0U);
    wildcard_probe[16U] = 0xffU;
    wildcard_probe[17U] = 0xffU;
    wildcard_probe[18U] = 0xffU;
    wildcard_probe[19U] = 0xffU;
    wildcard_probe[20U] = 0xffU;
    wildcard_probe[21U] = 0xffU;
    const auto parsed_probe = wirescope::parse_ieee80211_frame(wildcard_probe);
    assert(parsed_probe.status == Ieee80211ParseStatus::Ok);
    assert(!parsed_probe.bssid.has_value());

    const auto truncated_response = wirescope::parse_ieee80211_frame(make_management(1U, 5U));
    assert(truncated_response.status == Ieee80211ParseStatus::Truncated);
}

void test_ssid_hidden_empty_and_malformed_elements() {
    const auto hidden = wirescope::parse_ieee80211_frame(
        make_management(4U, 0U, Bytes{0U, 0U}));
    assert(hidden.status == Ieee80211ParseStatus::Ok);
    assert(hidden.ssid.has_value());
    assert(hidden.ssid->empty());

    const auto malformed_length = wirescope::parse_ieee80211_frame(
        make_management(4U, 0U, Bytes{0U, 4U, 'x'}));
    assert(malformed_length.status == Ieee80211ParseStatus::MalformedInformationElement);

    const auto malformed_header = wirescope::parse_ieee80211_frame(
        make_management(4U, 0U, Bytes{0U}));
    assert(malformed_header.status == Ieee80211ParseStatus::MalformedInformationElement);

    const auto duplicate = wirescope::parse_ieee80211_frame(
        make_management(4U, 0U, Bytes{0U, 1U, 'a', 0U, 1U, 'b'}));
    assert(duplicate.status == Ieee80211ParseStatus::MalformedInformationElement);

    Bytes overlong_ssid{0U, 33U};
    overlong_ssid.resize(35U, 'x');
    const auto overlong = wirescope::parse_ieee80211_frame(
        make_management(4U, 0U, std::move(overlong_ssid)));
    assert(overlong.status == Ieee80211ParseStatus::MalformedInformationElement);
}

void test_data_address_roles_and_header_lengths() {
    const auto no_ds = wirescope::parse_ieee80211_frame(make_data(0x0008U, 24U));
    assert(no_ds.status == Ieee80211ParseStatus::Ok);
    assert(no_ds.type == Ieee80211FrameType::Data);
    assert(no_ds.bssid == no_ds.address3);
    assert(no_ds.transmitter == no_ds.address2);
    assert(no_ds.receiver == no_ds.address1);

    const auto to_ds = wirescope::parse_ieee80211_frame(make_data(0x0188U, 26U));
    assert(to_ds.status == Ieee80211ParseStatus::Ok);
    assert(to_ds.to_ds);
    assert(!to_ds.from_ds);
    assert(to_ds.bssid == to_ds.address1);
    assert(to_ds.header_length == 26U);

    const auto from_ds = wirescope::parse_ieee80211_frame(make_data(0x0288U, 26U));
    assert(from_ds.status == Ieee80211ParseStatus::Ok);
    assert(from_ds.bssid == from_ds.address2);

    const auto four_address = wirescope::parse_ieee80211_frame(make_data(0x0388U, 32U));
    assert(four_address.status == Ieee80211ParseStatus::Ok);
    assert(four_address.address4.has_value());
    assert(!four_address.bssid.has_value());
    assert(four_address.header_length == 32U);

    const auto qos_ht = wirescope::parse_ieee80211_frame(make_data(0x8388U, 36U));
    assert(qos_ht.status == Ieee80211ParseStatus::Ok);
    assert(qos_ht.order);
    assert(qos_ht.header_length == 36U);
}

void test_control_frame_classification_and_roles() {
    Bytes ack(10U, 0U);
    ack[0U] = 0xd4U; // Control, ACK subtype.
    put_address(ack, 4U, 0x50U);
    const auto ack_frame = wirescope::parse_ieee80211_frame(ack);
    assert(ack_frame.status == Ieee80211ParseStatus::Ok);
    assert(ack_frame.type == Ieee80211FrameType::Control);
    assert(ack_frame.subtype == 13U);
    assert(ack_frame.receiver == ack_frame.address1);
    assert(!ack_frame.transmitter.has_value());

    Bytes rts(16U, 0U);
    rts[0U] = 0xb4U;
    put_address(rts, 4U, 0x50U);
    put_address(rts, 10U, 0x60U);
    const auto rts_frame = wirescope::parse_ieee80211_frame(rts);
    assert(rts_frame.status == Ieee80211ParseStatus::Ok);
    assert(rts_frame.receiver == rts_frame.address1);
    assert(rts_frame.transmitter == rts_frame.address2);
    assert(!rts_frame.bssid.has_value());

    Bytes ps_poll(16U, 0U);
    ps_poll[0U] = 0xa4U;
    put_address(ps_poll, 4U, 0x70U);
    put_address(ps_poll, 10U, 0x80U);
    const auto ps_poll_frame = wirescope::parse_ieee80211_frame(ps_poll);
    assert(ps_poll_frame.status == Ieee80211ParseStatus::Ok);
    assert(ps_poll_frame.subtype == 10U);
    assert(ps_poll_frame.bssid == ps_poll_frame.address1);

    for (const std::uint8_t subtype : std::array<std::uint8_t, 2>{14U, 15U}) {
        Bytes cf_end(16U, 0U);
        cf_end[0U] = static_cast<std::uint8_t>(subtype << 4U | 0x04U);
        put_address(cf_end, 4U, 0x90U);
        put_address(cf_end, 10U, 0xa0U);
        const auto cf_end_frame = wirescope::parse_ieee80211_frame(cf_end);
        assert(cf_end_frame.status == Ieee80211ParseStatus::Ok);
        assert(cf_end_frame.bssid == cf_end_frame.address2);
    }
}

void test_flags_and_invalid_or_truncated_frames() {
    const auto flags = wirescope::parse_ieee80211_frame(
        make_data(0x7c88U, 24U)); // QoS subtype with the retry, power, data and protection flags.
    assert(flags.status == Ieee80211ParseStatus::Truncated);
    assert(flags.retry);
    assert(flags.more_fragments);
    assert(flags.power_management);
    assert(flags.more_data);
    assert(flags.protected_frame);

    assert(wirescope::parse_ieee80211_frame(Bytes{}).status ==
           Ieee80211ParseStatus::Truncated);
    assert(wirescope::parse_ieee80211_frame(Bytes{0x01U, 0U}).status ==
           Ieee80211ParseStatus::InvalidFrame);

    const auto short_management = wirescope::parse_ieee80211_frame(Bytes(23U, 0U));
    assert(short_management.status == Ieee80211ParseStatus::Truncated);

    const auto short_four_address = wirescope::parse_ieee80211_frame(make_data(0x0388U, 28U));
    assert(short_four_address.status == Ieee80211ParseStatus::Truncated);

    Bytes extension(2U, 0U);
    extension[0U] = 0x0cU;
    const auto unsupported = wirescope::parse_ieee80211_frame(extension);
    assert(unsupported.status == Ieee80211ParseStatus::UnsupportedFrame);
    assert(unsupported.type == Ieee80211FrameType::Extension);
}

void assert_no_management_body(const wirescope::Ieee80211Frame& frame) {
    assert(!frame.ssid);
    assert(!frame.management_status_code);
    assert(!frame.management_reason_code);
    assert(!frame.authentication_algorithm);
    assert(!frame.authentication_transaction);
}

void test_protected_management_is_opaque() {
    // Include supported and unknown subtypes, bodies resembling valid fields,
    // malformed IEs, and a bodyless captured header. None is plaintext input.
    for (std::uint8_t subtype = 0U; subtype < 16U; ++subtype) {
        for (const std::size_t body_length : {0U, 1U, 2U, 6U, 12U, 20U}) {
            auto bytes = make_management(subtype, body_length);
            bytes[1U] = 0x40U;
            const auto frame = wirescope::parse_ieee80211_frame(bytes);
            assert(frame.status == Ieee80211ParseStatus::Ok);
            assert(frame.header_complete);
            assert(frame.header_length == 24U);
            assert(frame.payload_offset == 24U);
            assert(frame.body_status == InterpretationStatus::Protected);
            assert(!frame.body_reason.empty());
            assert(frame.error.empty());
            assert(frame.address1 && frame.address2 && frame.address3);
            assert(frame.receiver == frame.address1);
            assert(frame.transmitter == frame.address2);
            assert_no_management_body(frame);
        }
    }
}

void test_fragmented_management_is_not_a_complete_body() {
    for (const auto subtype : std::array<std::uint8_t, 5>{0U, 1U, 8U, 11U, 12U}) {
        for (const bool more_fragments : {false, true}) {
            auto bytes = make_management(subtype, 0U);
            bytes[1U] = more_fragments ? 0x04U : 0U;
            bytes[22U] = more_fragments ? 0x30U : 0x31U;
            bytes[23U] = 0x12U;
            const auto frame = wirescope::parse_ieee80211_frame(bytes);
            assert(frame.status == Ieee80211ParseStatus::Ok);
            assert(frame.header_complete);
            assert(frame.sequence_number == 0x123U);
            assert(frame.fragment_number == (more_fragments ? 0U : 1U));
            assert(frame.body_status == InterpretationStatus::FragmentPending);
            assert_no_management_body(frame);
        }
    }
}

void test_plain_management_and_group_integrity_body_remain_readable() {
    auto authentication = make_management(11U, 6U);
    authentication[24U] = 3U; // SAE is not synonymous with an encrypted body.
    authentication[26U] = 2U;
    auto parsed = wirescope::parse_ieee80211_frame(authentication);
    assert(parsed.status == Ieee80211ParseStatus::Ok);
    assert(parsed.body_status == InterpretationStatus::FullyInterpreted);
    assert(parsed.authentication_algorithm == 3U);
    assert(parsed.authentication_transaction == 2U);
    assert(parsed.management_status_code == 0U);

    for (const auto subtype : std::array<std::uint8_t, 2>{10U, 12U}) {
        auto group = make_management(subtype, 2U);
        group[4U] = 0xffU;
        group[24U] = 3U;
        // A structurally present MMIE is not proof of a valid MIC. The clear
        // reason code remains readable; this parser performs no verification.
        group.insert(group.end(), {76U, 16U});
        group.insert(group.end(), 16U, 0U);
        parsed = wirescope::parse_ieee80211_frame(group);
        assert(parsed.status == Ieee80211ParseStatus::Ok);
        assert(!parsed.protected_frame);
        assert(parsed.management_reason_code == 3U);
        assert(parsed.body_status == InterpretationStatus::FullyInterpreted);
    }
}

void test_unsupported_management_layouts_and_subtypes() {
    for (const auto flags : std::array<std::uint8_t, 4>{0x80U, 0x01U, 0x02U, 0x03U}) {
        auto bytes = make_management(8U, 12U, Bytes{0U, 1U, 'x'});
        bytes[1U] = flags;
        const auto frame = wirescope::parse_ieee80211_frame(bytes);
        assert(frame.status == Ieee80211ParseStatus::Ok);
        assert(frame.body_status == InterpretationStatus::Unsupported);
        assert(frame.receiver && frame.transmitter);
        assert_no_management_body(frame);
        if ((flags & 0x03U) != 0U) assert(!frame.bssid);
        if ((flags & 0x80U) != 0U) assert(!frame.header_complete);
    }
    for (const auto subtype : std::array<std::uint8_t, 6>{6U, 7U, 9U, 13U, 14U, 15U}) {
        const auto frame = wirescope::parse_ieee80211_frame(make_management(subtype, 0U));
        assert(frame.status == Ieee80211ParseStatus::Ok);
        assert(frame.header_complete);
        assert(frame.body_status == InterpretationStatus::Unsupported);
        assert_no_management_body(frame);
    }
}

void test_malformed_body_clears_all_derived_fields() {
    for (const auto subtype : std::array<std::uint8_t, 3>{1U, 3U, 8U}) {
        for (const auto& suffix : std::array<Bytes, 4>{
                 Bytes{0U}, Bytes{0U, 5U, 'x'}, Bytes{0U, 0U}, Bytes{1U}}) {
            Bytes ies{0U, 2U, 'o', 'k'};
            ies.insert(ies.end(), suffix.begin(), suffix.end());
            const std::size_t fixed_length = subtype == 8U ? 12U : 6U;
            const auto frame = wirescope::parse_ieee80211_frame(
                make_management(subtype, fixed_length, ies));
            assert(frame.status == Ieee80211ParseStatus::MalformedInformationElement);
            assert(frame.body_status == InterpretationStatus::Malformed);
            assert(frame.header_complete);
            assert(frame.bssid);
            assert_no_management_body(frame);
        }
    }
}

void test_capture_body_unavailable() {
    for (const bool protected_frame : {false, true}) {
        auto bytes = make_management(8U, 12U, Bytes{0U, 1U, 'x'});
        bytes[1U] = protected_frame ? 0x40U : 0U;
        const auto frame = wirescope::parse_ieee80211_frame(
            bytes, {.body_available = false});
        assert(frame.status == Ieee80211ParseStatus::Ok);
        assert(frame.header_complete);
        assert(frame.protected_frame == protected_frame);
        assert(frame.body_status == InterpretationStatus::Incomplete);
        assert_no_management_body(frame);
    }
    const auto data = wirescope::parse_ieee80211_frame(
        make_data(0x0188U, 26U), {.body_available = false});
    assert(data.status == Ieee80211ParseStatus::Ok);
    assert(data.header_complete && data.qos_tid == 0U);
    assert(data.body_status == InterpretationStatus::Incomplete);

    const auto short_header = wirescope::parse_ieee80211_frame(
        Bytes(23U, 0U), {.body_available = false});
    assert(short_header.status == Ieee80211ParseStatus::Truncated);
    assert(!short_header.header_complete);
    assert(short_header.body_status == InterpretationStatus::Incomplete);
}

void test_data_sequence_qos_and_padding() {
    auto bytes = make_data(0x0188U, 26U);
    bytes[22U] = 0xc0U;
    bytes[23U] = 0xabU;
    bytes[24U] = 0x0bU;
    bytes.insert(bytes.end(), {0x7eU, 0x7eU, 0xaaU, 0xaaU, 0x03U});
    const auto unpadded = wirescope::parse_ieee80211_frame(bytes);
    assert(unpadded.status == Ieee80211ParseStatus::Ok);
    assert(unpadded.sequence_number == 0xabcU);
    assert(unpadded.fragment_number == 0U);
    assert(unpadded.qos_tid == 11U);
    assert(unpadded.header_length == 26U);
    assert(unpadded.payload_offset == 26U);
    assert(!unpadded.amsdu_present && !unpadded.mesh_control_present);

    const auto padded = wirescope::parse_ieee80211_frame(bytes, {.data_padding = true});
    assert(padded.status == Ieee80211ParseStatus::Ok);
    assert(padded.header_complete);
    assert(padded.header_length == 26U);
    assert(padded.payload_offset == 28U);
    assert(bytes[padded.payload_offset] == 0xaaU);
    assert(padded.body_status == InterpretationStatus::FullyInterpreted);

    for (const std::size_t size : {26U, 27U}) {
        bytes.resize(size);
        const auto short_pad = wirescope::parse_ieee80211_frame(
            bytes, {.data_padding = true});
        assert(short_pad.status == Ieee80211ParseStatus::Truncated);
        assert(short_pad.header_complete);
        assert(short_pad.header_length == 26U);
        assert(short_pad.body_status == InterpretationStatus::Incomplete);
    }
    bytes.resize(28U);
    assert(wirescope::parse_ieee80211_frame(bytes, {.data_padding = true}).status ==
           Ieee80211ParseStatus::Ok);

    const auto aligned = wirescope::parse_ieee80211_frame(
        make_data(0x0388U, 32U), {.data_padding = true});
    assert(aligned.header_length == 32U && aligned.payload_offset == 32U);
    assert(aligned.header_complete && aligned.address4);
    const auto four_address = wirescope::parse_ieee80211_frame(
        make_data(0x0308U, 32U), {.data_padding = true});
    assert(four_address.header_length == 30U && four_address.payload_offset == 32U);
}

void test_data_body_interpretation_gates() {
    for (std::uint8_t subtype = 0U; subtype < 16U; ++subtype) {
        const auto control = static_cast<std::uint16_t>(
            (static_cast<unsigned int>(subtype) << 4U) | 0x0008U);
        const auto frame = wirescope::parse_ieee80211_frame(
            make_data(control, (subtype & 0x08U) != 0U ? 26U : 24U));
        assert(frame.status == Ieee80211ParseStatus::Ok && frame.header_complete);
        assert(frame.body_status == ((subtype == 0U || subtype == 8U)
            ? InterpretationStatus::FullyInterpreted : InterpretationStatus::Unsupported));
    }
    for (const auto qos : std::array<std::uint16_t, 3>{0x0087U, 0x0107U, 0x0187U}) {
        auto bytes = make_data(0x0188U, 26U);
        bytes[24U] = static_cast<std::uint8_t>(qos & 0xffU);
        bytes[25U] = static_cast<std::uint8_t>(qos >> 8U);
        const auto frame = wirescope::parse_ieee80211_frame(bytes);
        assert(frame.status == Ieee80211ParseStatus::Ok && frame.header_complete);
        assert(frame.qos_tid == 7U);
        assert(frame.amsdu_present == ((qos & 0x0080U) != 0U));
        assert(frame.mesh_control_present == ((qos & 0x0100U) != 0U));
        assert(frame.body_status == InterpretationStatus::Unsupported);
        assert(frame.bssid && frame.transmitter && frame.receiver);
    }
    const auto ht = wirescope::parse_ieee80211_frame(make_data(0x8188U, 30U));
    assert(ht.status == Ieee80211ParseStatus::Ok && ht.header_complete);
    assert(ht.header_length == 30U && ht.payload_offset == 30U);
    assert(ht.body_status == InterpretationStatus::Unsupported);
    const auto short_ht = wirescope::parse_ieee80211_frame(make_data(0x8188U, 29U));
    assert(short_ht.status == Ieee80211ParseStatus::Truncated);
    assert(!short_ht.header_complete);
    assert(short_ht.qos_tid == 0U);

    const auto protected_data = wirescope::parse_ieee80211_frame(make_data(0x4108U, 24U));
    assert(protected_data.status == Ieee80211ParseStatus::Ok);
    assert(protected_data.header_complete && protected_data.bssid);
    assert(protected_data.body_status == InterpretationStatus::Protected);

    for (const bool more_fragments : {false, true}) {
        auto bytes = make_data(more_fragments ? 0x0508U : 0x0108U, 24U);
        bytes[22U] = more_fragments ? 0U : 1U;
        const auto fragment = wirescope::parse_ieee80211_frame(bytes);
        assert(fragment.status == Ieee80211ParseStatus::Ok);
        assert(fragment.header_complete);
        assert(fragment.body_status == InterpretationStatus::FragmentPending);
    }
}

void test_structural_body_statuses() {
    const auto incomplete = wirescope::parse_ieee80211_frame(Bytes{0U});
    assert(incomplete.body_status == InterpretationStatus::Incomplete);
    assert(!incomplete.header_complete && !incomplete.body_reason.empty());
    const auto invalid = wirescope::parse_ieee80211_frame(Bytes{1U, 0U});
    assert(invalid.status == Ieee80211ParseStatus::InvalidFrame);
    assert(invalid.body_status == InterpretationStatus::Malformed);
    const auto extension = wirescope::parse_ieee80211_frame(Bytes{0x0cU, 0U});
    assert(extension.body_status == InterpretationStatus::Unsupported);
    assert(!extension.header_complete);
    const auto fixed = wirescope::parse_ieee80211_frame(make_management(11U, 5U));
    assert(fixed.status == Ieee80211ParseStatus::Truncated);
    assert(fixed.header_complete && fixed.body_status == InterpretationStatus::Incomplete);
    assert_no_management_body(fixed);
}

void test_header_prefix_boundaries() {
    const std::array<Bytes, 4> frames{
        make_management(12U, 0U), make_data(0x4108U, 24U),
        make_data(0x4388U, 32U), make_data(0xc388U, 36U)};
    for (auto bytes : frames) {
        if (bytes[0U] == 0xc0U) bytes[1U] = 0x40U;
        for (std::size_t length = 0U; length < bytes.size(); ++length) {
            const auto frame = wirescope::parse_ieee80211_frame(
                std::span<const std::uint8_t>(bytes).first(length));
            assert(frame.status == Ieee80211ParseStatus::Truncated);
            assert(!frame.header_complete);
            assert(frame.body_status == InterpretationStatus::Incomplete);
            assert_no_management_body(frame);
        }
        const auto frame = wirescope::parse_ieee80211_frame(bytes);
        assert(frame.status == Ieee80211ParseStatus::Ok);
        assert(frame.header_complete);
        assert(frame.body_status == InterpretationStatus::Protected);
        assert_no_management_body(frame);
    }
}

} // namespace

int main() {
    test_management_frame_and_ssid();
    test_management_fixed_fields_and_probe_roles();
    test_ssid_hidden_empty_and_malformed_elements();
    test_data_address_roles_and_header_lengths();
    test_control_frame_classification_and_roles();
    test_flags_and_invalid_or_truncated_frames();
    test_protected_management_is_opaque();
    test_fragmented_management_is_not_a_complete_body();
    test_plain_management_and_group_integrity_body_remain_readable();
    test_unsupported_management_layouts_and_subtypes();
    test_malformed_body_clears_all_derived_fields();
    test_capture_body_unavailable();
    test_data_sequence_qos_and_padding();
    test_data_body_interpretation_gates();
    test_structural_body_statuses();
    test_header_prefix_boundaries();
    std::cout << "IEEE 802.11 parser tests passed.\n";
}
