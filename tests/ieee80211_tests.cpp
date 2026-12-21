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

} // namespace

int main() {
    test_management_frame_and_ssid();
    test_management_fixed_fields_and_probe_roles();
    test_ssid_hidden_empty_and_malformed_elements();
    test_data_address_roles_and_header_lengths();
    test_control_frame_classification_and_roles();
    test_flags_and_invalid_or_truncated_frames();
    std::cout << "IEEE 802.11 parser tests passed.\n";
}
