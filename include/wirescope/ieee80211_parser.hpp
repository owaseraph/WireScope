#pragma once

#include "wirescope/wireless_interpretation.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace wirescope {

using MacAddress = std::array<std::uint8_t, 6>;

enum class Ieee80211ParseStatus {
    Ok,
    Truncated,
    InvalidFrame,
    MalformedInformationElement,
    UnsupportedFrame,
};

enum class Ieee80211FrameType : std::uint8_t {
    Management = 0U,
    Control = 1U,
    Data = 2U,
    Extension = 3U,
};

struct Ieee80211ParseOptions {
    // Capture padding aligns the body relative to the start of the MAC frame.
    bool data_padding{};
    // False when capture metadata makes body interpretation unreliable.
    bool body_available{true};
};

struct Ieee80211Frame {
    Ieee80211ParseStatus status{Ieee80211ParseStatus::InvalidFrame};
    InterpretationStatus body_status{InterpretationStatus::Malformed};
    std::string body_reason;
    Ieee80211FrameType type{Ieee80211FrameType::Management};
    std::uint8_t subtype{};
    std::uint16_t duration{};
    bool to_ds{};
    bool from_ds{};
    bool more_fragments{};
    bool retry{};
    bool power_management{};
    bool more_data{};
    bool protected_frame{};
    bool order{};
    // False for truncated headers and unsupported management +HTC layouts.
    bool header_complete{};
    std::size_t header_length{};
    // Includes capture padding. Only usable with a complete supported header
    // and a non-truncated parse result; body_status gates interpretation.
    std::size_t payload_offset{};
    std::optional<std::uint8_t> qos_tid;
    bool amsdu_present{};
    // QoS bit 8 is treated conservatively; its meaning is context-dependent.
    bool mesh_control_present{};
    std::optional<std::uint16_t> sequence_number;
    std::optional<std::uint8_t> fragment_number;
    std::optional<std::uint16_t> management_status_code;
    std::optional<std::uint16_t> management_reason_code;
    std::optional<std::uint16_t> authentication_algorithm;
    std::optional<std::uint16_t> authentication_transaction;
    std::optional<MacAddress> address1;
    std::optional<MacAddress> address2;
    std::optional<MacAddress> address3;
    std::optional<MacAddress> address4;
    std::optional<MacAddress> receiver;
    std::optional<MacAddress> transmitter;
    std::optional<MacAddress> bssid;
    std::optional<std::vector<std::uint8_t>> ssid;
    std::string error;
};

// Parses one 802.11 MAC frame, including selected validated management fields.
// Ok describes structural success, not decrypted or authenticated content.
// Protected, fragmented and unsupported bodies retain header observations.
// Address roles remain empty when a frame type does not define them or they
// are ambiguous.
[[nodiscard]] Ieee80211Frame parse_ieee80211_frame(
    std::span<const std::uint8_t> bytes,
    Ieee80211ParseOptions options = {}
);

} // namespace wirescope
