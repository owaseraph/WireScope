#pragma once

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

struct Ieee80211Frame {
    Ieee80211ParseStatus status{Ieee80211ParseStatus::InvalidFrame};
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
    std::size_t header_length{};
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
// Address roles remain empty when a frame type does not define them or they
// are ambiguous.
[[nodiscard]] Ieee80211Frame parse_ieee80211_frame(
    std::span<const std::uint8_t> bytes
);

} // namespace wirescope
