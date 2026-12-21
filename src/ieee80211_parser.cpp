#include "wirescope/ieee80211_parser.hpp"

#include <algorithm>
#include <string_view>

namespace wirescope {
namespace {

constexpr std::size_t frame_control_length = 2U;
constexpr std::size_t minimum_management_or_data_header = 24U;

[[nodiscard]] bool has_bytes(std::span<const std::uint8_t> bytes,
                             std::size_t offset, std::size_t count) {
    return offset <= bytes.size() && count <= bytes.size() - offset;
}

[[nodiscard]] std::uint16_t read_le16(std::span<const std::uint8_t> bytes,
                                      std::size_t offset) {
    return static_cast<std::uint16_t>(bytes[offset]) |
           static_cast<std::uint16_t>(
               static_cast<std::uint16_t>(bytes[offset + 1U]) << 8U);
}

[[nodiscard]] MacAddress read_address(std::span<const std::uint8_t> bytes,
                                      std::size_t offset) {
    MacAddress address{};
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                address.size(), address.begin());
    return address;
}

void set_error(Ieee80211Frame& frame, Ieee80211ParseStatus status,
               std::string_view message) {
    frame.status = status;
    frame.error = message;
}

[[nodiscard]] std::optional<std::size_t> management_ie_offset(
    std::uint8_t subtype) {
    switch (subtype) {
    case 0U: return 28U; // Association request
    case 1U: return 30U; // Association response
    case 2U: return 34U; // Reassociation request
    case 3U: return 30U; // Reassociation response
    case 4U: return 24U; // Probe request
    case 5U: return 36U; // Probe response
    case 8U: return 36U; // Beacon
    default: return std::nullopt;
    }
}

[[nodiscard]] bool parse_information_elements(std::span<const std::uint8_t> bytes,
                                              std::size_t offset,
                                              Ieee80211Frame& frame) {
    while (offset < bytes.size()) {
        if (!has_bytes(bytes, offset, 2U)) {
            set_error(frame, Ieee80211ParseStatus::MalformedInformationElement,
                      "truncated information element header");
            return false;
        }

        const std::uint8_t element_id = bytes[offset];
        const std::size_t element_length = bytes[offset + 1U];
        offset += 2U;
        if (!has_bytes(bytes, offset, element_length)) {
            set_error(frame, Ieee80211ParseStatus::MalformedInformationElement,
                      "information element length exceeds captured frame");
            return false;
        }

        if (element_id == 0U) {
            if (element_length > 32U) {
                set_error(frame, Ieee80211ParseStatus::MalformedInformationElement,
                          "SSID information element exceeds 32 bytes");
                return false;
            }
            if (frame.ssid.has_value()) {
                set_error(frame, Ieee80211ParseStatus::MalformedInformationElement,
                          "duplicate SSID information element");
                return false;
            }
            frame.ssid = std::vector<std::uint8_t>(
                bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                bytes.begin() + static_cast<std::ptrdiff_t>(offset + element_length));
        }
        offset += element_length;
    }
    return true;
}

} // namespace

Ieee80211Frame parse_ieee80211_frame(std::span<const std::uint8_t> bytes) {
    Ieee80211Frame frame;
    if (!has_bytes(bytes, 0U, frame_control_length)) {
        set_error(frame, Ieee80211ParseStatus::Truncated,
                  "truncated IEEE 802.11 frame control");
        return frame;
    }

    const std::uint16_t control = read_le16(bytes, 0U);
    if ((control & 0x0003U) != 0U) {
        set_error(frame, Ieee80211ParseStatus::InvalidFrame,
                  "unsupported IEEE 802.11 protocol version");
        return frame;
    }

    frame.type = static_cast<Ieee80211FrameType>((control >> 2U) & 0x03U);
    frame.subtype = static_cast<std::uint8_t>((control >> 4U) & 0x0fU);
    frame.to_ds = (control & 0x0100U) != 0U;
    frame.from_ds = (control & 0x0200U) != 0U;
    frame.more_fragments = (control & 0x0400U) != 0U;
    frame.retry = (control & 0x0800U) != 0U;
    frame.power_management = (control & 0x1000U) != 0U;
    frame.more_data = (control & 0x2000U) != 0U;
    frame.protected_frame = (control & 0x4000U) != 0U;
    frame.order = (control & 0x8000U) != 0U;

    if (frame.type == Ieee80211FrameType::Extension) {
        set_error(frame, Ieee80211ParseStatus::UnsupportedFrame,
                  "IEEE 802.11 extension frame type is unsupported");
        return frame;
    }

    if (frame.type == Ieee80211FrameType::Control) {
        std::size_t header_length = 0U;
        switch (frame.subtype) {
        case 10U: // PS-Poll
        case 11U: // RTS
        case 14U: // CF-End
        case 15U: // CF-End + CF-Ack
            header_length = 16U;
            break;
        case 12U: // CTS
        case 13U: // ACK
            header_length = 10U;
            break;
        default:
            set_error(frame, Ieee80211ParseStatus::UnsupportedFrame,
                      "unsupported IEEE 802.11 control subtype");
            return frame;
        }
        if (!has_bytes(bytes, 0U, header_length)) {
            set_error(frame, Ieee80211ParseStatus::Truncated,
                      "truncated IEEE 802.11 control header");
            return frame;
        }
        frame.duration = read_le16(bytes, 2U);
        frame.address1 = read_address(bytes, 4U);
        frame.receiver = frame.address1;
        if (header_length >= 16U) {
            frame.address2 = read_address(bytes, 10U);
            frame.transmitter = frame.address2;
        }
        if (frame.subtype == 10U) { // PS-Poll: Address 1 is the BSSID.
            frame.bssid = frame.address1;
        } else if (frame.subtype == 14U || frame.subtype == 15U) {
            // CF-End variants: Address 2 identifies the BSSID.
            frame.bssid = frame.address2;
        }
        frame.header_length = header_length;
        frame.status = Ieee80211ParseStatus::Ok;
        return frame;
    }

    if (!has_bytes(bytes, 0U, minimum_management_or_data_header)) {
        set_error(frame, Ieee80211ParseStatus::Truncated,
                  "truncated IEEE 802.11 management or data header");
        return frame;
    }

    frame.duration = read_le16(bytes, 2U);
    frame.address1 = read_address(bytes, 4U);
    frame.address2 = read_address(bytes, 10U);
    frame.address3 = read_address(bytes, 16U);
    frame.receiver = frame.address1;
    frame.header_length = minimum_management_or_data_header;

    if (frame.type == Ieee80211FrameType::Management) {
        frame.transmitter = frame.address2;
        if (frame.subtype != 4U || (frame.address3 &&
            (frame.address3->front() & 0x01U) == 0U)) frame.bssid = frame.address3;
        const std::uint16_t sequence_control = read_le16(bytes, 22U);
        frame.sequence_number = static_cast<std::uint16_t>(sequence_control >> 4U);
        frame.fragment_number = static_cast<std::uint8_t>(sequence_control & 0x0fU);
        std::size_t required_length = 24U;
        if (const auto ie_offset = management_ie_offset(frame.subtype); ie_offset)
            required_length = *ie_offset;
        if (frame.subtype == 10U || frame.subtype == 12U) required_length = 26U;
        if (frame.subtype == 11U) required_length = 30U;
        if (!has_bytes(bytes, 0U, required_length)) {
            set_error(frame, Ieee80211ParseStatus::Truncated,
                      "truncated fixed fields in management frame");
            return frame;
        }
        switch (frame.subtype) {
        case 1U: case 3U:
            frame.management_status_code = read_le16(bytes, 26U);
            break;
        case 10U: case 12U:
            frame.management_reason_code = read_le16(bytes, 24U);
            break;
        case 11U:
            frame.authentication_algorithm = read_le16(bytes, 24U);
            frame.authentication_transaction = read_le16(bytes, 26U);
            frame.management_status_code = read_le16(bytes, 28U);
            break;
        default: break;
        }
        if (const auto ie_offset = management_ie_offset(frame.subtype); ie_offset) {
            if (!has_bytes(bytes, 0U, *ie_offset)) {
                set_error(frame, Ieee80211ParseStatus::Truncated,
                          "truncated fixed fields in management frame");
                return frame;
            }
            if (!parse_information_elements(bytes, *ie_offset, frame)) {
                return frame;
            }
        }
        frame.status = Ieee80211ParseStatus::Ok;
        return frame;
    }

    if (frame.to_ds && frame.from_ds) {
        if (!has_bytes(bytes, frame.header_length, 6U)) {
            set_error(frame, Ieee80211ParseStatus::Truncated,
                      "truncated four-address data header");
            return frame;
        }
        frame.address4 = read_address(bytes, frame.header_length);
        frame.header_length += 6U;
        frame.receiver = frame.address1;
        frame.transmitter = frame.address2;
    } else if (frame.to_ds) {
        frame.receiver = frame.address1;
        frame.transmitter = frame.address2;
        frame.bssid = frame.address1;
    } else if (frame.from_ds) {
        frame.receiver = frame.address1;
        frame.transmitter = frame.address2;
        frame.bssid = frame.address2;
    } else {
        frame.receiver = frame.address1;
        frame.transmitter = frame.address2;
        frame.bssid = frame.address3;
    }

    if ((frame.subtype & 0x08U) != 0U) {
        if (!has_bytes(bytes, frame.header_length, 2U)) {
            set_error(frame, Ieee80211ParseStatus::Truncated,
                      "truncated QoS control field");
            return frame;
        }
        frame.header_length += 2U;
        if (frame.order) {
            if (!has_bytes(bytes, frame.header_length, 4U)) {
                set_error(frame, Ieee80211ParseStatus::Truncated,
                          "truncated high-throughput control field");
                return frame;
            }
            frame.header_length += 4U;
        }
    }

    frame.status = Ieee80211ParseStatus::Ok;
    return frame;
}

} // namespace wirescope
