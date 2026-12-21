#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>
#include "wirescope/link_type.hpp"
namespace wirescope {
struct CapturedPacket {std::uint64_t timestamp_us{};std::uint32_t wire_length{};std::vector<std::uint8_t> bytes;LinkType link_type{PcapLinkType{ethernet_pcap_link_type}};};
using PacketHandler=std::function<bool(const CapturedPacket&)>;
using StopPredicate=std::function<bool()>;

enum class CaptureErrorCategory {
    None,
    RawSocketPermissionDenied,
    PacketSocketUnsupported,
    InvalidInterface,
    InterfaceUnavailable,
    InterfaceDown,
    UnsupportedLinkLayer,
    SocketCreationFailed,
    SocketBindingFailed,
    SocketConfigurationFailed,
    InterfacePermissionDenied,
    ReceiveFailed,
    SocketTerminated
};

struct CaptureDiagnostic {
    CaptureErrorCategory category{CaptureErrorCategory::None};
    std::optional<int> system_error;
    std::string interface_name;
    std::string message;
    std::string remediation;
    bool fatal{};
};

// Final per-socket AF_PACKET counters. The kernel snapshot describes packets
// observed by this socket and socket-level drops; it is not interface-wide loss.
struct CaptureStatistics {
    bool kernel_socket_statistics_available{};
    std::uint64_t kernel_socket_packets{};
    std::uint64_t kernel_socket_drops{};
};

[[nodiscard]] std::string format_capture_diagnostic(
    const CaptureDiagnostic& diagnostic, const std::string& executable_path = {});
[[nodiscard]] int capture_diagnostic_exit_code(const CaptureDiagnostic& diagnostic) noexcept;

[[nodiscard]] bool read_pcap_file(const std::string&,const PacketHandler&,std::string& error);
[[nodiscard]] bool capture_live(const std::string& interface_name,bool promiscuous,
                                const PacketHandler&,const StopPredicate& should_stop,
                                CaptureDiagnostic& diagnostic,
                                CaptureStatistics* statistics = nullptr);
[[nodiscard]] std::vector<std::string> list_interfaces();
}
