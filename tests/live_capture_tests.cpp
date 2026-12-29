#include "wirescope/decoder.hpp"
#include "wirescope/analysis_engine.hpp"
#include "wirescope/pcap_io.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <tuple>
#include <utility>
#include <vector>

namespace {
struct ReceiveStep {
    ssize_t result{};
    int error{};
    sa_family_t family{AF_PACKET};
    socklen_t address_length{static_cast<socklen_t>(sizeof(sockaddr_ll))};
    std::uint16_t hardware_type{ARPHRD_ETHER};
    std::uint16_t protocol{htons(ETH_P_IP)};
    std::uint8_t fill{0x5aU};
    std::vector<std::uint8_t> bytes;
    int interface_index{7};
};

ReceiveStep received(ssize_t result) {
    ReceiveStep step;
    step.result = result;
    return step;
}

struct State {
    unsigned interface_index{7U};
    int interface_lookup_error{};
    short interface_flags{IFF_UP};
    int interface_flags_error{};
    int socket_result{42};
    int socket_error{};
    bool timeout_fails{};
    int timeout_error{EINVAL};
    bool bind_fails{};
    int bind_error{EINVAL};
    bool membership_fails{};
    int membership_error{EPERM};
    bool statistics_fails{};
    int statistics_error{ENOPROTOOPT};
    tpacket_stats packet_statistics{17U, 3U};
    unsigned socket_calls{};
    unsigned bind_calls{};
    unsigned timeout_calls{};
    unsigned membership_add_calls{};
    unsigned membership_drop_calls{};
    unsigned close_calls{};
    unsigned statistics_calls{};
    bool bind_metadata_valid{};
    int receive_flags{};
    bool timeout_value_valid{};
    bool reception_active{};
    bool socket_closed{};
    std::vector<ReceiveStep> receives;
    std::size_t next_receive{};
};

State state;

void reset() { state = State{}; }
void assert_closed_once() { assert(state.close_calls == 1U); }

void test_frame_bytes_lengths_and_network_order() {
    reset();
    constexpr ssize_t wire_length = 262147;
    state.receives.push_back(received(wire_length));
    unsigned handled = 0U;
    wirescope::AnalysisEngine engine;
    const auto before_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    wirescope::CaptureDiagnostic diagnostic;
    const bool ok = wirescope::capture_live("fake0", false, [&](const auto& packet) {
        ++handled;
        const auto after_us = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        assert(packet.timestamp_us >= before_us && packet.timestamp_us <= after_us);
        assert(packet.wire_length == static_cast<std::uint32_t>(wire_length));
        assert(packet.bytes.size() == 262144U);
        assert(packet.bytes.front() == 0x5aU && packet.bytes.back() == 0x5aU);
        const auto* hardware = std::get_if<wirescope::LinuxHardwareType>(&packet.link_type.framing);
        assert(hardware != nullptr && hardware->value == ARPHRD_ETHER);
        assert(packet.link_type.linux_protocol.value == ETH_P_IP);
        assert(engine.ingest(packet));
        assert(engine.packets().front().captured.timestamp_us == packet.timestamp_us);
        assert(engine.packets().front().captured.bytes.size() == 262144U);
        assert(engine.packets().front().captured.wire_length ==
               static_cast<std::uint32_t>(wire_length));
        return false;
    }, [] { return false; }, diagnostic);
    assert(ok && diagnostic.category == wirescope::CaptureErrorCategory::None && handled == 1U);
    assert(state.timeout_calls == 1U);
    assert(state.timeout_value_valid);
    assert(state.receive_flags == MSG_TRUNC);
    assert(state.bind_metadata_valid);
    assert_closed_once();
}

void test_kernel_statistics_are_read_at_session_end() {
    reset();
    state.receives.push_back(received(14));
    wirescope::CaptureDiagnostic diagnostic;
    wirescope::CaptureStatistics statistics;
    const bool ok = wirescope::capture_live("fake0", false,
        [](const auto&) { return false; }, [] { return false; }, diagnostic, &statistics);
    assert(ok && diagnostic.category == wirescope::CaptureErrorCategory::None);
    assert(state.statistics_calls == 1U);
    assert(statistics.kernel_socket_statistics_available);
    assert(statistics.kernel_socket_packets == 17U);
    assert(statistics.kernel_socket_drops == 3U);
    assert_closed_once();

    reset();
    state.statistics_fails = true;
    state.receives.push_back(received(14));
    statistics.kernel_socket_statistics_available = true;
    statistics.kernel_socket_packets = 99U;
    statistics.kernel_socket_drops = 88U;
    const bool unavailable = wirescope::capture_live("fake0", false,
        [](const auto&) { return false; }, [] { return false; }, diagnostic, &statistics);
    assert(unavailable);
    assert(state.statistics_calls == 1U);
    assert(!statistics.kernel_socket_statistics_available);
    assert(statistics.kernel_socket_packets == 0U && statistics.kernel_socket_drops == 0U);
    assert_closed_once();
}

void test_long_interface_name_is_rejected_before_lookup() {
    reset();
    const std::string name(static_cast<std::size_t>(IFNAMSIZ), 'x');
    wirescope::CaptureDiagnostic diagnostic;
    wirescope::CaptureStatistics statistics;
    const bool ok = wirescope::capture_live(name, false,
        [](const auto&) { return true; }, [] { return true; }, diagnostic, &statistics);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InvalidInterface);
    assert(diagnostic.message.find("too long") != std::string::npos);
    assert(state.socket_calls == 0U && state.close_calls == 0U);
    assert(!statistics.kernel_socket_statistics_available);
}

void test_receive_interface_must_match_selected_interface() {
    for (const int index : {0, -1, 8}) {
        reset();
        auto step = received(14);
        step.interface_index = index;
        state.receives.push_back(step);
        wirescope::CaptureDiagnostic diagnostic;
        wirescope::CaptureStatistics statistics;
        const bool ok = wirescope::capture_live("fake0", false, [](const auto&) {
            assert(false && "packets from another interface must not reach analysis");
            return true;
        }, [] { return false; }, diagnostic, &statistics);
        assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::ReceiveFailed);
        assert(diagnostic.fatal && diagnostic.interface_name == "fake0");
        assert(diagnostic.message.find("interface index") != std::string::npos);
        assert(!diagnostic.system_error.has_value());
        assert(statistics.kernel_socket_statistics_available);
        assert(state.statistics_calls == 1U);
        assert_closed_once();
    }
}

void test_selected_interface_activation_and_descriptor_lifetime() {
    reset();
    state.interface_index = 19U;
    state.socket_result = 73;
    auto step = received(14);
    step.interface_index = 19;
    state.receives.push_back(step);
    wirescope::CaptureDiagnostic diagnostic;
    wirescope::CaptureStatistics statistics;
    unsigned handled = 0U;
    const bool ok = wirescope::capture_live("selected0", false, [&](const auto&) {
        ++handled;
        return false;
    }, [] { return false; }, diagnostic, &statistics);
    assert(ok && handled == 1U && state.bind_metadata_valid);
    assert(state.statistics_calls == 1U && statistics.kernel_socket_statistics_available);
    assert_closed_once();
}

void test_unsupported_hardware_is_retained() {
    reset();
    auto step = received(4);
    step.hardware_type = 778U;
    step.protocol = htons(ETH_P_IPV6);
    state.receives.push_back(step);
    wirescope::CaptureDiagnostic diagnostic;
    const bool ok = wirescope::capture_live("fake0", false, [](const auto& packet) {
        const auto* hardware = std::get_if<wirescope::LinuxHardwareType>(&packet.link_type.framing);
        assert(hardware != nullptr && hardware->value == 778U);
        assert(packet.link_type.linux_protocol.value == ETH_P_IPV6);
        assert(packet.bytes.size() == 4U);
        return false;
    }, [] { return false; }, diagnostic);
    assert(ok && diagnostic.category == wirescope::CaptureErrorCategory::UnsupportedLinkLayer);
    assert(!diagnostic.fatal && diagnostic.interface_name == "fake0");
    assert(diagnostic.message.find("hardware type 778") != std::string::npos);
    assert(wirescope::capture_diagnostic_exit_code(diagnostic) == 0);
    assert_closed_once();
}

void test_wireless_hardware_types_reach_shared_decoder() {
    const std::vector<std::uint8_t> ack_frame{
        0xd4U, 0U, 0U, 0U, 0x02U, 0U, 0U, 0U, 0U, 1U};
    std::vector<std::uint8_t> radiotap_ack{0U, 0U, 8U, 0U, 0U, 0U, 0U, 0U};
    radiotap_ack.insert(radiotap_ack.end(), ack_frame.begin(), ack_frame.end());

    for (const auto& [hardware_type, frame_bytes, expected_encapsulation] : {
             std::tuple{static_cast<std::uint16_t>(ARPHRD_IEEE80211), ack_frame,
                        wirescope::WirelessEncapsulation::RawIeee80211},
             std::tuple{static_cast<std::uint16_t>(ARPHRD_IEEE80211_RADIOTAP), radiotap_ack,
                        wirescope::WirelessEncapsulation::Radiotap}}) {
        reset();
        auto step = received(static_cast<ssize_t>(frame_bytes.size()));
        step.hardware_type = hardware_type;
        step.protocol = htons(ETH_P_IP); // Must not override the hardware framing namespace.
        step.bytes = frame_bytes;
        state.receives.push_back(std::move(step));

        bool decoded = false;
        wirescope::AnalysisEngine engine;
        wirescope::CaptureDiagnostic diagnostic;
        const bool ok = wirescope::capture_live("monitor0", false,
            [&](const wirescope::CapturedPacket& packet) {
                const auto* linux_hardware = std::get_if<wirescope::LinuxHardwareType>(
                    &packet.link_type.framing);
                assert(linux_hardware != nullptr && linux_hardware->value == hardware_type);
                assert(packet.link_type.linux_protocol.value == ETH_P_IP);
                const auto summary = wirescope::decode_packet(
                    packet.link_type, packet.bytes, packet.wire_length);
                assert(summary.wireless.has_value());
                assert(summary.wireless->encapsulation == expected_encapsulation);
                assert(summary.wireless->ieee80211->status ==
                       wirescope::Ieee80211ParseStatus::Ok);
                assert(engine.ingest(packet));
                assert(engine.packets().front().decoded.wireless->encapsulation ==
                       expected_encapsulation);
                assert(engine.packets().front().captured.link_type.linux_protocol.value == ETH_P_IP);
                decoded = true;
                return false;
            }, [] { return false; }, diagnostic);
        assert(ok && diagnostic.category == wirescope::CaptureErrorCategory::None && decoded);
        assert_closed_once();
    }
}

void test_stop_and_handler_false_close_socket() {
    reset();
    wirescope::CaptureDiagnostic diagnostic;
    bool ok = wirescope::capture_live("fake0", false, [](const auto&) {
        assert(false && "stopped capture must not dispatch packets");
        return true;
    }, [] { return true; }, diagnostic);
    assert(ok && diagnostic.category == wirescope::CaptureErrorCategory::None);
    assert_closed_once();

    reset();
    state.receives.push_back(received(1));
    ok = wirescope::capture_live("fake0", true, [](const auto&) { return false; },
                                 [] { return false; }, diagnostic);
    assert(ok && diagnostic.category == wirescope::CaptureErrorCategory::None);
    assert(state.membership_add_calls == 1U && state.membership_drop_calls == 1U);
    assert_closed_once();
}

void test_receive_retry_and_error() {
    reset();
    auto interrupted = received(-1);
    interrupted.error = EINTR;
    state.receives.push_back(interrupted);
    auto timed_out = received(-1);
    timed_out.error = EAGAIN;
    state.receives.push_back(timed_out);
    auto failed = received(-1);
    failed.error = EIO;
    state.receives.push_back(failed);
    wirescope::CaptureDiagnostic diagnostic;
    wirescope::CaptureStatistics statistics;
    const bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                             [] { return false; }, diagnostic, &statistics);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::ReceiveFailed);
    assert(diagnostic.system_error == EIO && diagnostic.interface_name == "fake0");
    assert(state.next_receive == 3U);
    assert(statistics.kernel_socket_statistics_available);
    assert(statistics.kernel_socket_packets == 17U && statistics.kernel_socket_drops == 3U);
    assert_closed_once();
}

void test_invalid_sockaddr_metadata() {
    for (int invalid = 0; invalid < 3; ++invalid) {
        reset();
        auto step = received(1);
        if (invalid == 0) step.address_length = static_cast<socklen_t>(sizeof(sockaddr_ll) - 1U);
        else if (invalid == 1) step.address_length = static_cast<socklen_t>(sizeof(sockaddr_ll) + 1U);
        else step.family = AF_INET;
        state.receives.push_back(step);
        wirescope::CaptureDiagnostic diagnostic;
        const bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                                 [] { return false; }, diagnostic);
        assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::ReceiveFailed);
        assert(diagnostic.message.find("invalid Linux link metadata") != std::string::npos);
        assert_closed_once();
    }
}

void test_setup_errors_close_socket() {
    wirescope::CaptureDiagnostic diagnostic;
    reset();
    state.timeout_fails = true;
    bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                      [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::SocketConfigurationFailed);
    assert(diagnostic.system_error == EINVAL);
    assert(state.bind_calls == 0U);
    assert_closed_once();

    reset();
    state.bind_fails = true;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::SocketBindingFailed);
    assert(diagnostic.system_error == EINVAL);
    assert_closed_once();

    reset();
    state.bind_fails = true;
    state.bind_error = EACCES;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InterfacePermissionDenied);
    assert(diagnostic.system_error == EACCES);
    assert_closed_once();

    reset();
    state.membership_fails = true;
    ok = wirescope::capture_live("fake0", true, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InterfacePermissionDenied);
    assert(diagnostic.system_error == EPERM);
    assert_closed_once();

    reset();
    state.socket_result = -1;
    state.socket_error = EACCES;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::RawSocketPermissionDenied);
    assert(diagnostic.system_error == EACCES && diagnostic.fatal);
    const auto formatted = wirescope::format_capture_diagnostic(diagnostic, "/tmp/Wire Scope");
    assert(formatted.find("CAP_NET_RAW") != std::string::npos);
    assert(formatted.find("sudo setcap cap_net_raw+ep '/tmp/Wire Scope'") != std::string::npos);
    assert(wirescope::capture_diagnostic_exit_code(diagnostic) != 0);
    assert(state.close_calls == 0U);

    reset();
    state.socket_result = -1;
    state.socket_error = EPERM;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::RawSocketPermissionDenied);
    assert(diagnostic.system_error == EPERM);

    reset();
    state.socket_result = -1;
    state.socket_error = EAFNOSUPPORT;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::PacketSocketUnsupported);
    assert(diagnostic.system_error == EAFNOSUPPORT);

    for (const int unsupported_error : {EPROTONOSUPPORT, ESOCKTNOSUPPORT}) {
        reset();
        state.socket_result = -1;
        state.socket_error = unsupported_error;
        ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                     [] { return true; }, diagnostic);
        assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::PacketSocketUnsupported);
        assert(diagnostic.system_error == unsupported_error);
    }

    reset();
    state.interface_index = 0U;
    state.interface_lookup_error = ENXIO;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InvalidInterface);
    assert(diagnostic.system_error == ENXIO && diagnostic.interface_name == "fake0");
    assert(state.socket_calls == 0U && state.close_calls == 0U);

    reset();
    state.interface_index = std::numeric_limits<unsigned>::max();
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InvalidInterface);
    assert(state.socket_calls == 0U && state.close_calls == 0U);
}

void test_wire_length_conversion_guard() {
    if (static_cast<std::uintmax_t>(std::numeric_limits<ssize_t>::max()) <=
        static_cast<std::uintmax_t>(std::numeric_limits<std::uint32_t>::max())) return;
    reset();
    state.receives.push_back(received(static_cast<ssize_t>(
        static_cast<std::uintmax_t>(std::numeric_limits<std::uint32_t>::max()) + 1U)));
    wirescope::CaptureDiagnostic diagnostic;
    const bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                             [] { return false; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::ReceiveFailed);
    assert(diagnostic.message.find("wire length exceeds") != std::string::npos);
    assert_closed_once();
}

void test_interface_state_diagnostics() {
    wirescope::CaptureDiagnostic diagnostic;
    reset();
    state.interface_flags = 0;
    bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                      [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InterfaceDown);
    assert(diagnostic.interface_name == "fake0" && state.bind_calls == 0U);
    assert_closed_once();

    reset();
    state.interface_flags_error = ENODEV;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InterfaceUnavailable);
    assert(diagnostic.system_error == ENODEV);
    assert_closed_once();

    reset();
    state.interface_flags_error = EACCES;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InterfacePermissionDenied);
    assert(diagnostic.system_error == EACCES);
    assert_closed_once();

    reset();
    state.bind_fails = true;
    state.bind_error = ENETDOWN;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::InterfaceDown);
    assert(diagnostic.system_error == ENETDOWN);
    assert_closed_once();
}

void test_socket_termination_diagnostic() {
    reset();
    state.receives.push_back(received(0));
    wirescope::CaptureDiagnostic diagnostic;
    const bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                             [] { return false; }, diagnostic);
    assert(!ok && diagnostic.category == wirescope::CaptureErrorCategory::SocketTerminated);
    assert(diagnostic.system_error == std::nullopt);
    assert_closed_once();
}

void test_exceptions_close_socket() {
    reset();
    state.receives.push_back(received(1));
    bool caught = false;
    wirescope::CaptureStatistics statistics;
    try {
        wirescope::CaptureDiagnostic diagnostic;
        (void)wirescope::capture_live("fake0", false, [](const auto&) -> bool { throw 17; },
                                      [] { return false; }, diagnostic, &statistics);
    } catch (int value) { caught = value == 17; }
    assert(caught);
    assert(state.statistics_calls == 1U && statistics.kernel_socket_statistics_available);
    assert_closed_once();

    reset();
    caught = false;
    try {
        wirescope::CaptureDiagnostic diagnostic;
        (void)wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                      []() -> bool { throw 23; }, diagnostic);
    } catch (int value) { caught = value == 23; }
    assert(caught);
    assert_closed_once();
}
} // namespace

extern "C" int __wrap_socket(int domain, int type, int protocol) {
    ++state.socket_calls;
    // A nonzero protocol would activate all-interface reception before bind.
    assert(domain == AF_PACKET && type == SOCK_RAW && protocol == 0);
    if (state.socket_result < 0) errno = state.socket_error;
    return state.socket_result;
}
extern "C" int __wrap_bind(int fd, const sockaddr* address, socklen_t length) {
    assert(fd == state.socket_result && !state.socket_closed && !state.reception_active);
    ++state.bind_calls;
    const auto* packet_address = reinterpret_cast<const sockaddr_ll*>(address);
    state.bind_metadata_valid = address != nullptr &&
        length == static_cast<socklen_t>(sizeof(sockaddr_ll)) &&
        packet_address->sll_family == AF_PACKET &&
        packet_address->sll_ifindex == static_cast<int>(state.interface_index) &&
        packet_address->sll_protocol == htons(ETH_P_ALL);
    assert(state.bind_metadata_valid);
    if (state.bind_fails) errno = state.bind_error;
    else state.reception_active = true;
    return state.bind_fails ? -1 : 0;
}
extern "C" int __wrap_ioctl(int, unsigned long request, ...) {
    assert(request == SIOCGIFFLAGS);
    va_list arguments;
    va_start(arguments, request);
    auto* interface_request = va_arg(arguments, ifreq*);
    va_end(arguments);
    assert(interface_request != nullptr);
    assert(interface_request->ifr_name[0] != '\0');
    if (state.interface_flags_error != 0) {
        errno = state.interface_flags_error;
        return -1;
    }
    interface_request->ifr_flags = state.interface_flags;
    return 0;
}
extern "C" int __wrap_setsockopt(int, int level, int option, const void* value,
                                  socklen_t value_length) {
    if (level == SOL_SOCKET && option == SO_RCVTIMEO) {
        ++state.timeout_calls;
        if (value_length == static_cast<socklen_t>(sizeof(timeval)) && value != nullptr) {
            const auto* timeout = static_cast<const timeval*>(value);
            state.timeout_value_valid = timeout->tv_sec == 0 && timeout->tv_usec == 250000;
        }
        if (state.timeout_fails) errno = state.timeout_error;
        return state.timeout_fails ? -1 : 0;
    }
    if (level == SOL_PACKET && option == PACKET_ADD_MEMBERSHIP) {
        ++state.membership_add_calls;
        if (state.membership_fails) errno = state.membership_error;
        return state.membership_fails ? -1 : 0;
    }
    if (level == SOL_PACKET && option == PACKET_DROP_MEMBERSHIP) ++state.membership_drop_calls;
    return 0;
}
extern "C" int __wrap_getsockopt(int fd, int level, int option, void* value,
                                    socklen_t* value_length) {
    assert(fd == state.socket_result && !state.socket_closed);
    assert(level == SOL_PACKET && option == PACKET_STATISTICS);
    ++state.statistics_calls;
    if (state.statistics_fails) {
        errno = state.statistics_error;
        return -1;
    }
    assert(value != nullptr && value_length != nullptr);
    assert(*value_length >= static_cast<socklen_t>(sizeof(tpacket_stats)));
    std::memcpy(value, &state.packet_statistics, sizeof(state.packet_statistics));
    *value_length = static_cast<socklen_t>(sizeof(state.packet_statistics));
    return 0;
}
extern "C" ssize_t __wrap_recvfrom(int fd, void* buffer, size_t length, int flags,
                                     sockaddr* address, socklen_t* address_length) {
    assert(fd == state.socket_result && !state.socket_closed && state.reception_active);
    state.receive_flags = flags;
    assert(state.next_receive < state.receives.size());
    const auto step = state.receives[state.next_receive++];
    if (step.result < 0) {
        errno = step.error;
        return -1;
    }
    const auto copy_length = std::min(length, static_cast<std::size_t>(step.result));
    if (step.bytes.empty()) {
        std::memset(buffer, step.fill, copy_length);
    } else {
        assert(copy_length <= step.bytes.size());
        std::memcpy(buffer, step.bytes.data(), copy_length);
    }
    auto* packet_address = reinterpret_cast<sockaddr_ll*>(address);
    *packet_address = sockaddr_ll{};
    packet_address->sll_family = step.family;
    packet_address->sll_hatype = step.hardware_type;
    packet_address->sll_protocol = step.protocol;
    packet_address->sll_ifindex = step.interface_index;
    *address_length = step.address_length;
    return step.result;
}
extern "C" int __wrap_close(int fd) {
    assert(fd == state.socket_result && !state.socket_closed);
    state.socket_closed = true;
    ++state.close_calls;
    return 0;
}
extern "C" unsigned int __wrap_if_nametoindex(const char*) {
    if (state.interface_index == 0U) errno = state.interface_lookup_error;
    return state.interface_index;
}

int main() {
    test_frame_bytes_lengths_and_network_order();
    test_kernel_statistics_are_read_at_session_end();
    test_long_interface_name_is_rejected_before_lookup();
    test_receive_interface_must_match_selected_interface();
    test_selected_interface_activation_and_descriptor_lifetime();
    test_unsupported_hardware_is_retained();
    test_wireless_hardware_types_reach_shared_decoder();
    test_stop_and_handler_false_close_socket();
    test_receive_retry_and_error();
    test_invalid_sockaddr_metadata();
    test_setup_errors_close_socket();
    test_interface_state_diagnostics();
    test_socket_termination_diagnostic();
    test_wire_length_conversion_guard();
    test_exceptions_close_socket();
    std::cout << "Live capture boundary tests passed.\n";
}
