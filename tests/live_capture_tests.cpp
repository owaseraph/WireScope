#include "wirescope/decoder.hpp"
#include "wirescope/pcap_io.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/socket.h>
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
};

ReceiveStep received(ssize_t result) {
    ReceiveStep step;
    step.result = result;
    return step;
}

struct State {
    unsigned interface_index{7U};
    int socket_result{42};
    bool timeout_fails{};
    bool bind_fails{};
    bool membership_fails{};
    unsigned socket_calls{};
    unsigned bind_calls{};
    unsigned timeout_calls{};
    unsigned membership_add_calls{};
    unsigned membership_drop_calls{};
    unsigned close_calls{};
    int receive_flags{};
    bool timeout_value_valid{};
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
    std::string error;
    const bool ok = wirescope::capture_live("fake0", false, [&](const auto& packet) {
        ++handled;
        assert(packet.wire_length == static_cast<std::uint32_t>(wire_length));
        assert(packet.bytes.size() == 262144U);
        assert(packet.bytes.front() == 0x5aU && packet.bytes.back() == 0x5aU);
        const auto* hardware = std::get_if<wirescope::LinuxHardwareType>(&packet.link_type.framing);
        assert(hardware != nullptr && hardware->value == ARPHRD_ETHER);
        assert(packet.link_type.linux_protocol.value == ETH_P_IP);
        return false;
    }, [] { return false; }, error);
    assert(ok && error.empty() && handled == 1U);
    assert(state.timeout_calls == 1U);
    assert(state.timeout_value_valid);
    assert(state.receive_flags == MSG_TRUNC);
    assert_closed_once();
}

void test_unsupported_hardware_is_retained() {
    reset();
    auto step = received(4);
    step.hardware_type = 778U;
    step.protocol = htons(ETH_P_IPV6);
    state.receives.push_back(step);
    std::string error;
    const bool ok = wirescope::capture_live("fake0", false, [](const auto& packet) {
        const auto* hardware = std::get_if<wirescope::LinuxHardwareType>(&packet.link_type.framing);
        assert(hardware != nullptr && hardware->value == 778U);
        assert(packet.link_type.linux_protocol.value == ETH_P_IPV6);
        assert(packet.bytes.size() == 4U);
        return false;
    }, [] { return false; }, error);
    assert(ok && error.empty());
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
        std::string error;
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
                decoded = true;
                return false;
            }, [] { return false; }, error);
        assert(ok && error.empty() && decoded);
        assert_closed_once();
    }
}

void test_stop_and_handler_false_close_socket() {
    reset();
    std::string error;
    bool ok = wirescope::capture_live("fake0", false, [](const auto&) {
        assert(false && "stopped capture must not dispatch packets");
        return true;
    }, [] { return true; }, error);
    assert(ok && error.empty());
    assert_closed_once();

    reset();
    state.receives.push_back(received(1));
    ok = wirescope::capture_live("fake0", true, [](const auto&) { return false; },
                                 [] { return false; }, error);
    assert(ok && error.empty());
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
    std::string error;
    const bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                             [] { return false; }, error);
    assert(!ok && error == "raw packet receive failed");
    assert(state.next_receive == 3U);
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
        std::string error;
        const bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                                 [] { return false; }, error);
        assert(!ok && error == "raw packet receive returned invalid Linux link metadata");
        assert_closed_once();
    }
}

void test_setup_errors_close_socket() {
    std::string error;
    reset();
    state.timeout_fails = true;
    bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                      [] { return true; }, error);
    assert(!ok && error == "could not set raw socket receive timeout");
    assert(state.bind_calls == 0U);
    assert_closed_once();

    reset();
    state.bind_fails = true;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, error);
    assert(!ok && error == "could not bind raw socket to interface");
    assert_closed_once();

    reset();
    state.membership_fails = true;
    ok = wirescope::capture_live("fake0", true, [](const auto&) { return true; },
                                 [] { return true; }, error);
    assert(!ok && error == "could not enable promiscuous mode");
    assert_closed_once();

    reset();
    state.socket_result = -1;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, error);
    assert(!ok && error.find("could not open raw packet socket") == 0U);
    assert(state.close_calls == 0U);

    reset();
    state.interface_index = 0U;
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, error);
    assert(!ok && error.find("unknown network interface") == 0U);
    assert(state.socket_calls == 0U && state.close_calls == 0U);

    reset();
    state.interface_index = std::numeric_limits<unsigned>::max();
    ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                 [] { return true; }, error);
    assert(!ok && error == "network interface index is out of range");
    assert(state.socket_calls == 0U && state.close_calls == 0U);
}

void test_wire_length_conversion_guard() {
    if (static_cast<std::uintmax_t>(std::numeric_limits<ssize_t>::max()) <=
        static_cast<std::uintmax_t>(std::numeric_limits<std::uint32_t>::max())) return;
    reset();
    state.receives.push_back(received(static_cast<ssize_t>(
        static_cast<std::uintmax_t>(std::numeric_limits<std::uint32_t>::max()) + 1U)));
    std::string error;
    const bool ok = wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                             [] { return false; }, error);
    assert(!ok && error == "raw packet wire length exceeds the supported range");
    assert_closed_once();
}

void test_exceptions_close_socket() {
    reset();
    state.receives.push_back(received(1));
    bool caught = false;
    try {
        std::string error;
        (void)wirescope::capture_live("fake0", false, [](const auto&) -> bool { throw 17; },
                                      [] { return false; }, error);
    } catch (int value) { caught = value == 17; }
    assert(caught);
    assert_closed_once();

    reset();
    caught = false;
    try {
        std::string error;
        (void)wirescope::capture_live("fake0", false, [](const auto&) { return true; },
                                      []() -> bool { throw 23; }, error);
    } catch (int value) { caught = value == 23; }
    assert(caught);
    assert_closed_once();
}
} // namespace

extern "C" int __wrap_socket(int, int, int) {
    ++state.socket_calls;
    return state.socket_result;
}
extern "C" int __wrap_bind(int, const sockaddr*, socklen_t) {
    ++state.bind_calls;
    return state.bind_fails ? -1 : 0;
}
extern "C" int __wrap_setsockopt(int, int level, int option, const void* value,
                                  socklen_t value_length) {
    if (level == SOL_SOCKET && option == SO_RCVTIMEO) {
        ++state.timeout_calls;
        if (value_length == static_cast<socklen_t>(sizeof(timeval)) && value != nullptr) {
            const auto* timeout = static_cast<const timeval*>(value);
            state.timeout_value_valid = timeout->tv_sec == 0 && timeout->tv_usec == 250000;
        }
        return state.timeout_fails ? -1 : 0;
    }
    if (level == SOL_PACKET && option == PACKET_ADD_MEMBERSHIP) {
        ++state.membership_add_calls;
        return state.membership_fails ? -1 : 0;
    }
    if (level == SOL_PACKET && option == PACKET_DROP_MEMBERSHIP) ++state.membership_drop_calls;
    return 0;
}
extern "C" ssize_t __wrap_recvfrom(int, void* buffer, size_t length, int flags,
                                    sockaddr* address, socklen_t* address_length) {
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
    *address_length = step.address_length;
    return step.result;
}
extern "C" int __wrap_close(int) {
    ++state.close_calls;
    return 0;
}
extern "C" unsigned int __wrap_if_nametoindex(const char*) { return state.interface_index; }

int main() {
    test_frame_bytes_lengths_and_network_order();
    test_unsupported_hardware_is_retained();
    test_wireless_hardware_types_reach_shared_decoder();
    test_stop_and_handler_false_close_socket();
    test_receive_retry_and_error();
    test_invalid_sockaddr_metadata();
    test_setup_errors_close_socket();
    test_wire_length_conversion_guard();
    test_exceptions_close_socket();
    std::cout << "Live capture boundary tests passed.\n";
}
