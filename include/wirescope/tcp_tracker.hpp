#pragma once
#include "wirescope/common.hpp"
#include "wirescope/decoder.hpp"
#include <cstddef>
#include <cstdint>
#include <map>
#include <deque>

namespace wirescope {
enum class TcpState { Unknown, SynSent, SynReceived, Established, FinWait, CloseWait, TimeWait, Closed, Reset, Midstream };
[[nodiscard]] const char* tcp_state_name(TcpState state) noexcept;
struct TcpConnection {
    std::uint64_t id{};
    Endpoint a, b;
    Endpoint initiator;
    bool has_initiator{};
    std::uint32_t initial_syn_sequence{};
    bool has_syn_sequence{};
    TcpState state_a{TcpState::Unknown}, state_b{TcpState::Unknown};
    std::uint64_t first_seen_us{}, last_seen_us{}, packets{}, bytes{};
    std::uint64_t packets_a_to_b{}, packets_b_to_a{}, bytes_a_to_b{}, bytes_b_to_a{};
    std::uint64_t syn{}, syn_ack{}, ack{}, fin{}, rst{};
    bool expired{};
};
class TcpConnectionTracker {
public:
    void observe(const PacketSummary& packet, std::uint64_t timestamp_us);
    [[nodiscard]] std::size_t expire_idle(std::uint64_t now_us, std::uint64_t timeout_us);
    void set_history_limits(std::size_t max_connections,
                            std::size_t max_active_connections) noexcept;
    [[nodiscard]] const std::deque<TcpConnection>& connections() const noexcept { return connections_; }
    [[nodiscard]] std::size_t size() const noexcept { return connections_.size(); }
    [[nodiscard]] std::size_t active_size() const noexcept { return active_.size(); }
    [[nodiscard]] std::uint64_t expired_count() const noexcept { return expired_count_; }
    [[nodiscard]] std::uint64_t history_evicted_count() const noexcept {
        return history_evicted_count_;
    }
    [[nodiscard]] std::uint64_t active_limit_rejected_count() const noexcept {
        return active_limit_rejected_count_;
    }
private:
    struct Key { Endpoint a,b; friend bool operator<(const Key& x,const Key& y) { return x.a<y.a || (!(y.a<x.a)&&x.b<y.b); } };
    std::deque<TcpConnection> connections_;
    std::map<Key,TcpConnection*> active_;
    std::uint64_t next_id_{1};
    std::size_t max_connections_{10'000U};
    std::size_t max_active_connections_{2'000U};
    std::uint64_t expired_count_{};
    std::uint64_t history_evicted_count_{};
    std::uint64_t active_limit_rejected_count_{};
};
}
