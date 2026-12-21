#pragma once

#include "wirescope/pcap_io.hpp"

#include <condition_variable>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <vector>
#include <utility>
#include <limits>

class BoundedCaptureQueue {
public:
    struct Limits {
        std::size_t packets{1024U};
        std::size_t captured_bytes{16U * 1024U * 1024U};
    };

    BoundedCaptureQueue() = default;
    explicit BoundedCaptureQueue(Limits limits) : limits_(limits) {}

    // Offline reads wait for room; live capture rejects newest packets on overflow.
    [[nodiscard]] bool push(wirescope::CapturedPacket packet, bool wait_for_room) {
        std::unique_lock lock(mutex_);
        if (closed_) return false;
        if (received_packets_ != std::numeric_limits<std::uint64_t>::max()) ++received_packets_;
        const std::size_t bytes = packet.bytes.size();
        if (limits_.packets == 0U || limits_.captured_bytes == 0U) {
            count_drop(bytes);
            return false;
        }
        if (bytes > limits_.captured_bytes) {
            count_drop(bytes);
            return false;
        }
        if (wait_for_room) {
            room_available_.wait(lock, [&] {
                return closed_ || (queue_.size() < limits_.packets &&
                    bytes <= limits_.captured_bytes - queued_bytes_);
            });
        }
        if (closed_) return false;
        if (queue_.size() >= limits_.packets || bytes > limits_.captured_bytes - queued_bytes_) {
            count_drop(bytes);
            return false;
        }
        queued_bytes_ += bytes;
        queue_.push_back(std::move(packet));
        return true;
    }

    [[nodiscard]] std::vector<wirescope::CapturedPacket> take(std::size_t maximum_packets) {
        std::vector<wirescope::CapturedPacket> result;
        std::lock_guard lock(mutex_);
        const std::size_t count = std::min(maximum_packets, queue_.size());
        result.reserve(count);
        for (std::size_t index = 0U; index < count; ++index) {
            queued_bytes_ -= queue_.front().bytes.size();
            result.push_back(std::move(queue_.front()));
            queue_.pop_front();
        }
        room_available_.notify_all();
        return result;
    }

    void close() {
        std::lock_guard lock(mutex_);
        closed_ = true;
        room_available_.notify_all();
    }

    [[nodiscard]] std::size_t size() const {
        std::lock_guard lock(mutex_);
        return queue_.size();
    }
    [[nodiscard]] bool closed() const {
        std::lock_guard lock(mutex_);
        return closed_;
    }
    [[nodiscard]] std::size_t queued_bytes() const {
        std::lock_guard lock(mutex_);
        return queued_bytes_;
    }
    [[nodiscard]] std::uint64_t dropped_packets() const {
        std::lock_guard lock(mutex_);
        return dropped_packets_;
    }
    [[nodiscard]] std::uint64_t received_packets() const {
        std::lock_guard lock(mutex_);
        return received_packets_;
    }
    [[nodiscard]] std::uint64_t dropped_bytes() const {
        std::lock_guard lock(mutex_);
        return dropped_bytes_;
    }

private:
    void count_drop(std::size_t bytes) noexcept {
        if (dropped_packets_ != std::numeric_limits<std::uint64_t>::max()) ++dropped_packets_;
        const auto value = static_cast<std::uint64_t>(bytes);
        if (value > std::numeric_limits<std::uint64_t>::max() - dropped_bytes_)
            dropped_bytes_ = std::numeric_limits<std::uint64_t>::max();
        else dropped_bytes_ += value;
    }

    Limits limits_;
    mutable std::mutex mutex_;
    std::condition_variable room_available_;
    std::deque<wirescope::CapturedPacket> queue_;
    std::size_t queued_bytes_{};
    std::uint64_t dropped_packets_{};
    std::uint64_t dropped_bytes_{};
    std::uint64_t received_packets_{};
    bool closed_{};
};
