#include "bounded_capture_queue.hpp"
#include "capture_worker.hpp"
#include "packet_table_model.hpp"

#include <QApplication>

#include <cassert>
#include <cstdint>
#include <iostream>
#include <future>

namespace {

wirescope::CapturedPacket packet(std::uint8_t tag, std::size_t length) {
    wirescope::CapturedPacket value;
    value.timestamp_us = tag;
    value.wire_length = static_cast<std::uint32_t>(length);
    value.bytes.assign(length, tag);
    return value;
}

void test_bounded_queue() {
    BoundedCaptureQueue queue({2U, 10U});
    assert(queue.push(packet(1U, 6U), false));
    assert(queue.push(packet(2U, 4U), false));
    assert(!queue.push(packet(3U, 1U), false));
    assert(queue.size() == 2U);
    assert(queue.queued_bytes() == 10U);
    assert(queue.dropped_packets() == 1U);
    assert(queue.dropped_bytes() == 1U);
    auto first = queue.take(1U);
    assert(first.size() == 1U && first.front().timestamp_us == 1U);
    assert(queue.push(packet(4U, 2U), false));
    const auto rest = queue.take(8U);
    assert(rest.size() == 2U);
    assert(rest[0U].timestamp_us == 2U && rest[1U].timestamp_us == 4U);
    queue.close();
    assert(!queue.push(packet(5U, 1U), false));

    BoundedCaptureQueue offline({1U, 8U});
    assert(offline.push(packet(6U, 8U), true));
    auto producer = std::async(std::launch::async, [&offline] {
        return offline.push(packet(7U, 8U), true);
    });
    const auto available = offline.take(1U);
    assert(available.size() == 1U && available.front().timestamp_us == 6U);
    assert(producer.get());
    assert(offline.take(1U).front().timestamp_us == 7U);
    assert(offline.dropped_packets() == 0U);
}

void test_model_batches_and_eviction() {
    wirescope::AnalysisRetentionPolicy policy;
    policy.max_packet_records = 3U;
    policy.max_captured_packet_bytes = 4096U;
    wirescope::AnalysisEngine engine(300'000'000U, policy);
    PacketTableModel model(engine);
    int inserted = 0;
    int removed = 0;
    int resets = 0;
    QObject::connect(&model, &QAbstractItemModel::rowsInserted, [&] { ++inserted; });
    QObject::connect(&model, &QAbstractItemModel::rowsRemoved, [&] { ++removed; });
    QObject::connect(&model, &QAbstractItemModel::modelReset, [&] { ++resets; });

    for (std::uint8_t index = 1U; index <= 5U; ++index) {
        auto value = packet(index, 14U);
        value.link_type = wirescope::pcap_link_type(1U);
        assert(engine.ingest(std::move(value)));
    }
    model.appendPackets(1U, 5U);
    assert(model.rowCount() == 3);
    assert(inserted == 1);
    assert(resets == 0);
    assert(model.packetAt(0)->number == 3U);
    assert(model.packetAt(2)->number == 5U);
    std::string filter_error;
    assert(model.setDisplayFilter("tcp", filter_error));
    assert(model.rowCount() == 0);
    assert(!model.setDisplayFilter("not-a-filter", filter_error));
    assert(!filter_error.empty());
    assert(model.setDisplayFilter("", filter_error));
    assert(model.rowCount() == 3);
    model.evictBefore(5U);
    assert(model.rowCount() == 1);
    assert(removed == 1);
    assert(model.packetAt(0)->number == 5U);
    assert(model.rowForPacketNumber(5U) == 0);
}

void test_offline_worker_delivers_before_closing_queue() {
    auto queue = std::make_shared<BoundedCaptureQueue>();
    CaptureWorker worker(CaptureWorker::Mode::OfflineFile,
        std::string(WIRESCOPE_TEST_FIXTURE_DIR) + "/dns-demo.pcap", false, queue);
    worker.start();
    assert(worker.wait());
    assert(queue->closed());
    const auto packets = queue->take(10U);
    assert(packets.size() == 2U);
    assert(packets[0U].timestamp_us == 1'000'000U);
    assert(packets[1U].timestamp_us == 2'000'000U);
    assert(queue->dropped_packets() == 0U);
}

} // namespace

int main(int argc, char* argv[]) {
    QApplication application(argc, argv);
    test_bounded_queue();
    test_model_batches_and_eviction();
    test_offline_worker_delivers_before_closing_queue();
    std::cout << "Packet table model and capture queue tests passed.\n";
    return 0;
}
