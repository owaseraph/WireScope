#include "statistics_widget.hpp"

#include <QApplication>
#include <QLabel>
#include <QTableWidget>

#include <cassert>
#include <algorithm>
#include <cstdint>
#include <iostream>
#include <optional>
#include <utility>
#include <vector>

namespace {

wirescope::MacAddress bssid(std::uint8_t suffix) {
    return {0x02U, 0U, 0U, 0U, 0U, suffix};
}

std::vector<std::uint8_t> beacon(
    const wirescope::MacAddress& address,
    std::optional<std::vector<std::uint8_t>> ssid = std::nullopt) {
    constexpr wirescope::MacAddress broadcast{
        0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU};
    std::vector<std::uint8_t> frame{0x80U, 0U, 0U, 0U};
    frame.insert(frame.end(), broadcast.begin(), broadcast.end());
    frame.insert(frame.end(), address.begin(), address.end());
    frame.insert(frame.end(), address.begin(), address.end());
    frame.insert(frame.end(), 14U, 0U);
    if (ssid) {
        frame.push_back(0U);
        frame.push_back(static_cast<std::uint8_t>(ssid->size()));
        frame.insert(frame.end(), ssid->begin(), ssid->end());
    }
    return frame;
}

std::vector<std::uint8_t> radiotap_channel(
    const wirescope::MacAddress& address, std::uint16_t frequency) {
    std::vector<std::uint8_t> bytes{
        0U, 0U, 12U, 0U, 0x08U, 0U, 0U, 0U,
        static_cast<std::uint8_t>(frequency),
        static_cast<std::uint8_t>(frequency >> 8U), 0xa0U, 0U
    };
    const auto frame = beacon(address);
    bytes.insert(bytes.end(), frame.begin(), frame.end());
    return bytes;
}

void ingest(wirescope::AnalysisEngine& engine, std::vector<std::uint8_t> bytes,
            std::uint32_t link_type = 105U) {
    wirescope::CapturedPacket packet;
    // Handcrafted frames have no FCS: state that explicitly for body evidence.
    packet.link_type = wirescope::pcap_link_type(link_type | 0x04000000U);
    packet.wire_length = static_cast<std::uint32_t>(bytes.size());
    packet.bytes = std::move(bytes);
    assert(engine.ingest(std::move(packet)));
}

} // namespace

int main(int argc, char* argv[]) {
    QApplication application(argc, argv);
    StatisticsWidget widget;
    const auto* bssid_table = widget.findChild<QTableWidget*>(QStringLiteral("wirelessBssidTable"));
    const auto* frame_table = widget.findChild<QTableWidget*>(QStringLiteral("wirelessFrameCountTable"));
    const auto* status = widget.findChild<QLabel*>(QStringLiteral("wirelessStatusLabel"));
    const auto* relationship_table = widget.findChild<QTableWidget*>(
        QStringLiteral("wirelessRelationshipTable"));
    const auto* pair_table = widget.findChild<QTableWidget*>(QStringLiteral("wirelessPairTable"));
    assert(bssid_table != nullptr && frame_table != nullptr && status != nullptr &&
           relationship_table != nullptr && pair_table != nullptr);

    wirescope::AnalysisEngine engine;
    widget.setEngine(engine);
    assert(bssid_table->rowCount() == 0);
    assert(status->text().contains(QStringLiteral("No successfully parsed")));

    constexpr std::uint8_t total_bssids = 25U;
    for (std::uint8_t suffix = 1U; suffix <= total_bssids; ++suffix) {
        std::optional<std::vector<std::uint8_t>> ssid;
        if (suffix == 1U) ssid = std::vector<std::uint8_t>{};
        if (suffix == total_bssids) ssid = std::vector<std::uint8_t>{0x41U, 0U, 0xffU};
        ingest(engine, beacon(bssid(suffix), ssid));
    }
    const std::vector<std::uint8_t> binary_ssid{0x41U, 0U, 0xffU};
    ingest(engine, beacon(bssid(total_bssids), binary_ssid));
    ingest(engine, beacon(bssid(total_bssids), binary_ssid));
    for (std::uint8_t index = 0U; index < 9U; ++index) {
        ingest(engine, beacon(bssid(total_bssids),
                              std::vector<std::uint8_t>{0x50U, index}));
        ingest(engine, radiotap_channel(bssid(total_bssids),
                                        static_cast<std::uint16_t>(2300U + index)), 127U);
    }

    const auto statistics = engine.wireless_statistics();
    assert(statistics.bssids.size() == total_bssids);
    const auto busiest = std::find_if(statistics.bssids.begin(), statistics.bssids.end(),
        [](const auto& entry) { return entry.bssid == bssid(25U); });
    assert(busiest != statistics.bssids.end());
    assert(busiest->channel_frequency_counts.size() == 9U);
    assert(busiest->signal_samples == 0U);
    widget.setEngine(engine);
    assert(bssid_table->rowCount() == 20);
    assert(frame_table->rowCount() == 1);
    assert(frame_table->item(0, 2)->text() == QStringLiteral("45"));
    assert(bssid_table->item(0, 0)->text() == QStringLiteral("02:00:00:00:00:19"));
    assert(bssid_table->item(0, 1)->text() == QStringLiteral("21"));
    assert(bssid_table->item(0, 2)->text().contains(QStringLiteral("hex 4100ff")));
    assert(bssid_table->item(0, 2)->text().contains(QStringLiteral("… 2 more")));
    assert(bssid_table->item(0, 3)->text().contains(QStringLiteral("… 1 more")));
    assert(bssid_table->item(1, 2)->text() == QStringLiteral("<zero-length; wildcard in probe requests>"));
    assert(bssid_table->item(2, 2)->text() == QStringLiteral("—"));
    assert(bssid_table->item(0, 4)->text() == QStringLiteral("—"));
    assert(bssid_table->item(2, 3)->text() == QStringLiteral("—"));
    assert(bssid_table->item(2, 4)->text() == QStringLiteral("—"));
    assert(status->text().contains(QStringLiteral("20")));
    assert(status->text().contains(QStringLiteral("25")));
    assert(relationship_table->rowCount() == 45);
    assert(relationship_table->item(0, 2)->text() == QStringLiteral("beacon advertisement"));
    assert(pair_table->rowCount() == 0);

    std::cout << "Statistics widget tests passed.\n";
    return 0;
}
