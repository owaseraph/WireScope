#include "statistics_widget.hpp"

#include "wirescope/common.hpp"

#include <QHeaderView>
#include <QAbstractItemView>
#include <QColor>
#include <QPaintEvent>
#include <QPen>
#include <QSizePolicy>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTabWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QWidget>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <map>
#include <numeric>
#include <vector>
#include <utility>

namespace {

QTableWidgetItem* readonly_cell(const QString& value) {
    auto* item = new QTableWidgetItem(value);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    return item;
}

QString format_bytes(std::uint64_t bytes) {
    constexpr std::array<const char*, 4> units{"B", "KiB", "MiB", "GiB"};
    double amount = static_cast<double>(bytes);
    std::size_t unit = 0U;
    while (amount >= 1024.0 && unit + 1U < units.size()) {
        amount /= 1024.0;
        ++unit;
    }
    return QStringLiteral("%1 %2").arg(amount, 0, 'f', unit == 0U ? 0 : 2).arg(QString::fromLatin1(units[unit]));
}

QString frame_type_name(wirescope::Ieee80211FrameType type) {
    switch (type) {
    case wirescope::Ieee80211FrameType::Management: return QObject::tr("Management");
    case wirescope::Ieee80211FrameType::Control: return QObject::tr("Control");
    case wirescope::Ieee80211FrameType::Data: return QObject::tr("Data");
    case wirescope::Ieee80211FrameType::Extension: return QObject::tr("Extension");
    }
    return QObject::tr("Unknown");
}

QString frame_subtype_name(wirescope::Ieee80211FrameType type, std::uint8_t subtype) {
    if (type == wirescope::Ieee80211FrameType::Management) {
        constexpr std::array<const char*, 16> names{
            "Association request", "Association response", "Reassociation request",
            "Reassociation response", "Probe request", "Probe response", "Timing advertisement",
            "Reserved", "Beacon", "ATIM", "Disassociation", "Authentication",
            "Deauthentication", "Action", "Action no ack", "Reserved"
        };
        return QString::fromLatin1(names[subtype & 0x0fU]);
    }
    if (type == wirescope::Ieee80211FrameType::Control) {
        constexpr std::array<const char*, 16> names{
            "Reserved", "Reserved", "Trigger", "TACK", "Beamforming report poll",
            "VHT NDP announcement", "Control frame extension", "Control wrapper",
            "Block ack request", "Block ack", "PS-Poll", "RTS", "CTS", "ACK",
            "CF-End", "CF-End + CF-Ack"
        };
        return QString::fromLatin1(names[subtype & 0x0fU]);
    }
    if (type == wirescope::Ieee80211FrameType::Data) {
        constexpr std::array<const char*, 16> names{
            "Data", "Data + CF-Ack", "Data + CF-Poll", "Data + CF-Ack + CF-Poll",
            "Null", "CF-Ack", "CF-Poll", "CF-Ack + CF-Poll",
            "QoS data", "QoS data + CF-Ack", "QoS data + CF-Poll",
            "QoS data + CF-Ack + CF-Poll", "QoS null", "Reserved",
            "QoS CF-Poll", "QoS CF-Ack + CF-Poll"
        };
        return QString::fromLatin1(names[subtype & 0x0fU]);
    }
    return QObject::tr("Subtype %1").arg(static_cast<unsigned int>(subtype));
}

QString format_ssid(const std::vector<std::uint8_t>& ssid) {
    if (ssid.empty()) return QObject::tr("<zero-length; wildcard in probe requests>");
    QString hex;
    hex.reserve(static_cast<qsizetype>(ssid.size() * 2U));
    constexpr char digits[] = "0123456789abcdef";
    for (const auto byte : ssid) {
        hex.append(QLatin1Char(digits[byte >> 4U]));
        hex.append(QLatin1Char(digits[byte & 0x0fU]));
    }
    return QObject::tr("hex %1").arg(hex);
}

QString format_wireless_frequency_counts(
    const std::map<std::uint16_t, std::uint64_t>& frequencies,
    std::size_t display_limit = 8U) {
    if (frequencies.empty()) return QStringLiteral("—");
    QStringList values;
    for (const auto& [frequency, count] : frequencies) {
        if (static_cast<std::size_t>(values.size()) == display_limit) break;
        values.push_back(QObject::tr("%1 MHz (%2)")
            .arg(static_cast<unsigned int>(frequency))
            .arg(static_cast<qulonglong>(count)));
    }
    if (frequencies.size() > display_limit)
        values.push_back(QObject::tr("… %1 more").arg(
            static_cast<qulonglong>(frequencies.size() - display_limit)));
    return values.join(QStringLiteral(", "));
}

QString wireless_evidence_name(wirescope::WirelessEvidenceKind kind) {
    using Kind = wirescope::WirelessEvidenceKind;
    switch (kind) {
    case Kind::BeaconAdvertisement: return QObject::tr("beacon advertisement");
    case Kind::ProbeRequest: return QObject::tr("probe request");
    case Kind::ProbeResponse: return QObject::tr("probe response");
    case Kind::AssociationRequest: return QObject::tr("association request");
    case Kind::AssociationResponseAccepted: return QObject::tr("association accepted");
    case Kind::AssociationResponseRejected: return QObject::tr("association rejected");
    case Kind::AuthenticationFrame: return QObject::tr("authentication frame");
    case Kind::DisassociationNotice: return QObject::tr("disassociation notice");
    case Kind::DeauthenticationNotice: return QObject::tr("deauthentication notice");
    case Kind::DataToBssid: return QObject::tr("data to BSSID");
    case Kind::DataFromBssid: return QObject::tr("data from BSSID");
    }
    return QObject::tr("unknown evidence");
}

QString wireless_relationship_state_name(wirescope::WirelessRelationshipState state) {
    using State = wirescope::WirelessRelationshipState;
    switch (state) {
    case State::ObservedInteraction: return QObject::tr("observed interaction");
    case State::AttemptIncomplete: return QObject::tr("attempt incomplete");
    case State::AssociationAccepted: return QObject::tr("association accepted");
    case State::AssociationRejected: return QObject::tr("association rejected");
    case State::ResponseWithoutAttempt: return QObject::tr("response without attempt");
    case State::ResponseAmbiguous: return QObject::tr("ambiguous response");
    case State::TeardownObserved: return QObject::tr("teardown observed");
    }
    return QObject::tr("unknown state");
}

class MetricCard final : public QGroupBox {
public:
    MetricCard(const QString& title, QLabel*& value, QWidget* parent = nullptr)
        : QGroupBox(title, parent) {
        auto* layout = new QVBoxLayout(this);
        value = new QLabel(QStringLiteral("—"), this);
        QFont font = value->font();
        font.setPointSize(font.pointSize() + 4);
        font.setBold(true);
        value->setFont(font);
        layout->addWidget(value);
    }
};

} // namespace

class TrafficChartWidget final : public QWidget {
public:
    explicit TrafficChartWidget(QWidget* parent = nullptr) : QWidget(parent) {
        setMinimumHeight(230);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    }

    void setSamples(std::vector<double> packets, std::vector<double> bytes) {
        packet_samples_ = std::move(packets);
        byte_samples_ = std::move(bytes);
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.fillRect(rect(), QColor("#0b1220"));

        const QRectF plot(58.0, 38.0, std::max(10, width() - 82), std::max(10, height() - 78));
        painter.setPen(QColor("#dbeafe"));
        painter.drawText(QRectF(12.0, 8.0, width() - 24.0, 22.0), Qt::AlignLeft | Qt::AlignVCenter,
                          tr("Traffic over retained packet history"));
        painter.setPen(QPen(QColor("#263449"), 1.0));
        for (int i = 0; i <= 4; ++i) {
            const qreal y = plot.top() + plot.height() * static_cast<qreal>(i) / 4.0;
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y));
        }
        painter.drawRect(plot);

        if (packet_samples_.empty() || byte_samples_.empty()) {
            painter.setPen(QColor("#94a3b8"));
            painter.drawText(plot, Qt::AlignCenter, tr("Capture traffic to populate the timeline."));
            return;
        }

        const auto make_path = [&](const std::vector<double>& values) {
            const double maximum = std::max(1.0, *std::max_element(values.begin(), values.end()));
            QPainterPath path;
            for (std::size_t i = 0U; i < values.size(); ++i) {
                const qreal x = plot.left() + (values.size() <= 1U ? 0.0 :
                    plot.width() * static_cast<qreal>(i) / static_cast<qreal>(values.size() - 1U));
                const qreal y = plot.bottom() - plot.height() *
                    static_cast<qreal>(values[i] / maximum);
                if (i == 0U) path.moveTo(x, y); else path.lineTo(x, y);
            }
            return path;
        };

        painter.setClipRect(plot.adjusted(-1.0, -1.0, 1.0, 1.0));
        painter.setPen(QPen(QColor("#60a5fa"), 2.2));
        painter.drawPath(make_path(packet_samples_));
        painter.setPen(QPen(QColor("#34d399"), 2.2));
        painter.drawPath(make_path(byte_samples_));
        painter.setClipping(false);

        painter.setPen(QColor("#93c5fd"));
        painter.drawText(QRectF(plot.left(), height() - 30.0, 160.0, 20.0), Qt::AlignLeft, tr("Packets / second"));
        painter.setPen(QColor("#6ee7b7"));
        painter.drawText(QRectF(plot.left() + 165.0, height() - 30.0, 160.0, 20.0), Qt::AlignLeft, tr("Bytes / second (scaled)"));
    }

private:
    std::vector<double> packet_samples_;
    std::vector<double> byte_samples_;
};

StatisticsWidget::StatisticsWidget(QWidget* parent) : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(10, 10, 10, 10);

    auto* metrics = new QGridLayout();
    metrics->addWidget(new MetricCard(tr("Packets"), packet_value_, this), 0, 0);
    metrics->addWidget(new MetricCard(tr("Captured bytes"), byte_value_, this), 0, 1);
    metrics->addWidget(new MetricCard(tr("Capture duration"), duration_value_, this), 0, 2);
    metrics->addWidget(new MetricCard(tr("Average packets/s"), packet_rate_value_, this), 0, 3);
    metrics->addWidget(new MetricCard(tr("Average throughput"), throughput_value_, this), 0, 4);
    layout->addLayout(metrics);
    history_status_label_ = new QLabel(this);
    history_status_label_->setObjectName(QStringLiteral("historyStatusLabel"));
    history_status_label_->setWordWrap(true);
    layout->addWidget(history_status_label_);

    chart_ = new TrafficChartWidget(this);
    layout->addWidget(chart_, 2);

    detail_tabs_ = new QTabWidget(this);
    auto* traffic_page = new QWidget(detail_tabs_);
    auto* tables = new QHBoxLayout(traffic_page);
    protocol_table_ = new QTableWidget(traffic_page);
    protocol_table_->setColumnCount(4);
    protocol_table_->setHorizontalHeaderLabels({tr("Protocol"), tr("Packets"), tr("Bytes"), tr("Share")});
    conversation_table_ = new QTableWidget(traffic_page);
    conversation_table_->setColumnCount(5);
    conversation_table_->setHorizontalHeaderLabels({tr("Endpoint A"), tr("Endpoint B"), tr("Packets"), tr("Bytes"), tr("State")});
    for (auto* table : {protocol_table_, conversation_table_}) {
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setAlternatingRowColors(true);
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setStretchLastSection(true);
    }
    tables->addWidget(protocol_table_, 1);
    tables->addWidget(conversation_table_, 2);
    detail_tabs_->addTab(traffic_page, tr("Protocols / TCP conversations"));

    auto* wireless_page = new QWidget(detail_tabs_);
    auto* wireless_layout = new QVBoxLayout(wireless_page);
    wireless_status_label_ = new QLabel(wireless_page);
    wireless_status_label_->setObjectName(QStringLiteral("wirelessStatusLabel"));
    wireless_status_label_->setWordWrap(true);
    wireless_layout->addWidget(wireless_status_label_);
    auto* wireless_tabs = new QTabWidget(wireless_page);
    wireless_frame_table_ = new QTableWidget(wireless_page);
    wireless_frame_table_->setObjectName(QStringLiteral("wirelessFrameCountTable"));
    wireless_frame_table_->setColumnCount(3);
    wireless_frame_table_->setHorizontalHeaderLabels({tr("Frame type"), tr("Subtype"), tr("Packets")});
    wireless_bssid_table_ = new QTableWidget(wireless_page);
    wireless_bssid_table_->setObjectName(QStringLiteral("wirelessBssidTable"));
    wireless_bssid_table_->setColumnCount(5);
    wireless_bssid_table_->setHorizontalHeaderLabels({
        tr("BSSID"), tr("Packets"), tr("SSID bytes (hex)"), tr("Channel frequencies"),
        tr("Signal min / avg / max")
    });
    for (auto* table : {wireless_frame_table_, wireless_bssid_table_}) {
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setAlternatingRowColors(true);
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setStretchLastSection(true);
    }
    wireless_bssid_table_->setWordWrap(false);
    wireless_bssid_table_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    wireless_bssid_table_->setColumnWidth(0, 145);
    wireless_bssid_table_->setColumnWidth(1, 75);
    wireless_bssid_table_->setColumnWidth(2, 220);
    wireless_bssid_table_->setColumnWidth(3, 250);
    wireless_bssid_table_->setColumnWidth(4, 200);
    wireless_tabs->addTab(wireless_frame_table_, tr("Frame subtypes"));
    wireless_tabs->addTab(wireless_bssid_table_, tr("BSSID observations"));
    auto* relationship_tabs = new QTabWidget(wireless_page);
    wireless_relationship_table_ = new QTableWidget(relationship_tabs);
    wireless_relationship_table_->setObjectName(QStringLiteral("wirelessRelationshipTable"));
    wireless_relationship_table_->setColumnCount(6);
    wireless_relationship_table_->setHorizontalHeaderLabels({
        tr("Station"), tr("BSSID"), tr("Evidence"), tr("Packet"), tr("SSID bytes"), tr("Details")
    });
    wireless_relationship_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    wireless_relationship_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    wireless_relationship_table_->setAlternatingRowColors(true);
    wireless_relationship_table_->verticalHeader()->setVisible(false);
    wireless_relationship_table_->horizontalHeader()->setStretchLastSection(true);
    wireless_relationship_table_->setWordWrap(false);
    relationship_tabs->addTab(wireless_relationship_table_, tr("Evidence events"));
    wireless_pair_table_ = new QTableWidget(relationship_tabs);
    wireless_pair_table_->setObjectName(QStringLiteral("wirelessPairTable"));
    wireless_pair_table_->setColumnCount(6);
    wireless_pair_table_->setHorizontalHeaderLabels({
            tr("Station"), tr("BSSID"), tr("Capture summary"), tr("First packet"),
        tr("Last packet"), tr("Observed evidence")
    });
    wireless_pair_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    wireless_pair_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    wireless_pair_table_->setAlternatingRowColors(true);
    wireless_pair_table_->verticalHeader()->setVisible(false);
    wireless_pair_table_->horizontalHeader()->setStretchLastSection(true);
    relationship_tabs->addTab(wireless_pair_table_, tr("Station / BSSID summaries"));
    wireless_tabs->addTab(relationship_tabs, tr("Device / management evidence"));
    wireless_reassembly_table_ = new QTableWidget(wireless_tabs);
    wireless_reassembly_table_->setObjectName(QStringLiteral("wirelessReassemblyTable"));
    wireless_reassembly_table_->setColumnCount(8);
    wireless_reassembly_table_->setHorizontalHeaderLabels({tr("Derived ID"), tr("Status"),
        tr("Sequence / TID"), tr("Contributor packet IDs"), tr("MSDU bytes"),
        tr("Trigger packet ID"), tr("Trigger fragment"), tr("Reason / missing fragments")});
    wireless_reassembly_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    wireless_reassembly_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    wireless_reassembly_table_->horizontalHeader()->setStretchLastSection(true);
    wireless_reassembly_table_->setToolTip(tr("Derived MSDUs are not additional captured packets and are not fed to TCP/DNS analysis. Trigger IDs identify rejection/conflict events, not accepted contributors. Source detail may have been evicted."));
    wireless_tabs->addTab(wireless_reassembly_table_, tr("Derived MSDUs / incomplete fragments"));
    wireless_layout->addWidget(wireless_tabs);
    detail_tabs_->addTab(wireless_page, tr("Wireless"));
    layout->addWidget(detail_tabs_, 2);
}

void StatisticsWidget::setEngine(const wirescope::AnalysisEngine& engine) {
    const auto& packets = engine.packets();
    const std::uint64_t total_packets = engine.counters().packets_analyzed;
    const std::uint64_t total_bytes = engine.total_wire_bytes();

    std::uint64_t first_timestamp = 0U;
    std::uint64_t last_timestamp = 0U;
    std::uint64_t history_first_timestamp = 0U;
    std::uint64_t history_last_timestamp = 0U;
    if (!packets.empty()) {
        history_first_timestamp = packets.front().captured.timestamp_us;
        history_last_timestamp = history_first_timestamp;
        for (const auto& packet : packets) {
            history_first_timestamp = std::min(history_first_timestamp, packet.captured.timestamp_us);
            history_last_timestamp = std::max(history_last_timestamp, packet.captured.timestamp_us);
        }
    }
    if (engine.counters().first_packet_timestamp_us &&
        engine.counters().last_packet_timestamp_us) {
        first_timestamp = *engine.counters().first_packet_timestamp_us;
        last_timestamp = *engine.counters().last_packet_timestamp_us;
    }
    const double duration_seconds = total_packets == 0U ? 0.0 :
        std::max(0.001, static_cast<double>(last_timestamp - first_timestamp) / 1'000'000.0);

    packet_value_->setText(QString::number(static_cast<qulonglong>(total_packets)));
    byte_value_->setText(format_bytes(total_bytes));
    duration_value_->setText(QStringLiteral("%1 s").arg(duration_seconds, 0, 'f', 3));
    const double packets_per_second = duration_seconds > 0.0
        ? static_cast<double>(total_packets) / duration_seconds : 0.0;
    const double megabits_per_second = duration_seconds > 0.0
        ? static_cast<double>(total_bytes) * 8.0 / duration_seconds / 1'000'000.0 : 0.0;
    packet_rate_value_->setText(QStringLiteral("%1").arg(packets_per_second, 0, 'f', 2));
    throughput_value_->setText(QStringLiteral("%1 Mbit/s").arg(megabits_per_second, 0, 'f', 3));

    std::map<QString, std::uint64_t> protocol_counts;
    std::map<QString, std::uint64_t> protocol_bytes;
    for (const auto& [protocol, count] : engine.lifetime_protocol_packet_counts())
        protocol_counts[QString::fromStdString(protocol)] = count;
    for (const auto& [protocol, bytes] : engine.lifetime_protocol_wire_bytes())
        protocol_bytes[QString::fromStdString(protocol)] = bytes;
    protocol_table_->setRowCount(static_cast<int>(protocol_counts.size()));
    int row = 0;
    for (const auto& [protocol, count] : protocol_counts) {
        protocol_table_->setItem(row, 0, readonly_cell(protocol));
        protocol_table_->setItem(row, 1, readonly_cell(QString::number(static_cast<qulonglong>(count))));
        protocol_table_->setItem(row, 2, readonly_cell(format_bytes(protocol_bytes[protocol])));
        const double share = total_packets == 0U ? 0.0 : static_cast<double>(count) * 100.0 / static_cast<double>(total_packets);
        protocol_table_->setItem(row, 3, readonly_cell(QStringLiteral("%1%").arg(share, 0, 'f', 1)));
        ++row;
    }

    std::vector<const wirescope::TcpConnection*> conversations;
    conversations.reserve(engine.tcp_connections().connections().size());
    for (const auto& connection : engine.tcp_connections().connections()) conversations.push_back(&connection);
    std::stable_sort(conversations.begin(), conversations.end(), [](const auto* a, const auto* b) {
        return a->bytes > b->bytes;
    });
    const std::size_t shown = std::min<std::size_t>(conversations.size(), 12U);
    conversation_table_->setRowCount(static_cast<int>(shown));
    for (std::size_t i = 0U; i < shown; ++i) {
        const auto& connection = *conversations[i];
        const std::array<QString, 5> values{
            QString::fromStdString(wirescope::endpoint_string(connection.a)),
            QString::fromStdString(wirescope::endpoint_string(connection.b)),
            QString::number(static_cast<qulonglong>(connection.packets)),
            format_bytes(connection.bytes),
            QStringLiteral("%1 / %2")
                .arg(QString::fromLatin1(wirescope::tcp_state_name(connection.state_a)))
                .arg(QString::fromLatin1(wirescope::tcp_state_name(connection.state_b)))
        };
        for (int column = 0; column < static_cast<int>(values.size()); ++column)
            conversation_table_->setItem(static_cast<int>(i), column, readonly_cell(values[static_cast<std::size_t>(column)]));
    }

    constexpr std::size_t bucket_count = 60U;
    std::vector<double> packets_per_bucket(bucket_count, 0.0);
    std::vector<double> bytes_per_bucket(bucket_count, 0.0);
    if (!packets.empty()) {
        const std::uint64_t span_us = std::max<std::uint64_t>(
            1U, history_last_timestamp - history_first_timestamp + 1U);
        const double history_duration_seconds = std::max(
            0.001, static_cast<double>(span_us) / 1'000'000.0);
        for (const auto& packet : packets) {
            const std::uint64_t elapsed = packet.captured.timestamp_us - history_first_timestamp;
            const long double position = static_cast<long double>(elapsed) *
                static_cast<long double>(bucket_count) / static_cast<long double>(span_us);
            const std::size_t bucket = std::min<std::size_t>(bucket_count - 1U,
                static_cast<std::size_t>(position));
            packets_per_bucket[bucket] += 1.0;
            bytes_per_bucket[bucket] += static_cast<double>(packet.captured.wire_length);
        }
        const double bucket_seconds = std::max(
            0.001, history_duration_seconds / static_cast<double>(bucket_count));
        for (std::size_t i = 0U; i < bucket_count; ++i) {
            packets_per_bucket[i] /= bucket_seconds;
            bytes_per_bucket[i] /= bucket_seconds;
        }
    }
    chart_->setSamples(std::move(packets_per_bucket), std::move(bytes_per_bucket));
    history_status_label_->setText(tr(
        "Lifetime analyzed: %1 packets, %2 wire bytes. Retained packet detail: %3/%10 records (%4 captured bytes of %11 budget); %5 records evicted. TCP: %6 active / %7 retained connections (%12 expired, %13 history-evicted, %14 rejected by active cap). Wireless pairs shown: %8 of %9. Timeline shows retained history only.")
        .arg(static_cast<qulonglong>(engine.counters().packets_analyzed))
        .arg(static_cast<qulonglong>(engine.total_wire_bytes()))
        .arg(static_cast<qulonglong>(packets.size()))
        .arg(static_cast<qulonglong>(engine.retained_packet_bytes()))
        .arg(static_cast<qulonglong>(engine.counters().packet_records_evicted))
        .arg(static_cast<qulonglong>(engine.tcp_connections().active_size()))
        .arg(static_cast<qulonglong>(engine.tcp_connections().size()))
        .arg(static_cast<qulonglong>(std::min<std::size_t>(
            engine.wireless_relationships().size(), 1000U)))
        .arg(static_cast<qulonglong>(engine.wireless_relationships().size()))
        .arg(static_cast<qulonglong>(engine.retention_policy().max_packet_records))
        .arg(format_bytes(static_cast<std::uint64_t>(
            engine.retention_policy().max_captured_packet_bytes)))
        .arg(static_cast<qulonglong>(engine.tcp_connections().expired_count()))
        .arg(static_cast<qulonglong>(engine.tcp_connections().history_evicted_count()))
        .arg(static_cast<qulonglong>(engine.counters().tcp_connection_flows_not_tracked)) + tr(
            " Wireless tracking caps: %1 distinct BSSIDs; %2 device addresses; %3 station/BSSID pairs.")
            .arg(static_cast<qulonglong>(engine.retention_policy().max_wireless_bssids))
            .arg(static_cast<qulonglong>(engine.retention_policy().max_wireless_devices))
            .arg(static_cast<qulonglong>(engine.retention_policy().max_wireless_relationships)));

    const auto& wireless = engine.wireless_statistics();
    const auto& reassembly = engine.wireless_reassembly();
    const auto& results = reassembly.results();
    wireless_reassembly_table_->setRowCount(static_cast<int>(results.size()));
    for (std::size_t i = 0U; i < results.size(); ++i) {
        const auto& result = results[i];
        QStringList sources;
        for (const auto number : result.packet_numbers) sources.push_back(QString::number(static_cast<qulonglong>(number)));
        QStringList missing;
        for (const auto number : result.missing_fragments) missing.push_back(QString::number(number));
        const std::array<QString, 8> values{
            QString::number(static_cast<qulonglong>(result.id)),
            QString::fromLatin1(wirescope::interpretation_status_name(result.status)),
            tr("%1 / %2").arg(result.sequence_number).arg(result.qos_tid ? QString::number(*result.qos_tid) : tr("non-QoS")),
            sources.join(QStringLiteral(", ")),
            QString::number(static_cast<qulonglong>(result.payload.size())),
            result.trigger_packet_number ? QString::number(static_cast<qulonglong>(*result.trigger_packet_number)) : QStringLiteral("—"),
            result.trigger_fragment_number ? QString::number(static_cast<unsigned int>(*result.trigger_fragment_number)) : QStringLiteral("—"),
            QString::fromStdString(result.reason) + (missing.empty() ? QString{} : tr("; missing: %1").arg(missing.join(QStringLiteral(", "))))
        };
        for (int column = 0; column < static_cast<int>(values.size()); ++column)
            wireless_reassembly_table_->setItem(static_cast<int>(i), column, readonly_cell(values[static_cast<std::size_t>(column)]));
    }
    wireless_frame_table_->setRowCount(static_cast<int>(wireless.frame_counts.size()));
    for (std::size_t index = 0U; index < wireless.frame_counts.size(); ++index) {
        const auto& count = wireless.frame_counts[index];
        const int row = static_cast<int>(index);
        wireless_frame_table_->setItem(row, 0, readonly_cell(frame_type_name(count.type)));
        wireless_frame_table_->setItem(row, 1, readonly_cell(
            tr("%1 (%2)").arg(frame_subtype_name(count.type, count.subtype))
                .arg(static_cast<unsigned int>(count.subtype))));
        wireless_frame_table_->setItem(row, 2, readonly_cell(
            QString::number(static_cast<qulonglong>(count.packets))));
    }

    constexpr std::size_t max_bssids_shown = 20U;
    const auto by_packet_count = [](const auto* left, const auto* right) {
        if (left->packets != right->packets) return left->packets > right->packets;
        return left->bssid < right->bssid;
    };
    std::vector<const wirescope::WirelessBssidStatistics*> bssids;
    bssids.reserve(std::min(wireless.bssids.size(), max_bssids_shown));
    for (const auto& bssid : wireless.bssids) {
        const auto* candidate = &bssid;
        if (bssids.size() < max_bssids_shown) {
            bssids.push_back(candidate);
            std::push_heap(bssids.begin(), bssids.end(), by_packet_count);
        } else if (by_packet_count(candidate, bssids.front())) {
            std::pop_heap(bssids.begin(), bssids.end(), by_packet_count);
            bssids.back() = candidate;
            std::push_heap(bssids.begin(), bssids.end(), by_packet_count);
        }
    }
    std::sort(bssids.begin(), bssids.end(), by_packet_count);
    const std::size_t bssid_rows = bssids.size();
    wireless_bssid_table_->setRowCount(static_cast<int>(bssid_rows));
    for (std::size_t index = 0U; index < bssid_rows; ++index) {
        const auto& stats = *bssids[index];
        QStringList ssids;
        constexpr std::size_t ssid_limit = 8U;
        for (std::size_t ssid_index = 0U;
             ssid_index < std::min(stats.observed_ssids.size(), ssid_limit); ++ssid_index)
            ssids.push_back(format_ssid(stats.observed_ssids[ssid_index]));
        if (stats.observed_ssids.size() > ssid_limit)
            ssids.push_back(tr("… %1 more").arg(
                static_cast<qulonglong>(stats.observed_ssids.size() - ssid_limit)));
        const QString signal = stats.signal_samples == 0U
            ? QStringLiteral("—")
            : tr("%1 / %2 / %3 dBm (%4 samples)")
                .arg(static_cast<int>(*stats.minimum_signal_dbm))
                .arg(*stats.mean_signal_dbm, 0, 'f', 1)
                .arg(static_cast<int>(*stats.maximum_signal_dbm))
                .arg(static_cast<qulonglong>(stats.signal_samples));
        const std::array<QString, 5> values{
            QString::fromStdString(wirescope::format_mac(stats.bssid)),
            QString::number(static_cast<qulonglong>(stats.packets)),
            ssids.isEmpty() ? QStringLiteral("—") : ssids.join(QStringLiteral(", ")),
            format_wireless_frequency_counts(stats.channel_frequency_counts, 8U),
            signal
        };
        for (int column = 0; column < static_cast<int>(values.size()); ++column) {
            auto* item = readonly_cell(values[static_cast<std::size_t>(column)]);
            item->setToolTip(values[static_cast<std::size_t>(column)]);
            wireless_bssid_table_->setItem(static_cast<int>(index), column, item);
        }
    }
    if (wireless.frame_counts.empty()) {
        wireless_status_label_->setText(tr("No successfully parsed wireless frames in this capture."));
    } else if (wireless.bssids.empty()) {
        wireless_status_label_->setText(tr(
            "Wireless frame counts are available; these frame types do not define a BSSID."));
    } else {
        wireless_status_label_->setText(tr(
            "Frame counts include successfully parsed 802.11 frames. BSSID totals and metadata include frames where those fields are available. Showing the %1 busiest BSSIDs of %2.")
            .arg(static_cast<qulonglong>(bssid_rows))
            .arg(static_cast<qulonglong>(wireless.bssids.size())));
    }
    if (engine.counters().wireless_bssids_not_tracked != 0U ||
        engine.counters().wireless_devices_not_tracked != 0U ||
        engine.counters().wireless_relationships_not_tracked != 0U) {
        wireless_status_label_->setText(wireless_status_label_->text() + tr(
            " Aggregate cardinality caps skipped %1 BSSIDs, %2 device addresses and %3 pairs.")
            .arg(static_cast<qulonglong>(engine.counters().wireless_bssids_not_tracked))
            .arg(static_cast<qulonglong>(engine.counters().wireless_devices_not_tracked))
            .arg(static_cast<qulonglong>(engine.counters().wireless_relationships_not_tracked)));
    }
    wireless_status_label_->setText(wireless_status_label_->text() + tr(
        " Known bad-FCS frames are excluded. Body evidence requires supported plaintext interpretation; signal samples mix transmitters. Derived MSDUs: %1 completion events (including later invalidations), %2 incomplete, %3 ambiguous, %4 resource-rejected, %5 duplicate retries; %6 retained results, %7 evicted; %8 buffered sessions / %9 bytes. No CRC verification or decryption.")
        .arg(static_cast<qulonglong>(reassembly.counters().completed))
        .arg(static_cast<qulonglong>(reassembly.counters().incomplete))
        .arg(static_cast<qulonglong>(reassembly.counters().ambiguous))
        .arg(static_cast<qulonglong>(reassembly.counters().resource_rejected))
        .arg(static_cast<qulonglong>(reassembly.counters().duplicates))
        .arg(static_cast<qulonglong>(results.size()))
        .arg(static_cast<qulonglong>(reassembly.counters().results_evicted))
        .arg(static_cast<qulonglong>(reassembly.session_count()))
        .arg(static_cast<qulonglong>(reassembly.buffered_bytes())));

    const auto& evidence = engine.wireless_relationship_evidence();
    constexpr std::size_t relationship_rows_limit = 1000U;
    const std::size_t relationship_rows = std::min(evidence.size(), relationship_rows_limit);
    const std::size_t relationship_start = evidence.size() - relationship_rows;
    wireless_relationship_table_->setRowCount(static_cast<int>(relationship_rows));
    for (std::size_t index = relationship_start; index < evidence.size(); ++index) {
        const auto& item = evidence[index];
        const auto mac = [](const std::optional<wirescope::MacAddress>& value) {
            return value ? QString::fromStdString(wirescope::format_mac(*value)) : QStringLiteral("—");
        };
        const QString ssid = item.ssid ? format_ssid(*item.ssid) : QStringLiteral("—");
        QString details;
        if (item.status_code) details = tr("status %1").arg(*item.status_code);
        if (item.reason_code) details = tr("reason %1").arg(*item.reason_code);
        details += tr("; body %1; FCS %2 (not authenticated)")
            .arg(QString::fromLatin1(wirescope::interpretation_status_name(item.body_interpretation)))
            .arg(QString::fromLatin1(wirescope::fcs_validation_name(item.fcs_validation)));
        const std::array<QString, 6> values{
            mac(item.station), mac(item.bssid), wireless_evidence_name(item.kind),
            QString::number(static_cast<qulonglong>(item.packet_number)), ssid,
            details.isEmpty() ? QStringLiteral("—") : details
        };
        const int row = static_cast<int>(index - relationship_start);
        for (int column = 0; column < static_cast<int>(values.size()); ++column) {
            auto* cell = readonly_cell(values[static_cast<std::size_t>(column)]);
            cell->setToolTip(values[static_cast<std::size_t>(column)]);
            wireless_relationship_table_->setItem(row, column, cell);
        }
    }
    const auto& relationships = engine.wireless_relationships();
    constexpr std::size_t wireless_pair_display_limit = 1000U;
    const std::size_t pairs_shown = std::min(relationships.size(), wireless_pair_display_limit);
    wireless_pair_table_->setRowCount(static_cast<int>(pairs_shown));
    for (std::size_t index = 0U; index < pairs_shown; ++index) {
        const auto& pair = relationships[index];
        const auto packet = [](std::uint64_t number) {
            return QString::number(static_cast<qulonglong>(number));
        };
        const std::array<QString, 6> values{
            QString::fromStdString(wirescope::format_mac(pair.station)),
            QString::fromStdString(wirescope::format_mac(pair.bssid)),
            wireless_relationship_state_name(pair.state),
            packet(pair.first_packet_number), packet(pair.last_packet_number),
            packet(pair.observed_evidence_count)
        };
        for (int column = 0; column < static_cast<int>(values.size()); ++column)
            wireless_pair_table_->setItem(static_cast<int>(index), column,
                readonly_cell(values[static_cast<std::size_t>(column)]));
    }
    if (evidence.size() > relationship_rows_limit) {
        wireless_status_label_->setText(wireless_status_label_->text() + tr(
            " Device / management evidence: showing the latest %1 of %2 retained observations.")
            .arg(static_cast<qulonglong>(relationship_rows_limit))
            .arg(static_cast<qulonglong>(evidence.size())));
    }
}
