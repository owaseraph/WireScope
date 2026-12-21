#include "packet_table_model.hpp"

#include "wirescope/common.hpp"

#include <QBrush>
#include <QColor>
#include <QDateTime>
#include <QFont>
#include <QString>
#include <QStringList>

#include <array>
#include <algorithm>
#include <iterator>

PacketTableModel::PacketTableModel(const wirescope::AnalysisEngine& engine, QObject* parent)
    : QAbstractTableModel(parent), engine_(engine) {}

int PacketTableModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(visible_packet_numbers_.size());
}

int PacketTableModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : 7;
}

QVariant PacketTableModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= rowCount()) return {};
    const auto* record = packetAt(index.row());
    if (record == nullptr) return {};

    if (role == Qt::ForegroundRole && index.column() == 4) {
        if (record->protocol == "TCP") return QBrush(QColor("#65b8f2"));
        if (record->protocol == "UDP") return QBrush(QColor("#65d6bd"));
        if (record->protocol == "ICMP" || record->protocol == "ICMPv6") return QBrush(QColor("#e6b96b"));
    }
    if (role == Qt::ToolTipRole) {
        return QString::fromStdString(record->info);
    }
    if (role == Qt::TextAlignmentRole && (index.column() == 0 || index.column() == 6)) {
        return static_cast<int>(Qt::AlignRight | Qt::AlignVCenter);
    }
    if (role != Qt::DisplayRole) return {};

    QString source = record->source.address.empty()
        ? QStringLiteral("—")
        : QString::fromStdString(wirescope::endpoint_string(record->source));
    QString destination = record->destination.address.empty()
        ? QStringLiteral("—")
        : QString::fromStdString(wirescope::endpoint_string(record->destination));
    if (record->decoded.wireless && record->decoded.wireless->ieee80211) {
        const auto& frame = *record->decoded.wireless->ieee80211;
        if (record->source.address.empty() && frame.transmitter)
            source = QString::fromStdString(wirescope::format_mac(*frame.transmitter));
        if (record->destination.address.empty() && frame.receiver)
            destination = QString::fromStdString(wirescope::format_mac(*frame.receiver));
    }

    const auto timestamp_ms = static_cast<qint64>(record->captured.timestamp_us / 1000U);
    const auto remaining_us = record->captured.timestamp_us % 1000U;
    const QString timestamp = QDateTime::fromMSecsSinceEpoch(timestamp_ms, Qt::UTC)
        .toString(QStringLiteral("HH:mm:ss.zzz")) +
        QStringLiteral("%1").arg(static_cast<unsigned int>(remaining_us), 3, 10, QLatin1Char('0'));

    switch (index.column()) {
        case 0: return QVariant::fromValue<qulonglong>(record->number);
        case 1: return timestamp;
        case 2: return source;
        case 3: return destination;
        case 4: return QString::fromStdString(record->protocol);
        case 5: return QStringLiteral("%1 B").arg(static_cast<qulonglong>(record->captured.bytes.size()));
        case 6: return QString::fromStdString(record->info);
        default: return {};
    }
}

QVariant PacketTableModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (role != Qt::DisplayRole || orientation != Qt::Horizontal) return {};
    static constexpr std::array<const char*, 7> headers{
        "No.", "Time (UTC)", "Source", "Destination", "Protocol", "Length", "Info"
    };
    if (section < 0 || static_cast<std::size_t>(section) >= headers.size()) return {};
    return QString::fromLatin1(headers[static_cast<std::size_t>(section)]);
}

void PacketTableModel::appendPackets(std::uint64_t first_packet_number,
                                     std::uint64_t last_packet_number) {
    std::vector<std::uint64_t> additions;
    for (std::uint64_t number = first_packet_number; number <= last_packet_number; ++number) {
        const auto* packet = engine_.packet_by_number(number);
        if (packet != nullptr) {
            std::string error;
            if (packet_matches_filter(*packet, filter_, error)) additions.push_back(number);
        }
        if (number == UINT64_MAX) break;
    }
    if (additions.empty()) return;
    const int first_row = rowCount();
    const int last_row = first_row + static_cast<int>(additions.size()) - 1;
    beginInsertRows(QModelIndex(), first_row, last_row);
    visible_packet_numbers_.insert(visible_packet_numbers_.end(), additions.begin(), additions.end());
    endInsertRows();
}

void PacketTableModel::evictBefore(std::uint64_t first_retained_packet_number) {
    const auto end = std::lower_bound(visible_packet_numbers_.begin(), visible_packet_numbers_.end(),
                                      first_retained_packet_number);
    const int remove_count = static_cast<int>(std::distance(visible_packet_numbers_.begin(), end));
    if (remove_count <= 0) return;
    beginRemoveRows(QModelIndex(), 0, remove_count - 1);
    visible_packet_numbers_.erase(visible_packet_numbers_.begin(), end);
    endRemoveRows();
}

void PacketTableModel::resetModel() {
    beginResetModel();
    visible_packet_numbers_.clear();
    endResetModel();
}

bool PacketTableModel::setDisplayFilter(const std::string& expression, std::string& error) {
    wirescope::PacketRecord sample;
    static_cast<void>(packet_matches_filter(sample, expression, error));
    if (!error.empty()) return false;

    beginResetModel();
    filter_ = expression;
    visible_packet_numbers_.clear();
    const auto& packets = engine_.packets();
    visible_packet_numbers_.reserve(packets.size());
    for (const auto& packet : packets) {
        std::string ignored;
        if (packet_matches_filter(packet, filter_, ignored)) {
            visible_packet_numbers_.push_back(packet.number);
        }
    }
    endResetModel();
    return true;
}

const wirescope::PacketRecord* PacketTableModel::packetAt(int row) const noexcept {
    if (row < 0 || static_cast<std::size_t>(row) >= visible_packet_numbers_.size()) return nullptr;
    return engine_.packet_by_number(visible_packet_numbers_[static_cast<std::size_t>(row)]);
}

int PacketTableModel::rowForPacketNumber(std::uint64_t packet_number) const noexcept {
    const auto found = std::lower_bound(visible_packet_numbers_.begin(),
                                        visible_packet_numbers_.end(), packet_number);
    return found == visible_packet_numbers_.end() || *found != packet_number
        ? -1 : static_cast<int>(std::distance(visible_packet_numbers_.begin(), found));
}

const std::vector<std::uint64_t>& PacketTableModel::visiblePacketNumbers() const noexcept {
    return visible_packet_numbers_;
}
