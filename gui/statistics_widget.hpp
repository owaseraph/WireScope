#pragma once

#include "wirescope/analysis_engine.hpp"

#include <QWidget>

class QLabel;
class QTableWidget;
class QTabWidget;
class TrafficChartWidget;

class StatisticsWidget final : public QWidget {
public:
    explicit StatisticsWidget(QWidget* parent = nullptr);
    void setEngine(const wirescope::AnalysisEngine& engine);

private:
    QLabel* packet_value_{};
    QLabel* byte_value_{};
    QLabel* duration_value_{};
    QLabel* packet_rate_value_{};
    QLabel* throughput_value_{};
    QTableWidget* protocol_table_{};
    QTableWidget* conversation_table_{};
    QTableWidget* wireless_frame_table_{};
    QTableWidget* wireless_bssid_table_{};
    QTableWidget* wireless_relationship_table_{};
    QTableWidget* wireless_pair_table_{};
    QTableWidget* wireless_reassembly_table_{};
    QLabel* wireless_status_label_{};
    QLabel* history_status_label_{};
    QTabWidget* detail_tabs_{};
    TrafficChartWidget* chart_{};
};
