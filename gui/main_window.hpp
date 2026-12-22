#pragma once

#include "capture_worker.hpp"
#include "capture_service.hpp"
#include "bounded_capture_queue.hpp"
#include "packet_table_model.hpp"
#include "wirescope/analysis_engine.hpp"

#include <QMainWindow>

#include <string>
#include <memory>
#include <functional>
#include <vector>
#include <QString>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QAction;
class QPlainTextEdit;
class QTableView;
class QTableWidget;
class QTabWidget;
class QTreeWidget;
class QCloseEvent;
class QTimer;
class StatisticsWidget;

class MainWindow final : public QMainWindow {
public:
    using InterfaceProvider = std::function<std::vector<std::string>()>;
    explicit MainWindow(QWidget* parent = nullptr,
                        std::shared_ptr<CaptureService> capture_service =
                            std::make_shared<SystemCaptureService>(),
                        InterfaceProvider interface_provider = wirescope::list_interfaces);
    ~MainWindow() override;

    void startCapture(CaptureWorker::Mode mode, const std::string& source,
                      bool promiscuous = false);
    void stopCapture();
    [[nodiscard]] bool captureRunning() const noexcept { return capture_running_; }
    [[nodiscard]] const wirescope::AnalysisEngine& analysisEngine() const noexcept { return engine_; }
    [[nodiscard]] PacketTableModel* packetModel() const noexcept { return packet_model_; }

protected:
    void closeEvent(QCloseEvent* event) override;

private:
    void openCapture();
    void startLiveCapture();
    void refreshInterfaces();
    void applyDisplayFilter();
    void drainCaptureQueue();
    void handlePacket(wirescope::CapturedPacket packet);
    void handleCaptureFinished(const QString& errorMessage, bool fatal);
    void handleWorkerStopped();
    void showPacket(int row);
    void openTcpStreamForConnection(int row);
    void openTcpStreamForPacket(int row);
    void showDnsDetails(int row);
    void showApplicationDetails(int row);
    void refreshAnalysisViews();
    void populatePacketDetails(const wirescope::PacketRecord& record);
    void addApplicationProtocolDetails(const wirescope::PacketRecord& record);
    void populateHexView(const wirescope::PacketRecord& record);
    void setCaptureRunning(bool running);

    wirescope::AnalysisEngine engine_;
    PacketTableModel* packet_model_{};
    CaptureWorker* worker_{};
    std::shared_ptr<BoundedCaptureQueue> capture_queue_;
    QAction* open_action_{};
    QAction* start_action_{};
    QAction* stop_action_{};

    QComboBox* interface_combo_{};
    QCheckBox* promiscuous_check_{};
    QLineEdit* filter_edit_{};
    QTableView* packet_table_{};
    QTreeWidget* packet_details_{};
    QPlainTextEdit* hex_view_{};
    QTableWidget* connections_table_{};
    QTableWidget* dns_table_{};
    QTableWidget* application_table_{};
    StatisticsWidget* statistics_widget_{};
    QLabel* packet_count_label_{};
    QLabel* byte_count_label_{};
    QLabel* connection_count_label_{};
    QLabel* dns_count_label_{};
    QTabWidget* tabs_{};
    QTimer* refresh_timer_{};
    QTimer* drain_timer_{};
    bool capture_running_{};
    bool analysis_views_dirty_{};
    std::uint64_t packet_ingest_failures_{};
    bool capture_worker_finished_{};
    bool live_capture_session_{};
    bool capture_completion_received_{};
    bool capture_completion_fatal_{};
    QString capture_completion_message_;
    wirescope::CaptureStatistics capture_statistics_;
    std::shared_ptr<CaptureService> capture_service_;
    InterfaceProvider interface_provider_;
    bool close_when_worker_stops_{};
};
