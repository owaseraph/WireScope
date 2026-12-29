#include "main_window.hpp"

#include "wirescope/pcap_io.hpp"

#include <QApplication>
#include <QLabel>
#include <QMessageBox>
#include <QStatusBar>
#include <QStringList>
#include <QTableView>
#include <QTableWidget>
#include <QTest>
#include <QTimer>

#include <algorithm>
#include <condition_variable>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

enum class InjectedFailure { None, StandardException, UnknownException };

void throwIfRequested(InjectedFailure failure) {
    if (failure == InjectedFailure::StandardException)
        throw std::runtime_error("injected capture service failure");
    if (failure == InjectedFailure::UnknownException) throw 17;
}

struct FakeCaptureState {
    std::mutex mutex;
    std::condition_variable changed;
    bool block_live{};
    bool finish_when_stopped{};
    bool release_live{};
    InjectedFailure failure{InjectedFailure::None};
    std::size_t packets_before_wait{};
    bool packets_queued{};
    wirescope::CaptureErrorCategory diagnostic_category{
        wirescope::CaptureErrorCategory::RawSocketPermissionDenied};
    std::vector<std::string> fixture_paths;
    int calls{};
};

class FakeCaptureService final : public CaptureService {
public:
    explicit FakeCaptureService(std::shared_ptr<FakeCaptureState> state)
        : state_(std::move(state)) {}

    [[nodiscard]] bool run(Mode mode, const std::string& source, bool,
                           const PacketHandler& handler, const StopPredicate& should_stop,
                           wirescope::CaptureDiagnostic& diagnostic,
                            wirescope::CaptureStatistics& statistics,
                            std::string& error) override {
        std::vector<std::string> paths;
        bool block_live = false;
        bool finish_when_stopped = false;
        InjectedFailure failure = InjectedFailure::None;
        std::size_t packets_before_wait = 0U;
        {
            std::lock_guard lock(state_->mutex);
            ++state_->calls;
            paths = state_->fixture_paths;
            block_live = state_->block_live;
            finish_when_stopped = state_->finish_when_stopped;
            failure = state_->failure;
            packets_before_wait = state_->packets_before_wait;
            diagnostic.category = state_->diagnostic_category;
            diagnostic.interface_name = source;
            diagnostic.message = "deterministic fake capture diagnostic category " +
                std::to_string(static_cast<int>(diagnostic.category));
            diagnostic.remediation = "test remediation";
            diagnostic.fatal = diagnostic.category != wirescope::CaptureErrorCategory::None;
        }

        if (mode == Mode::OfflineFile) {
            throwIfRequested(failure);
            if (paths.empty()) paths.push_back(source);
            for (const auto& path : paths) {
                if (!wirescope::read_pcap_file(path, handler, error)) return false;
                if (should_stop()) break;
            }
            return true;
        }

        if (!block_live) {
            throwIfRequested(failure);
            return false;
        }
        wirescope::CapturedPacket packet;
        packet.bytes.resize(14U);
        packet.wire_length = 14U;
        for (std::size_t i = 0U; i < packets_before_wait; ++i) {
            packet.timestamp_us = static_cast<std::uint64_t>(i + 1U);
            if (!handler(packet)) break;
        }
        std::unique_lock lock(state_->mutex);
        state_->packets_queued = true;
        state_->changed.notify_all();
        while (!state_->release_live && !(finish_when_stopped && should_stop())) {
            state_->changed.wait_for(lock, std::chrono::milliseconds(5));
        }
        lock.unlock();
        throwIfRequested(failure);
        statistics.kernel_socket_statistics_available = true;
        statistics.kernel_socket_packets = 17U;
        statistics.kernel_socket_drops = 3U;
        return true;
    }

private:
    std::shared_ptr<FakeCaptureState> state_;
};

QString fixture(const char* name) {
    return QStringLiteral(WIRESCOPE_GUI_FIXTURE_DIR) + QLatin1Char('/') +
           QString::fromLatin1(name);
}

int fixturePacketCount(const std::vector<std::string>& paths) {
    int total = 0;
    for (const auto& path : paths) {
        int count = 0;
        std::string error;
        const bool read = wirescope::read_pcap_file(path,
            [&count](const wirescope::CapturedPacket&) {
                ++count;
                return true;
            }, error);
        if (read) total += count;
    }
    return total;
}

std::vector<std::uint64_t> fixtureTimestamps(const std::vector<std::string>& paths) {
    std::vector<std::uint64_t> timestamps;
    for (const auto& path : paths) {
        std::string error;
        const bool read = wirescope::read_pcap_file(path,
            [&timestamps](const wirescope::CapturedPacket& packet) {
                timestamps.push_back(packet.timestamp_us);
                return true;
            }, error);
        if (!read) return {};
    }
    return timestamps;
}

class ReleaseLiveCaptureOnExit final {
public:
    explicit ReleaseLiveCaptureOnExit(std::shared_ptr<FakeCaptureState> state)
        : state_(std::move(state)) {}
    ~ReleaseLiveCaptureOnExit() {
        {
            std::lock_guard lock(state_->mutex);
            state_->release_live = true;
        }
        state_->changed.notify_all();
    }

private:
    std::shared_ptr<FakeCaptureState> state_;
};

int callCount(const std::shared_ptr<FakeCaptureState>& state) {
    std::lock_guard lock(state->mutex);
    return state->calls;
}

MainWindow::InterfaceProvider fakeInterfaces() {
    return [] { return std::vector<std::string>{"fake0"}; };
}

} // namespace

class GuiCaptureLifecycleTests final : public QObject {
    Q_OBJECT

private slots:
    void offlineFixturesAreAnalyzedInOrderAndCanRestart() {
        auto state = std::make_shared<FakeCaptureState>();
        state->fixture_paths = {
            fixture("dns-demo.pcap").toStdString(),
            fixture("http-demo.pcap").toStdString(),
            fixture("tls-clienthello-demo.pcap").toStdString()
        };
        auto service = std::make_shared<FakeCaptureService>(state);
        MainWindow window(nullptr, service, fakeInterfaces());
        auto* table = window.findChild<QTableView*>(QStringLiteral("packetTable"));
        QVERIFY(table != nullptr);
        auto* count = window.findChild<QLabel*>(QStringLiteral("packetCountLabel"));
        QVERIFY(count != nullptr);
        auto* tabs = window.findChild<QTabWidget*>(QStringLiteral("captureTabs"));
        auto* dns_table = window.findChild<QTableWidget*>(QStringLiteral("dnsTable"));
        auto* application_table = window.findChild<QTableWidget*>(QStringLiteral("applicationTable"));
        QVERIFY(tabs != nullptr);
        QVERIFY(dns_table != nullptr);
        QVERIFY(application_table != nullptr);

        const int expected = fixturePacketCount(state->fixture_paths);
        const auto expected_timestamps = fixtureTimestamps(state->fixture_paths);
        QVERIFY(expected > 0);
        QCOMPARE(static_cast<int>(expected_timestamps.size()), expected);
        window.startCapture(CaptureWorker::Mode::OfflineFile, "mixed-fixtures");
        QTRY_VERIFY_WITH_TIMEOUT(!window.captureRunning(), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(window.packetModel()->rowCount(), expected, 5000);

        const auto& packet_numbers = window.packetModel()->visiblePacketNumbers();
        QCOMPARE(static_cast<int>(packet_numbers.size()), expected);
        for (int row = 0; row < expected; ++row) {
            QCOMPARE(packet_numbers[static_cast<std::size_t>(row)],
                     static_cast<std::uint64_t>(row + 1));
            const auto* record = window.packetModel()->packetAt(row);
            QVERIFY(record != nullptr);
            QCOMPARE(record->captured.timestamp_us,
                     expected_timestamps[static_cast<std::size_t>(row)]);
        }
        QVERIFY(count->text().contains(QString::number(expected)));
        QVERIFY(window.analysisEngine().counters().packets_analyzed >=
                static_cast<std::uint64_t>(expected));
        QVERIFY(window.analysisEngine().protocol_packet_count("UDP") > 0U);
        QVERIFY(window.analysisEngine().protocol_packet_count("TCP") > 0U);
        QVERIFY(!window.analysisEngine().dns_messages().empty());
        const auto application_streams = window.analysisEngine().application_streams();
        QVERIFY(std::any_of(application_streams.cbegin(), application_streams.cend(),
            [](const wirescope::ApplicationStreamAnalysis& stream) {
                return !stream.http_messages.empty();
            }));
        QVERIFY(std::any_of(application_streams.cbegin(), application_streams.cend(),
            [](const wirescope::ApplicationStreamAnalysis& stream) {
                return stream.tls_client_hello.has_value();
            }));

        QCOMPARE(dns_table->rowCount(), 0);
        QCOMPARE(application_table->rowCount(), 0);
        tabs->setCurrentIndex(2);
        QTRY_COMPARE_WITH_TIMEOUT(dns_table->rowCount(),
            static_cast<int>(window.analysisEngine().dns_messages().size()), 1000);
        QVERIFY(dns_table->item(0, 2) != nullptr);
        QVERIFY(dns_table->item(0, 2)->text().contains(QStringLiteral("example"), Qt::CaseInsensitive));
        QVERIFY(dns_table->item(0, 4) != nullptr);
        QVERIFY(dns_table->item(0, 4)->text().contains(QStringLiteral("Query")));
        tabs->setCurrentIndex(3);
        QTRY_VERIFY_WITH_TIMEOUT(application_table->rowCount() > 0, 1000);
        bool has_http = false;
        bool has_tls = false;
        for (int row = 0; row < application_table->rowCount(); ++row) {
            const auto* protocol_item = application_table->item(row, 1);
            const auto* summary_item = application_table->item(row, 3);
            QVERIFY(protocol_item != nullptr);
            QVERIFY(summary_item != nullptr);
            QVERIFY(!summary_item->text().trimmed().isEmpty());
            has_http = has_http || protocol_item->text() == QStringLiteral("HTTP/1.x");
            has_tls = has_tls || protocol_item->text() == QStringLiteral("TLS ClientHello");
        }
        QVERIFY(has_http);
        QVERIFY(has_tls);

        window.startCapture(CaptureWorker::Mode::OfflineFile, "mixed-fixtures");
        QTRY_VERIFY_WITH_TIMEOUT(!window.captureRunning(), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(window.packetModel()->rowCount(), expected, 5000);
        QCOMPARE(window.packetModel()->visiblePacketNumbers().front(), std::uint64_t{1U});
        QCOMPARE(callCount(state), 2);
    }

    void startupDiagnosticsAreNonblockingAndDismissible() {
        auto state = std::make_shared<FakeCaptureState>();
        auto service = std::make_shared<FakeCaptureService>(state);
        MainWindow window(nullptr, service, fakeInterfaces());

        QStringList diagnostic_texts;
        QTimer dismiss_timer;
        QObject::connect(&dismiss_timer, &QTimer::timeout, [&window, &diagnostic_texts] {
            for (auto* box : window.findChildren<QMessageBox*>()) {
                if (!box->isVisible()) continue;
                diagnostic_texts.push_back(box->text());
                box->accept();
            }
        });
        dismiss_timer.start(5);

        const std::vector<wirescope::CaptureErrorCategory> categories{
            wirescope::CaptureErrorCategory::RawSocketPermissionDenied,
            wirescope::CaptureErrorCategory::InvalidInterface,
            wirescope::CaptureErrorCategory::ReceiveFailed
        };
        qsizetype diagnostics_seen = 0;
        for (const auto category : categories) {
            {
                std::lock_guard lock(state->mutex);
                state->diagnostic_category = category;
            }
            window.startCapture(CaptureWorker::Mode::LiveInterface, "fake0");
            QTRY_VERIFY_WITH_TIMEOUT(!window.captureRunning(), 5000);
            ++diagnostics_seen;
            QTRY_VERIFY_WITH_TIMEOUT(diagnostic_texts.size() >= diagnostics_seen, 5000);
            QVERIFY(diagnostic_texts.back().contains(
                QStringLiteral("category %1").arg(static_cast<int>(category))));
        }
        dismiss_timer.stop();
    }

    void closeWaitsForWorkerWithoutBlockingGui() {
        auto state = std::make_shared<FakeCaptureState>();
        state->block_live = true;
        state->diagnostic_category = wirescope::CaptureErrorCategory::None;
        auto service = std::make_shared<FakeCaptureService>(state);
        MainWindow window(nullptr, service, fakeInterfaces());
        ReleaseLiveCaptureOnExit release_on_exit(state);
        window.show();
        window.startCapture(CaptureWorker::Mode::LiveInterface, "delayed-fake0");
        QTRY_VERIFY_WITH_TIMEOUT(window.captureRunning(), 5000);

        int timer_ticks = 0;
        QTimer progress;
        QObject::connect(&progress, &QTimer::timeout, [&timer_ticks] { ++timer_ticks; });
        progress.start(10);
        window.close();
        QTest::qWait(80);
        QVERIFY(window.isVisible());
        QVERIFY(timer_ticks > 0);

        {
            std::lock_guard lock(state->mutex);
            state->release_live = true;
        }
        state->changed.notify_all();
        QTRY_VERIFY_WITH_TIMEOUT(!window.isVisible(), 5000);
    }

    void workerExceptionsAreReportedAndCanRestart() {
        for (const auto mode : {CaptureWorker::Mode::OfflineFile,
                                CaptureWorker::Mode::LiveInterface}) {
            for (const auto failure : {InjectedFailure::StandardException,
                                       InjectedFailure::UnknownException}) {
                auto state = std::make_shared<FakeCaptureState>();
                state->failure = failure;
                auto service = std::make_shared<FakeCaptureService>(state);
                MainWindow window(nullptr, service, fakeInterfaces());
                QStringList errors;
                QTimer dismiss_timer;
                QObject::connect(&dismiss_timer, &QTimer::timeout, [&] {
                    for (auto* box : window.findChildren<QMessageBox*>()) {
                        if (!box->isVisible()) continue;
                        errors.push_back(box->text());
                        box->accept();
                    }
                });
                dismiss_timer.start(5);
                window.startCapture(mode, "throwing-service");
                QTRY_VERIFY_WITH_TIMEOUT(!window.captureRunning(), 5000);
                QCOMPARE(errors.size(), qsizetype{1});
                QVERIFY(errors.front().contains(QStringLiteral("unexpectedly")));
                QVERIFY(errors.front().contains(failure == InjectedFailure::StandardException
                    ? QStringLiteral("injected capture service failure")
                    : QStringLiteral("unknown exception")));
                {
                    std::lock_guard lock(state->mutex);
                    state->failure = InjectedFailure::None;
                }
                window.startCapture(CaptureWorker::Mode::OfflineFile,
                                    fixture("dns-demo.pcap").toStdString());
                QTRY_VERIFY_WITH_TIMEOUT(!window.captureRunning(), 5000);
                QCOMPARE(window.packetModel()->rowCount(), 2);
                QCOMPARE(callCount(state), 2);
                QCOMPARE(errors.size(), qsizetype{1});
            }
        }
    }

    void closeDuringFailureDoesNotRequireDialogDismissal() {
        for (const auto failure : {InjectedFailure::None, InjectedFailure::StandardException}) {
            auto state = std::make_shared<FakeCaptureState>();
            state->block_live = true;
            state->diagnostic_category = wirescope::CaptureErrorCategory::ReceiveFailed;
            state->failure = failure;
            state->packets_before_wait = 1024U;
            auto service = std::make_shared<FakeCaptureService>(state);
            MainWindow window(nullptr, service, fakeInterfaces());
            ReleaseLiveCaptureOnExit release_on_exit(state);
            window.show();
            window.startCapture(CaptureWorker::Mode::LiveInterface, "delayed-failure");
            {
                // Hold GUI delivery until a full handoff is ready, so completion
                // requires more than its two immediate drain batches.
                std::unique_lock lock(state->mutex);
                const bool queued = state->changed.wait_for(lock, std::chrono::seconds(2), [&] {
                    return state->packets_queued;
                });
                QVERIFY(queued);
            }
            window.close();
            QVERIFY(window.isVisible());

            // Dismiss unexpected dialogs only to make a regression fail rather than hang.
            int visible_dialogs = 0;
            QTimer dialog_watchdog;
            QObject::connect(&dialog_watchdog, &QTimer::timeout, [&] {
                for (auto* box : window.findChildren<QMessageBox*>()) {
                    if (!box->isVisible()) continue;
                    ++visible_dialogs;
                    box->accept();
                }
            });
            dialog_watchdog.start(5);
            {
                std::lock_guard lock(state->mutex);
                state->release_live = true;
            }
            state->changed.notify_all();
            QTRY_VERIFY_WITH_TIMEOUT(!window.isVisible(), 5000);
            QTRY_VERIFY_WITH_TIMEOUT(!window.captureRunning(), 5000);
            QTest::qWait(50);
            QCOMPARE(visible_dialogs, 0);
            QCOMPARE(window.analysisEngine().counters().packets_analyzed, std::uint64_t{1024U});
            QVERIFY(window.statusBar()->currentMessage().contains(QStringLiteral("error")));
        }
    }

    void stopOfActiveLiveCaptureReturnsAndKeepsGuiResponsive() {
        auto state = std::make_shared<FakeCaptureState>();
        state->block_live = true;
        state->finish_when_stopped = true;
        state->diagnostic_category = wirescope::CaptureErrorCategory::None;
        auto service = std::make_shared<FakeCaptureService>(state);
        MainWindow window(nullptr, service, fakeInterfaces());
        window.show();
        window.startCapture(CaptureWorker::Mode::LiveInterface, "fake0");
        QTRY_VERIFY_WITH_TIMEOUT(window.captureRunning(), 5000);

        int timer_ticks = 0;
        QTimer heartbeat;
        QObject::connect(&heartbeat, &QTimer::timeout, [&timer_ticks] { ++timer_ticks; });
        heartbeat.start(5);
        window.stopCapture();
        QTRY_VERIFY_WITH_TIMEOUT(!window.captureRunning(), 5000);
        QVERIFY(timer_ticks > 0);
        QVERIFY(window.findChild<QLabel*>(QStringLiteral("packetCountLabel"))
                    ->text().contains(QStringLiteral("0 app dropped")));
        const QString status = window.statusBar()->currentMessage();
        QVERIFY(status.contains(QStringLiteral("17 packets")));
        QVERIFY(status.contains(QStringLiteral("3 socket drops")));
    }
};

QTEST_MAIN(GuiCaptureLifecycleTests)
#include "gui_capture_lifecycle_tests.moc"
