#include "capture_worker.hpp"
#include "bounded_capture_queue.hpp"

#include "wirescope/pcap_io.hpp"

#include <QCoreApplication>
#include <QString>

#include <utility>

CaptureWorker::CaptureWorker(Mode mode, std::string source, bool promiscuous,
                             std::shared_ptr<BoundedCaptureQueue> queue, QObject* parent)
    : CaptureWorker(mode, std::move(source), promiscuous, std::move(queue),
                    std::make_shared<SystemCaptureService>(), parent) {}

CaptureWorker::CaptureWorker(Mode mode, std::string source, bool promiscuous,
                             std::shared_ptr<BoundedCaptureQueue> queue,
                             std::shared_ptr<CaptureService> service, QObject* parent)
    : QThread(parent), mode_(mode), source_(std::move(source)), promiscuous_(promiscuous),
      queue_(std::move(queue)),
      service_(service ? std::move(service) : std::make_shared<SystemCaptureService>()) {}

void CaptureWorker::requestStop() noexcept {
    stop_requested_.store(true, std::memory_order_relaxed);
}

void CaptureWorker::run() {
    std::string error;
    wirescope::CaptureDiagnostic diagnostic;
    const auto handler = [this](const wirescope::CapturedPacket& packet) {
        if (stop_requested_.load(std::memory_order_relaxed)) return false;
        const bool accepted = queue_->push(packet, mode_ == Mode::OfflineFile);
        if (!accepted && mode_ == Mode::OfflineFile && queue_->closed()) return false;
        return !stop_requested_.load(std::memory_order_relaxed);
    };

    bool success = false;
    success = service_->run(mode_ == Mode::OfflineFile
            ? CaptureService::Mode::OfflineFile : CaptureService::Mode::LiveInterface,
        source_, promiscuous_, handler,
        [this] { return stop_requested_.load(std::memory_order_relaxed); },
        diagnostic, statistics_, error);
    queue_->close();

    if (mode_ == Mode::OfflineFile) {
        emit captureCompleted(success ? QString{} : QString::fromStdString(error), !success);
        return;
    }
    const auto message = wirescope::format_capture_diagnostic(
        diagnostic, QCoreApplication::applicationFilePath().toStdString());
    emit captureCompleted(QString::fromStdString(message), diagnostic.fatal);
}
