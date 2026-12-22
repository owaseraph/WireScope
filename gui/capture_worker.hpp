#pragma once

#include <QByteArray>
#include <QThread>
#include <QString>

#include <atomic>
#include <cstdint>
#include <string>
#include <memory>
#include "capture_service.hpp"

class BoundedCaptureQueue;

class CaptureWorker final : public QThread {
    Q_OBJECT
public:
    enum class Mode { OfflineFile, LiveInterface };

    CaptureWorker(Mode mode, std::string source, bool promiscuous,
                  std::shared_ptr<BoundedCaptureQueue> queue,
                  QObject* parent = nullptr);
    CaptureWorker(Mode mode, std::string source, bool promiscuous,
                  std::shared_ptr<BoundedCaptureQueue> queue,
                  std::shared_ptr<CaptureService> service, QObject* parent = nullptr);
    void requestStop() noexcept;
    [[nodiscard]] const wirescope::CaptureStatistics& statistics() const noexcept {
        return statistics_;
    }

signals:
    void captureCompleted(QString diagnosticMessage, bool fatal);

protected:
    void run() override;

private:
    Mode mode_;
    std::string source_;
    bool promiscuous_{};
    std::shared_ptr<BoundedCaptureQueue> queue_;
    std::shared_ptr<CaptureService> service_;
    std::atomic_bool stop_requested_{false};
    wirescope::CaptureStatistics statistics_;
};
