#pragma once

#include "wirescope/pcap_io.hpp"

#include <functional>
#include <string>

class CaptureService {
public:
    enum class Mode { OfflineFile, LiveInterface };
    using PacketHandler = std::function<bool(const wirescope::CapturedPacket&)>;
    using StopPredicate = std::function<bool()>;

    virtual ~CaptureService() = default;
    [[nodiscard]] virtual bool run(Mode mode, const std::string& source, bool promiscuous,
                                   const PacketHandler& handler,
                                   const StopPredicate& should_stop,
                                   wirescope::CaptureDiagnostic& diagnostic,
                                   wirescope::CaptureStatistics& statistics,
                                   std::string& error) = 0;
};

class SystemCaptureService final : public CaptureService {
public:
    [[nodiscard]] bool run(Mode mode, const std::string& source, bool promiscuous,
                           const PacketHandler& handler, const StopPredicate& should_stop,
                           wirescope::CaptureDiagnostic& diagnostic,
                           wirescope::CaptureStatistics& statistics,
                           std::string& error) override {
        if (mode == Mode::OfflineFile) return wirescope::read_pcap_file(source, handler, error);
        return wirescope::capture_live(source, promiscuous, handler, should_stop,
                                       diagnostic, &statistics);
    }
};
