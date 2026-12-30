#include "wirescope/analysis_engine.hpp"
#include "wirescope/pcap_io.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

// Deliberately uses baseline-compatible APIs so the same source/corpus can be
// compiled against a prior revision. No sockets, synthetic PCAP input only.
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::vector<wirescope::CapturedPacket> corpus;
    std::string error;
    if (!wirescope::read_pcap_file(argv[1], [&](const auto& packet) {
        corpus.push_back(packet);
        return true;
    }, error) || corpus.empty()) {
        std::cerr << error << '\n';
        return 1;
    }
    constexpr std::uint64_t iterations = 100'000U;
    for (const bool engine_mode : {false, true}) {
        wirescope::AnalysisRetentionPolicy retention;
        retention.max_packet_records = 128U;
        retention.max_captured_packet_bytes = 64U * 1024U;
        retention.max_dns_observations = 64U;
        wirescope::AnalysisEngine engine(300'000'000U, retention);
        std::uint64_t checksum = 0U;
        const auto start = std::chrono::steady_clock::now();
        for (std::uint64_t i = 0U; i < iterations; ++i) {
            auto packet = corpus[static_cast<std::size_t>(i % corpus.size())];
            // Each corpus occupies 2 seconds, with fragments within 1 second.
            packet.timestamp_us = (i / corpus.size()) * 2'000'000U +
                (i % corpus.size()) * 1'000U;
            if (engine_mode) {
                if (!engine.ingest(std::move(packet))) return 1;
            } else {
                const auto decoded = wirescope::decode_packet(
                    packet.link_type, packet.bytes, packet.wire_length);
                checksum += decoded.captured_length + decoded.ether_type;
                checksum += decoded.ipv4 ? 1U : 0U;
            }
        }
        const double seconds = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start).count();
        if (engine_mode) {
            checksum = engine.counters().packets_analyzed + engine.packets().size() +
                engine.dns_messages().size();
        }
        std::cout << (engine_mode ? "engine" : "decoder") << " records=" << iterations
                  << " seconds=" << seconds << " records_per_second="
                  << static_cast<double>(iterations) / seconds << " checksum=" << checksum;
#ifdef WIRESCOPE_INTEGRITY_BENCHMARK
        if (engine_mode) {
            engine.finish_wireless_reassembly();
            const auto& reassembly = engine.wireless_reassembly();
            std::cout << " completions=" << reassembly.counters().completed
                      << " incomplete=" << reassembly.counters().incomplete
                      << " sessions=" << reassembly.session_count()
                      << " buffered_bytes=" << reassembly.buffered_bytes()
                      << " retained_results=" << reassembly.results().size()
                      << " result_evictions=" << reassembly.counters().results_evicted;
        }
#endif
        std::cout << '\n';
    }
}
