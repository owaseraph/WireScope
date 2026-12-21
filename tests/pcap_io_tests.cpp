#include "wirescope/pcap_io.hpp"

#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace {

struct PcapVariant {
    std::array<std::uint8_t, 4> magic;
    bool little_endian;
    bool nanosecond_timestamps;
};

constexpr std::array<PcapVariant, 4> pcap_variants{{
    {{{0xd4U, 0xc3U, 0xb2U, 0xa1U}}, true, false},
    {{{0xa1U, 0xb2U, 0xc3U, 0xd4U}}, false, false},
    {{{0x4dU, 0x3cU, 0xb2U, 0xa1U}}, true, true},
    {{{0xa1U, 0xb2U, 0x3cU, 0x4dU}}, false, true}
}};

void append_u16(std::vector<std::uint8_t>& bytes, std::uint16_t value, bool little_endian) {
    if (little_endian) {
        bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
        bytes.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    } else {
        bytes.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
        bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
    }
}

void append_u32(std::vector<std::uint8_t>& bytes, std::uint32_t value, bool little_endian) {
    for (unsigned shift = 0U; shift < 32U; shift += 8U) {
        const unsigned byte_shift = little_endian ? shift : 24U - shift;
        bytes.push_back(static_cast<std::uint8_t>((value >> byte_shift) & 0xffU));
    }
}

std::vector<std::uint8_t> make_global_header(
    const PcapVariant& variant,
    std::uint32_t network_field,
    std::uint32_t snapshot_length = 64U
) {
    std::vector<std::uint8_t> bytes(variant.magic.begin(), variant.magic.end());
    append_u16(bytes, 2U, variant.little_endian);
    append_u16(bytes, 4U, variant.little_endian);
    append_u32(bytes, 0U, variant.little_endian);
    append_u32(bytes, 0U, variant.little_endian);
    append_u32(bytes, snapshot_length, variant.little_endian);
    append_u32(bytes, network_field, variant.little_endian);
    return bytes;
}

void append_packet_header(
    std::vector<std::uint8_t>& bytes,
    const PcapVariant& variant,
    std::uint32_t seconds,
    std::uint32_t fraction,
    std::uint32_t included_length,
    std::uint32_t original_length
) {
    append_u32(bytes, seconds, variant.little_endian);
    append_u32(bytes, fraction, variant.little_endian);
    append_u32(bytes, included_length, variant.little_endian);
    append_u32(bytes, original_length, variant.little_endian);
}

class TempPcapFile {
public:
    TempPcapFile() {
        static std::atomic<std::uint64_t> next_id{};
        const auto clock_ticks = std::chrono::steady_clock::now().time_since_epoch().count();
        const auto base_name = "wirescope-pcap-test-" + std::to_string(clock_ticks) + "-";
        for (;;) {
            directory_ = std::filesystem::current_path() /
                (base_name + std::to_string(next_id.fetch_add(1U, std::memory_order_relaxed)));
            std::error_code error;
            if (std::filesystem::create_directory(directory_, error)) break;
            if (error && error != std::errc::file_exists)
                throw std::filesystem::filesystem_error("cannot create PCAP test directory", directory_, error);
        }
        path_ = directory_ / "capture.pcap";
    }

    TempPcapFile(const TempPcapFile&) = delete;
    TempPcapFile& operator=(const TempPcapFile&) = delete;

    ~TempPcapFile() {
        std::error_code error;
        std::filesystem::remove_all(directory_, error);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

    void write(const std::vector<std::uint8_t>& bytes) const {
        std::ofstream file(path_, std::ios::binary);
        assert(file.is_open());
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        assert(file.good());
    }

private:
    std::filesystem::path directory_;
    std::filesystem::path path_;
};

void test_classic_pcap_variants_preserve_network_field() {
    constexpr std::uint32_t network_field_with_ethernet_fcs = 0x84000001U;
    const std::vector<std::uint8_t> packet_bytes{0xaaU, 0xbbU, 0xccU};

    for (const auto& variant : pcap_variants) {
        auto bytes = make_global_header(variant, network_field_with_ethernet_fcs);
        const std::uint32_t fraction = variant.nanosecond_timestamps ? 456'789'123U : 456'789U;
        append_packet_header(bytes, variant, 123U, fraction, 3U, 3U);
        bytes.insert(bytes.end(), packet_bytes.begin(), packet_bytes.end());

        TempPcapFile file;
        file.write(bytes);
        std::size_t packet_count = 0U;
        std::string error;
        const bool ok = wirescope::read_pcap_file(
            file.path().string(),
            [&](const wirescope::CapturedPacket& packet) {
                ++packet_count;
                const auto* link_type = std::get_if<wirescope::PcapLinkType>(&packet.link_type.framing);
                assert(link_type != nullptr);
                assert(link_type->value == network_field_with_ethernet_fcs);
                assert(wirescope::base_pcap_link_type(*link_type) == 1U);
                assert(packet.timestamp_us == 123'456'789U);
                assert(packet.wire_length == 3U);
                assert(packet.bytes == packet_bytes);
                return true;
            },
            error
        );
        assert(ok);
        assert(packet_count == 1U);
    }
}

void expect_rejected(const std::vector<std::uint8_t>& bytes, const std::string& expected_error) {
    TempPcapFile file;
    file.write(bytes);
    std::size_t packet_count = 0U;
    std::string error;
    const bool ok = wirescope::read_pcap_file(
        file.path().string(),
        [&packet_count](const wirescope::CapturedPacket&) {
            ++packet_count;
            return true;
        },
        error
    );
    assert(!ok);
    assert(packet_count == 0U);
    assert(error == expected_error);
}

void test_classic_pcap_rejects_malformed_records() {
    const auto& little_micro = pcap_variants.front();

    auto invalid_timestamp = make_global_header(little_micro, 1U);
    append_packet_header(invalid_timestamp, little_micro, 1U, 1'000'000U, 0U, 0U);
    expect_rejected(invalid_timestamp, "invalid PCAP timestamp fraction");

    auto inconsistent_lengths = make_global_header(little_micro, 1U, 4U);
    append_packet_header(inconsistent_lengths, little_micro, 1U, 0U, 3U, 2U);
    expect_rejected(inconsistent_lengths, "PCAP packet length exceeds its declared bounds");

    auto truncated_header = make_global_header(little_micro, 1U);
    truncated_header.insert(truncated_header.end(), 15U, 0U);
    expect_rejected(truncated_header, "truncated PCAP packet header");

    auto truncated_data = make_global_header(little_micro, 1U);
    append_packet_header(truncated_data, little_micro, 1U, 0U, 3U, 3U);
    truncated_data.insert(truncated_data.end(), {0xaaU, 0xbbU});
    expect_rejected(truncated_data, "truncated PCAP packet data");
}

} // namespace

int main() {
    test_classic_pcap_variants_preserve_network_field();
    test_classic_pcap_rejects_malformed_records();
    std::cout << "PCAP I/O tests passed.\n";
}
