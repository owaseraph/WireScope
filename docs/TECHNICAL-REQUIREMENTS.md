# Technical Requirements — WireScope

**Document status:** living specification  
**Project language:** C++20  
**Primary desktop target:** Linux / Arch Linux  
**Desktop framework:** Qt 6 Widgets (optional build target)

This document distinguishes implemented behavior from planned work. A requirement marked **Planned** must not be described as implemented until code, tests and documentation support it.

## 1. Product purpose

WireScope is a packet analyzer with two frontends:

- A CLI for scripted, terminal-based and offline analysis.
- A Qt desktop GUI for interactive capture, packet inspection, stream following and statistics.

Both frontends reuse the same capture, decoding, TCP, and protocol capabilities. The GUI uses `AnalysisEngine` and must not reimplement protocol parsers or invoke the CLI as its analysis backend. The CLI has its own processing context and orchestration and does not call `AnalysisEngine`.

## 2. Current architecture

```text
CLI frontend (src/main.cpp)       Qt GUI frontend (gui/)
             |                            |
 Own processing context          AnalysisEngine
             |                            |
             +--------- shared core -----+
             |       decoder / TCP /       |
             |       protocol parsers      |
             +-------------+---------------+
                           |
                      Capture I/O
                 PCAP / Linux AF_PACKET
```

### Source ownership

| Area | Responsibility |
|---|---|
| `include/wirescope/` | Public value types and API declarations |
| `src/decoder.cpp` | Explicit Ethernet, raw 802.11 and Radiotap PCAP dispatch; Ethernet/VLAN/IP/transport and shared wireless packet summaries |
| `src/ieee80211_parser.cpp` | Standalone bounded IEEE 802.11 MAC frame and management SSID parsing |
| `src/radiotap_parser.cpp` | Standalone bounded Radiotap version 0 header and field-span parsing |
| `src/tcp_tracker.cpp` | TCP connection state and counters |
| `src/tcp_reassembler.cpp` | Directional TCP payload reconstruction |
| `src/http_parser.cpp` | HTTP/1.x stream parsing |
| `src/dns_parser.cpp` | DNS/mDNS message parsing |
| `src/tls_parser.cpp` | TLS ClientHello metadata parsing |
| `src/pcap_io.cpp` | Classic PCAP reading, Linux live capture, interface listing |
| `src/analysis_engine.cpp` | Shared packet ingestion and analysis state |
| `src/main.cpp` | CLI argument handling and CLI report/export |
| `gui/` | Qt presentation, capture worker, packet table, stream dialog and statistics |
| `tests/` | Decoder, TCP, protocol and analysis-engine regression tests |

## 3. Implemented functional requirements

### Capture and packet decoding

- Read classic PCAP files and preserve the raw global network field, including upper-bit metadata; use the low 16-bit LinkType value for decoder routing.
- Decode Ethernet and IEEE 802.11 raw/Radiotap classic PCAP types 1, 105 and 127; route Linux hardware types 1, 801 and 803 explicitly and retain unsupported link types with an explicit decode error.
- Support little-endian and big-endian PCAP and microsecond/nanosecond timestamps.
- On Linux, capture from a selected interface through `AF_PACKET` raw sockets and preserve the per-packet Linux hardware type and host-order protocol reported by `sockaddr_ll`.
- Start live capture through one shared socket setup operation that returns a structured diagnostic category, errno where available, interface name, explanation and remediation; classify permission, unsupported AF_PACKET, invalid/unavailable/down interface, unsupported hardware type, socket create/bind/configuration, receive and unexpected termination cases.
- Base permission diagnosis on kernel socket-operation results, never on effective UID alone. Both CLI and GUI use the shared diagnostic formatter; permission-denied diagnostics identify `CAP_NET_RAW` and show an executable-specific `setcap` command. No frontend elevates itself or modifies capabilities.
- Report captured and wire lengths separately when an AF_PACKET receive buffer truncates a frame; close the socket on all exits and fail if the receive timeout cannot be configured.
- Parse version 0 Radiotap headers independently, including extended present bitmaps, field alignment and bounds checks for standard fields with known layouts.
- Parse IEEE 802.11 frame control and supported management, control and data headers independently; derive defined address roles and parse SSID information elements from supported management subtypes.
- Route PCAP LinkType 127 through Radiotap and then 802.11 parsing at the validated payload offset; route LinkType 105 directly to 802.11 parsing. Preserve both typed results in the shared packet summary.
- Route AF_PACKET metadata with Linux hardware type 801 directly to raw 802.11 and type 803 through Radiotap, without using `sll_protocol` to guess framing.
- For valid, unprotected IEEE 802.11 data frames, recognize RFC 1042 LLC/SNAP with zero OUI and EtherType IPv4/IPv6, then run the existing network/transport decoder at the validated inner offset. Preserve the original wireless bytes and typed MAC/Radiotap result. Protected, unknown, and non-IP payloads do not enter IP analysis.
- Interpret Radiotap channel frequency and dBm signal fields when their known layouts are present; keep absent values unavailable.
- Enumerate interfaces and optionally request promiscuous mode.
- Decode Ethernet II, stacked 802.1Q/802.1ad VLAN tags, IPv4, IPv6, supported IPv6 extension headers, TCP and UDP.
- Retain captured bytes and decoded metadata for GUI inspection.
- Preserve wireless framing and decoded wireless fields as structured packet data in CLI JSON/CSV exports.
- Aggregate successfully parsed wireless frame type/subtype counts and per-BSSID packet, observed SSID-byte, available channel-frequency, and signal min/mean/max statistics in `AnalysisEngine`; show them in the GUI while keeping unavailable values explicit.
- Preserve validated wireless device role and management/data relationship evidence in `AnalysisEngine`, including packet number, capture timestamp, roles, raw SSID bytes, response status/reason, and retry indication. Expose request attempts, successful/rejected response observations, unmatched responses, and teardown observations without claiming present association state.
- Bound retained packet detail to 100,000 records or 128 MiB of captured packet bytes, whichever limit is reached first. Packet IDs remain monotonic; oldest retained detail is evicted, while lifetime analyzed-packet, wire-byte, protocol, timestamp-range and wireless-statistics aggregates remain independent of that window.
- Bound parsed DNS history to 10,000 observations and a 16 MiB estimated owned-data budget; bound TCP connection history/active flows to 10,000/2,000, reassembled stream history to 2,000 streams and 64 MiB combined payload/pending bytes, and wireless BSSID/device/pair/evidence cardinalities to the public `AnalysisRetentionPolicy` defaults. New TCP flows are not tracked when the active-flow cap is full; omitted flows/high-cardinality wireless records and evicted histories have counters.
- Apply a 10,000-observation / 16 MiB estimated owned-data budget to CLI DNS history as well; exports declare DNS history completeness and estimated retained bytes.
- Keep the GUI capture handoff bounded to 1,024 queued packets and 16 MiB captured bytes. Offline PCAP reading backpressures; live capture rejects newest handoff packets and reports application-level drops separately from measured AF_PACKET socket drops (when available) and retained-history eviction. NIC/driver/interface loss remains unknown.
- At live AF_PACKET session end, read the socket's `PACKET_STATISTICS` snapshot once and report `tp_packets` and `tp_drops` separately from application queue drops, analyzed packets and retained-history evictions. This is socket-level accounting only; it does not measure NIC/driver/interface loss or packets WireScope never received. If the kernel query fails, mark the snapshot unavailable rather than reporting zero.
- Report malformed/truncated packets defensively.
- Stop live capture cleanly.

### TCP analysis

- Track bidirectional TCP connections, endpoint states, counters and idle expiration.
- Reassemble directional TCP streams with bounded buffering, out-of-order handling, duplicate suppression and sequence-number wraparound handling.
- Keep stream timestamps so reused endpoint tuples can be distinguished when matching conversations.

### Application protocols

- HTTP/1.x request/response start lines, headers, Content-Length/chunked framing, pipelining and incomplete/malformed states.
- DNS/mDNS over UDP with compressed names, queries, responses and common resource records.
- TLS ClientHello metadata including SNI, ALPN, supported versions and cipher-suite identifiers.
- No TLS decryption.

### GUI

- Open classic PCAP files and capture live traffic on Linux.
- Choose interface, start/stop capture and set the supported display filter.
- Show a packet table, selected-packet protocol details and hexadecimal/ASCII bytes.
- Inspect TCP connections and follow reassembled directional streams.
- Inspect DNS observations and HTTP/TLS application-stream metadata.
- Show packet/byte totals, capture duration, average rates, protocol distribution, top TCP conversations and traffic timeline.
- Run capture reads in a worker thread. Packets pass through the bounded handoff and are ingested in batches on the GUI thread; retained packet rows are bounded by the shared engine policy and batch updates preserve packet IDs. Ingestion/decoding remain on the GUI thread and can still be a throughput limit.
- Defer window destruction until an active capture worker has finished; stopping/joining the worker must not destroy it while running.

### Reporting

- CLI console summaries.
- JSON analysis export.
- CSV packet-summary export.

## 4. Platform and build requirements

- CMake 3.20 or newer.
- C++20 compiler (GCC 11+ or Clang 14+ recommended for the Linux development environment).
- Qt 6 Widgets development package for `wirescope-gui`; Qt remains optional so CLI/core builds work without it.
- Linux for live `AF_PACKET` capture.
- Optional libpcap development package for full BPF compilation. Without libpcap, the built-in filter grammar supports a limited set of ANDed terms.

Arch Linux packages:

```bash
sudo pacman -S --needed base-devel cmake qt6-base libpcap
```

Build:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Live capture requires `CAP_NET_RAW` in the active user/network namespace and may also be restricted by containers or security policy. WireScope detects failure from the actual AF_PACKET operations and explains a targeted `setcap cap_net_raw+ep <executable>` remediation. Rebuilding/replacing that executable can remove file capabilities. Offline PCAP analysis does not require raw-socket privileges. WireScope never changes capabilities, launches itself as root, or changes interface mode/channel automatically.

## 5. Non-functional requirements

### Correctness and safety

- Treat packet bytes as untrusted input.
- Check all offsets, declared lengths, counts and conversions before reading packet data.
- Malformed packets must not crash the CLI or GUI.
- Distinguish unavailable/incomplete metadata from valid zero values.
- Do not fabricate missing packet, signal, protocol or timing information.

### Performance and memory

- Keep the GUI responsive during live capture.
- Avoid repeated full-table rebuilds for every packet when a batched model update is appropriate.
- Preserve global and per-stream TCP reassembly limits and independently cap capture history, protocol histories, wireless cardinalities, and handoff buffers. Byte budgets cover owned packet/payload data, not allocator overhead or every container node; count caps additionally bound metadata cardinality, so they are not an exact RSS ceiling.
- Expose lifetime totals separately from retained detail and mark exports/views incomplete when packet or protocol history has been evicted.

### Maintainability

- Core code must not depend on Qt.
- Keep CLI and GUI frontends separate.
- Follow strict compiler warnings: `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion`.
- Use RAII and explicit ownership.
- Prefer focused modules and tests over monolithic functions.

## 6. Known limitations / explicit non-goals for the current release

- Classic PCAP network fields are preserved, with low 16 bits used as LinkType and high bits retained as metadata; Ethernet and LinkTypes 105 (raw 802.11) and 127 (Radiotap) are decoded; PCAPNG is unsupported.
- `CapturedPacket` carries a PCAP link type or Linux hardware type as distinct alternatives, plus Linux `sll_protocol` separately. These identifiers are not interchangeable. Unsupported hardware types are retained but not decoded.
- Live capture is Linux-specific through `AF_PACKET`.
- Raw socket permission can still be denied in containers or restricted namespaces after a file capability is configured; the kernel's operation result is authoritative.
- Live capture uses a fixed 256 KiB receive buffer; larger packets are retained with their truncated captured bytes and original wire length. Session-end `PACKET_STATISTICS` is a read-and-reset socket snapshot, queried once after capture; it is not a NIC-wide loss counter and can be unavailable on unsupported kernels.
- The built-in no-libpcap filter parser does not implement arbitrary BPF, parentheses or OR expressions.
- IP fragment reassembly is not implemented; fragmented transport datagrams are skipped by application analysis.
- DNS over TCP, DNS over TLS and DNS over HTTPS are not decoded.
- HTTP/2 and HTTP/3 are not parsed.
- TLS decryption and certificate-chain parsing are absent; encrypted application data is not inspected.
- SNI is available only when visible in a plaintext ClientHello; Encrypted ClientHello is not decoded.
- Linux hardware-type routing is implemented for AF_PACKET metadata, but capture has not been verified on a physical monitor interface. Raw-802.11 PCAP FCS metadata and other Radiotap metadata remain **not implemented yet**. Wireless statistics include only successfully parsed frames and fields present in captured metadata.
- Wireless aggregate statistics are exposed through `AnalysisEngine` and the GUI Statistics tab. The CLI exports wireless fields per packet but does not provide a wireless aggregate report.
- Existing display filters describe IP/transport packets and can match wireless frames only after recognized LLC/SNAP IPv4/IPv6 decapsulation. Wireless MAC/BSSID/SSID filters are not implemented. The CLI warns and skips wireless packets when an Ethernet-compiled libpcap BPF filter is active.
- LLC/SNAP interpretation currently supports only RFC 1042 zero-OUI IPv4/IPv6. Encrypted data, bridge-tunnel SNAP and non-IP wireless payload analysis are not implemented.
- There is no automated full GUI workflow test target; the offscreen `statistics_widget_tests` target covers wireless Statistics widget population when Qt is available. Additional unregistered test sources are not part of the standard CTest run.
- Captures are summarized using finite default history limits. GUI packet detail is a rolling window; packet-level DNS navigation is unavailable after the referring packet is evicted. CLI retains at most 100,000 packet summaries by default (configurable with `--history-packets`); JSON declares whether that packet history is complete and CSV contains retained summaries only. TCP/DNS CLI histories are also bounded.

## 7. Wireless analysis status

**Status: Implemented for offline analysis and synthetic Linux routing — shared wireless decoding, packet details, AnalysisEngine/GUI wireless statistics, and per-packet CLI wireless exports are available. The CLI does not summarize wireless aggregates. Physical monitor capture validation remains planned.**

Wireless coverage and remaining work:

1. Preserve Ethernet and PCAP behavior without regression.
2. ~~Add bounded Radiotap header parsing, including present-bit/field alignment handling.~~ Implemented for version 0 headers and known standard field layouts; unknown field layouts are reported without guessing their size.
3. ~~Add IEEE 802.11 frame-control parsing and management/control/data classification.~~ Implemented for supported header classes and subtypes.
4. ~~Parse available metadata such as BSSID, transmitter/receiver addresses and SSID information elements.~~ Address roles and SSID parsing are implemented where defined by supported frame layouts. Interpret Radiotap frequency/channel and signal fields where present.
5. ~~Route raw wireless PCAP frames to the 802.11 decoder, and Radiotap PCAP frames through Radiotap first.~~ Implemented for classic PCAP LinkTypes 105 and 127 and Linux hardware types 801 and 803.
6. Monitor capture uses only an already configured interface. Physical driver validation remains pending; do not automatically change interface mode or channel.
7. ~~Add synthetic 802.11 parser tests and sample fixtures that do not require Wi-Fi hardware, root privileges or access points.~~ Implemented with handcrafted tests and a synthetic Radiotap PCAP fixture.
8. ~~Surface wireless fields in the GUI packet details without breaking Ethernet packet views.~~ Implemented for offline wireless PCAPs and routed live packets.
9. ~~Add deterministic shared wireless statistics and show frame subtype and per-BSSID observations in the GUI.~~ Implemented for successfully parsed frames and available metadata.
10. Add packet-linked wireless device role and management evidence, validated association response status, incomplete request and unmatched response states, and an evidence table in the GUI. Evidence is capture-scoped and does not establish a current association.

Detailed delivery phases are in `IMPLEMENTATION.md`.
