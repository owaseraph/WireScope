# WireScope

**WireScope** is a C++20 packet analyzer for offline Ethernet PCAP files and live Linux network interfaces. It decodes packet headers, tracks TCP connections, reconstructs directional TCP streams, and performs first-pass HTTP, DNS and TLS ClientHello analysis.

The CLI and core libraries build without mandatory third-party libraries. The optional desktop application uses Qt 6 Widgets. The GUI uses the shared `AnalysisEngine`; the CLI has its own processing context and orchestration while reusing the shared decoder, TCP, and protocol libraries. When libpcap development files are present, the CLI can compile full Berkeley Packet Filter (BPF) expressions. Without libpcap, its built-in filter parser supports a limited set of protocol, host, and port terms joined with `and`.

Live and offline capture reads in the GUI run in a worker thread. Captured packets are delivered to the GUI thread, where `AnalysisEngine` currently ingests, decodes, and analyzes them. High-rate or large captures can therefore put processing work on the GUI thread.

## Features

### Implemented features — Desktop GUI

- Optional Qt 6 Widgets desktop application (`wirescope-gui`).
- Open classic Ethernet and supported raw 802.11/Radiotap PCAP files or capture live traffic from a Linux interface.
- Start/stop controls, interface selection and optional promiscuous mode.
- Packet table with a display filter for protocol, address and port terms.
- Expandable Ethernet and wireless protocol details, VLAN, IPv4/IPv6, TCP and UDP trees, including individual TCP flags and IPv6 extension headers.
- Wireless packet details include supported 802.11 frame fields, address roles, visible SSID, and available Radiotap frequency/signal metadata.
- DNS questions and resource records embedded in the selected packet's protocol tree; HTTP headers and TLS ClientHello metadata are shown for matching TCP conversations.
- Hexadecimal and ASCII packet-byte viewer.
- Double-click a TCP connection to follow its directional streams; a packet context menu also offers **Follow TCP stream**. The viewer displays stream counters and separate ASCII/hex payload views.
- Double-click DNS, HTTP or TLS rows to inspect full message/handshake metadata.
- Statistics dashboard with packet/byte totals, capture duration, average packet and bit rates, protocol distribution, top TCP conversations and a 60-bucket traffic timeline.
- Background capture worker for PCAP reads and live packet reads. Packet ingestion, decoding, and analysis currently run on the GUI thread after delivery.
- CLI remains available as a separate executable and Qt is optional.


### Implemented features — Capture and packet decoding

- Classic PCAP offline capture (little-endian and big-endian, microsecond and nanosecond timestamps).
- Live Linux capture through `AF_PACKET` raw sockets.
- Explicit PCAP LinkType 105/127 and Linux ARPHRD 801/803 routing. Supported complete, unprotected, non-aggregated 802.11 data frames with RFC 1042 LLC/SNAP IPv4 or IPv6 payloads enter the existing network/transport analysis path.
- Conservative protected-body handling, Radiotap padding/FCS boundaries, and bounded plaintext unicast MSDU reassembly with separate original-frame and derived-result provenance.
- Interface enumeration and optional promiscuous mode.
- Ethernet II and stacked 802.1Q/802.1ad VLAN headers.
- IPv4 and IPv6 decoding, including supported IPv6 extension headers.
- TCP and UDP header decoding, IPv4/IPv6 endpoint formatting, TCP flags and parse-error reporting.
- Truncated-packet and malformed-header bounds checks.
- Configurable TCP idle timeout.
- Ctrl+C graceful shutdown for live capture.
- Interface-specific socket activation prevents pre-bind capture from other interfaces; unexpected receive-interface metadata stops capture before analysis.

### Implemented features — TCP analysis

- Bidirectional TCP connection tracking and canonical endpoint pairs.
- Handshake/control-flag counters, directional packet/byte counters and endpoint-state summaries.
- Idle connection expiration.
- Directional TCP stream reconstruction with first/last-seen timestamps, allowing the GUI to distinguish reused endpoint tuples when following a specific connection.
- Sequence-number wraparound-aware comparisons, out-of-order buffering, duplicate suppression and bounded memory.
- Default limits: 1 MiB pending data and 16 MiB retained stream data per direction.

### Implemented features — Application protocols

- **HTTP/1.x:** request and response start lines, headers, Content-Length framing, chunked transfer framing, pipelined messages, status codes and incomplete-message detection. Captured stream bytes can also be examined in the GUI's ASCII/hex stream viewer.
- **DNS/mDNS over UDP:** query/response metadata, compressed-name decoding, response codes, and common A, AAAA, CNAME, NS, PTR, MX and TXT records.
- **TLS ClientHello metadata:** legacy version, supported versions, SNI, ALPN and offered cipher-suite identifiers/names.

WireScope does not decrypt TLS traffic. HTTP body framing and byte counts are reported by the parser; the Follow TCP Stream viewer can inspect captured application payload bytes, including any unencrypted HTTP body bytes. Each directional stream view renders up to the first 2 MiB. DNS over TCP, DoT and DoH are not decoded. IP fragment reassembly is not implemented, so fragmented transport datagrams are skipped by application analysis.

### Implemented features — Reporting

- Console summaries for packets, TCP connections, reassembled streams, DNS messages, HTTP messages and TLS ClientHello metadata.
- JSON export with packet, connection, stream, DNS and application-analysis sections.
- CSV export with packet-level metadata.
- CLI JSON and CSV packet rows include structured wireless encapsulation, parse state, frame type/subtype, address roles, SSID bytes, and available Radiotap frequency/signal fields.

## Requirements

- CMake 3.20 or newer.
- Qt 6 Widgets development package for the desktop GUI (optional).
- A C++20 compiler (GCC 11+, Clang 14+, or a recent MSVC).
- Linux for live capture. Offline classic PCAP analysis is portable.
- Optional: libpcap development package to enable full BPF syntax.

### Arch Linux

```bash
sudo pacman -S --needed base-devel cmake libpcap qt6-base
```

When live capture starts, WireScope checks the actual AF_PACKET socket and interface operations and reports whether the kernel denied permission, the interface is unavailable/down, AF_PACKET is unsupported, or socket setup/receive failed. Offline PCAP analysis does not need raw-socket privileges.

Live capture requires `CAP_NET_RAW` in the environment running WireScope. For a trusted executable, an administrator can grant the targeted capability:

```bash
sudo setcap cap_net_raw+ep ./build/wirescope
```

Use the exact executable path reported by WireScope; for the GUI, use the `wirescope-gui` executable instead. Rebuilding or replacing the executable removes its file capability, so apply it again when needed. Containers and security policies may still block raw sockets. WireScope only explains the required change; it never runs `sudo`, changes capabilities, or starts itself as root.

Capture-worker exceptions are reported as fatal session errors rather than escaping the Qt worker thread. Pending packets can finish draining and another session can be started. If window close has already been requested, late capture errors do not require dismissing a modal dialog. Error reporting under exhausted memory remains best effort.

## Prebuilt executable

Source checkouts do not include prebuilt executables. A local workspace may retain an older `dist/wirescope-linux-x86_64`, but its presence does not establish that it matches current source. Build the CLI and optional Qt GUI locally for the most reliable runtime compatibility.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

When Qt 6 is installed, CMake also builds the GUI:

```bash
./build/wirescope-gui
```

If Qt 6 is not installed, the GUI target is skipped and the CLI still builds.

Run tests:

```bash
ctest --test-dir build --output-on-failure
```

A sanitizer build is available:

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DWIRESCOPE_ENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

## Usage

Offline PCAP:

```bash
./build/wirescope capture.pcap
```

Filtered capture:

```bash
./build/wirescope --filter "tcp and port 8080" capture.pcap
./build/wirescope --filter "udp port 53" capture.pcap
./build/wirescope --filter "ip6" capture.pcap
```

When libpcap is detected at configure time, these expressions use libpcap's BPF compiler and full BPF syntax is available. Without libpcap, supported built-in terms are `tcp`, `udp`, `ip`, `ip6`, `icmp6`, `port N`, `src port N`, `dst port N`, and `host IP`, joined with `and`.

List interfaces and start live capture:

```bash
./build/wirescope --list-interfaces
./build/wirescope --interface lo
./build/wirescope --interface enp3s0 --promiscuous --filter "tcp port 443"
```

Set TCP idle timeout:

```bash
./build/wirescope --idle-timeout 30s capture.pcap
```

Export reports:

```bash
./build/wirescope capture.pcap --export-json report.json --export-csv packets.csv
```

Use `--quiet` to suppress per-packet console lines while retaining final analysis.

## Demo captures

Seven tiny synthetic captures are included in `fixtures/`:

- `dns-demo.pcap`: one DNS A query and response for `example.com`.
- `http-demo.pcap`: one HTTP GET request and a Content-Length response.
- `tls-clienthello-demo.pcap`: a TLS ClientHello containing SNI (`example.test`), ALPN (`h2`) and a TLS 1.3 supported-version offer.
- `wireless-radiotap-demo.pcap`: a Radiotap beacon with channel/signal metadata and unknown FCS boundaries, followed by a truncated Radiotap record.
- `wireless-raw-80211-demo.pcap`: raw wireless management/data frames and malformed payloads with unknown FCS metadata; ambiguous body/application fields are withheld.
- `wireless-relationships-demo.pcap`: synthetic management exchanges with unknown FCS metadata; transaction evidence requires unambiguous boundaries.
- `wireless-integrity-demo.pcap`: opaque protected bodies, padded QoS data, partial/bad FCS metadata, reordered fragments and an incomplete MSDU. Generate only this fixture with `python tools/generate_wireless_integrity_fixture.py --force`.

Regenerate the standard Ethernet demos/relationship fixture, or the separate wireless routing fixtures, with:

```bash
python tools/generate_demo_pcaps.py
python tools/generate_demo_pcaps.py --wireless-only
python tools/generate_demo_pcaps.py --wireless-raw-only
```

The original local `tcp-test.pcap` and `ipv6-loopback.pcap` referenced in the development workflow were not present in the source bundle available for this packaging run, so they are not replaced with fabricated files. Place your original captures in the project directory to run the same manual checks:

```bash
./build/wirescope ./tcp-test.pcap
./build/wirescope ./ipv6-loopback.pcap
```

## Capture validation

CTest's Linux capture tests use syscall doubles, not real packet sockets. The optional Qt Test lifecycle suite uses an injected capture service; it covers errors, exception recovery/restart and close during failure with a queued backlog, but does not establish desktop responsiveness under real traffic.

For an explicitly authorized, already configured interface, run the exact capability-enabled executable in a bounded, non-promiscuous session, then repeat:

```bash
timeout --signal=INT --kill-after=3s 10s \
  ./build/wirescope --interface wlo1 --no-promiscuous --quiet --history-packets 128
```

Substitute an interface present on your machine. `timeout` normally returns 124 when its deadline triggers; require WireScope's final summary to confirm orderly stopping. Forced termination is not a cleanup pass. If permission is denied, stop and follow the diagnostic through your administrator; do not assume a different build has the same authorization. Preserve known capability-enabled binaries when building separate validation configurations.

Record these domains separately: final AF_PACKET socket packets/drops, application queue drops (GUI only), analyzed packets, retained packet detail and history evictions. Linux socket packet counts include socket drops; unread packets at stop and userspace filtering/cancellation can also prevent reconciliation with analyzed counts. Zero socket drops does not establish zero NIC/driver loss. Validate GUI selection, live rows, details, tabs, Stop/restart and active close separately; CLI success is not GUI validation. No personal capture needs to be saved.

## Wireless interpretation and evidence integrity

Captured bytes, lengths, timestamps and original packet IDs never change during interpretation. Header parsing and body interpretation have separate statuses. CLI JSON/CSV and GUI details report the shared core's status/reason, Protected bit, sequence/fragment identifiers, QoS TID, capture-body boundaries and FCS provenance. A valid header is not proof of a readable body or an authenticated sender.

- **Protected bodies:** no management SSID/status/reason/authentication fields or data LLC payloads are read from protected bodies. Visible addresses and flags remain inspectable. Fragmented management bodies, unsupported Action/extension bodies, A-MSDU, possible mesh and +HTC payloads are not guessed. Malformed IEs discard all body-derived fields. A clear Protected bit does not establish authentication or absence of group-management integrity protection; WireScope does not verify MMIE/MICs.
- **Padding:** Radiotap field alignment is relative to its own header. DATAPAD (`0x20`) separately aligns the MAC payload to a four-byte boundary relative to the MAC frame. Padding is excluded from payload interpretation, not removed from the capture.
- **FCS:** Flags `0x10` declare a trailing four-byte FCS; `0x40` reports a failed check. Presence, captured trailer-byte count, metadata source and validation state are separate. Known partial trailers are excluded using captured/original lengths; missing body bytes remain incomplete. Explicit PCAP global FCS lengths (P bit, length in 16-bit words) are supported for zero/four-byte trailers; conflicting Radiotap/global declarations suppress body analysis. Absent Flags/global metadata means **unknown**, never an assumed four-byte trailer. No CRC is calculated: `not_checked`, `unavailable` and `reported_bad` never mean verified good. Known bad-FCS records remain inspectable but do not contribute wireless aggregates, relationship conclusions, IP analysis or reassembly.
- **Repeated/unknown metadata:** every repeated Radiotap Flags field contributes adverse indications; contradictory FCS/DATAPAD declarations suppress body analysis. With unknown FCS presence, management fields must agree under both possible boundaries, and a complete declared IP datagram must precede the possible final four bytes before network/application analysis. Safe common headers can still contribute frame/address observations. This can intentionally withhold body fields from older fixtures; it never rewrites their metadata or invents FCS presence.

### Bounded fragment reassembly

The shared reassembler accepts only captured-complete, unprotected **unicast three-address Data/QoS Data** MSDUs with a known absent/present FCS boundary. Lookup identity uses transmitter, receiver, 12-bit sequence and optional QoS TID (non-QoS differs from TID zero); address 3, subtype and DS flags must also agree. Every fragment from zero through one consistent terminal is required. Reordering is supported. Only byte-identical duplicates marked Retry are suppressed; conflicting bytes/end markers, non-Retry sequence reuse, or unsafe same-identity fragments quarantine that identity rather than select one interpretation.

Reconstruction is an inference from observed plaintext headers, not authenticated generation membership: missing traffic, sequence reuse or spoofed headers can remain indistinguishable within the bounded observation window.

Defaults: **128 identities** including completed/quarantined identities, **1,024 buffered fragments**, **1 MiB buffered body bytes**, **2,304 bytes per MSDU**, and **16 fragment slots**. Lifetime is fixed from first observation at **1 second of capture timestamp progress or 4,096 original packet IDs**, whichever expires first; retries do not extend it. Backward capture timestamps cannot splice into an active chain; timer-driven expiry does not count as a captured-timestamp regression. When identity admission fails, a constant-size recovery guard blocks new identities until a quiet lifetime/packet-age window passes; sustained rejected traffic can delay recovery indefinitely, while tracked identities remain usable. End-of-capture and expired pending chains become explicit incomplete results. Retained results are separately limited to **256 records / 1 MiB estimated owned data**. These are logical budgets plus count caps, not an exact RSS ceiling.

Derived MSDUs are inspectable separately in JSON `wireless_reassembly` and GUI Statistics → Wireless → Derived MSDUs; original packet details link by reassembly ID. Results list contributing original IDs/fragment numbers, missing fragments and independent LLC/IP/transport decoding. Incoming invalidation events retain their trigger packet/fragment IDs separately from accepted contributors, even after original history eviction. Original packet CSV remains original-only, with reassembly annotations. Raw history eviction does not invalidate owned fragment bytes. Result history eviction is counted; a late conflict can invalidate an earlier derived result. Completion counters count completion events, not guaranteed-valid retained results.

**Deliberate limits:** no wireless decryption, CRC validation, management-fragment reassembly, four-address/mesh/HT/aggregate reassembly, unknown-FCS concatenation, or association inference. Derived payloads are **not fed into TCP/DNS/HTTP/TLS state** in this milestone: no original fragment contains those complete bytes, and connection-byte/duplicate accounting needs a separate design. Derived units do not inflate capture, wire-byte or wireless frame counters. CLI filtering still occurs before reassembly; filtered-out fragments cannot contribute, and Ethernet-compiled BPF continues to skip wireless records. One reassembler belongs to one capture context; restart clears it.

Protocol references: [IEEE 802.11-2012](https://ieeexplore.ieee.org/document/6178212) frame-control/sequence/QoS fields and fragmentation procedures; [Radiotap Flags](https://www.radiotap.org/fields/Flags.html) and [alignment](https://www.radiotap.org/#alignment-in-radiotap); [PCAP global FCS metadata](https://www.tcpdump.org/manpages/pcap-savefile.5.html). Presence/structural interpretation must not be confused with integrity authentication.

### Offline integrity checks

The normal CTest suite includes handcrafted parser/reassembly/engine cases, optional Python CLI JSON/CSV regressions, and optional offscreen Qt lifecycle tests. Tests include late conflicting retries, bounded admission recovery, queued timestamps, repeated Radiotap namespaces, possible-trailer management/DNS/TCP bytes, history eviction and selected-detail refresh. Original unknown-metadata fixtures remain negative cases; explicitly labeled test-only known-absence replays provide positive body-analysis coverage. The new integrity fixture declares its per-record boundaries explicitly.

An optional synthetic processing-cost benchmark has no live-capture or timing-pass claim:

```bash
cmake -S . -B build-benchmark -DCMAKE_BUILD_TYPE=Release -DWIRESCOPE_BUILD_GUI=OFF -DWIRESCOPE_BUILD_BENCHMARKS=ON
cmake --build build-benchmark --target wireless_integrity_benchmark -j3
./build-benchmark/wireless_integrity_benchmark fixtures/wireless-integrity-demo.pcap
```

Compare identical sources, corpus and compiler flags against a baseline; interpretation changes can legitimately change checksums. This measures added processing cost, not physical throughput or loaded-GUI responsiveness.

## Current limitations

- The offline reader preserves classic PCAP network fields; the low 16-bit LinkType selects decoding while upper metadata bits remain preserved. Ethernet, raw IEEE 802.11 (105), and Radiotap (127) PCAP types are decoded. Other types are retained and marked unsupported. PCAPNG remains unsupported.
- `CapturedPacket` carries a distinct PCAP link type or Linux hardware type, plus Linux `sll_protocol` separately. Linux live capture obtains both from `sockaddr_ll`; the namespaces are not interchangeable.
- Live capture is Linux-specific and uses `AF_PACKET` raw sockets. Startup diagnostics preserve the failing operation and errno, distinguish permission/interface/socket failures, and provide targeted remediation. Unsupported hardware types are reported and are never passed to the Ethernet decoder.
- Live AF_PACKET receive uses a 256 KiB buffer and preserves wire length separately if a larger packet is truncated. Timeout setup failures are reported, and RAII closes the socket on every exit.
- Live timestamps currently record userspace dequeue time, not kernel arrival time. Captured and wire lengths describe AF_PACKET-delivered data; network offloads can differ from physical-wire frames.
- Physical monitor-interface capture has not been verified; no interface mode or channel is changed. Wireless statistics count eligible parsed original frames, not derived MSDUs. Per-BSSID signal combines different transmitters and is not specifically AP signal strength; SSID bytes are observations, not verified identities. Broader Radiotap fields remain uninterpreted.
- Wireless aggregate statistics are available in the shared `AnalysisEngine` API and GUI only. CLI JSON/CSV currently exports wireless metadata per packet and does not provide aggregate wireless reports.
- For supported complete, unprotected and non-aggregated 802.11 data, RFC 1042 LLC/SNAP IPv4/IPv6 uses existing network/transport analysis. Protected, fragmented or unsupported bodies remain outside the original-frame IP/application path; bridge-tunnel SNAP is not interpreted. Completed plaintext MSDUs have separate derived network decoding as described above.
- The built-in reader rejects capture records larger than 64 MiB.
- The CLI's built-in no-libpcap filter grammar does not implement parentheses, `or`, CIDR networks, or arbitrary BPF primitives. IP/transport filters can match recognized LLC/SNAP IPv4/IPv6 wireless data; MAC, BSSID and SSID filters are not implemented. Ethernet-compiled libpcap BPF filters skip wireless packets with a warning. Live capture filtering is evaluated in user space.
- TCP stream reconstruction cannot recover bytes sent before capture began. It retains directional streams independently and does not combine application requests and responses into a single transaction.
- GUI packet history is bounded to 100,000 records or 128 MiB of captured bytes, with lifetime totals independent of history eviction. The CLI retains up to 100,000 packet summaries by default (`--history-packets N`). DNS/TCP/wireless histories have separate limits. The GUI handoff is bounded to 1,024 packets / 16 MiB; live overflow drops newest packets, while offline reads wait for room (an individually oversized record is rejected). Logical data budgets are not process RSS ceilings.
- IP fragment reassembly is absent; fragmented transport datagrams are skipped by application analysis. DNS over TCP, DNS over TLS, and DNS over HTTPS are not decoded.
- HTTP/2 and HTTP/3 are not parsed. TLS decryption and certificate-chain parsing are absent.
- TLS SNI is available only when visible in a plaintext ClientHello; Encrypted ClientHello is not decoded.
- Optional offscreen Statistics, packet-model/queue and Qt Test capture-lifecycle targets cover selected GUI behavior. They do not replace real desktop testing. Some legacy test sources are not registered with CMake and are not run by CTest.

## Planned features

The next validation priority is an explicitly owner-authorized fresh-build capture check, then monitor-interface validation when an already configured interface is available. No capabilities, modes or channels are changed automatically. Loaded-GUI latency/queue observability and kernel arrival timestamps remain engineering priorities before broader management/protocol features. Derived-MSDU application analysis needs explicit provenance and accounting design; no complete-fragmentation or sustained-throughput claim is made.

## Project layout

```text
WireScope/
├── CMakeLists.txt
├── README.md
├── include/wirescope/
│   ├── analysis_engine.hpp
│   ├── common.hpp
│   ├── decoder.hpp
│   ├── dns_parser.hpp
│   ├── http_parser.hpp
│   ├── ieee80211_parser.hpp
│   ├── link_type.hpp
│   ├── pcap_io.hpp
│   ├── radiotap_parser.hpp
│   ├── tcp_reassembler.hpp
│   ├── tcp_tracker.hpp
│   └── tls_parser.hpp
├── gui/
│   ├── main.cpp
│   ├── main_window.cpp/.hpp
│   ├── capture_worker.cpp/.hpp
│   ├── packet_table_model.cpp/.hpp
│   ├── tcp_stream_dialog.cpp/.hpp
│   └── statistics_widget.cpp/.hpp
│   ├── tcp_stream_dialog.cpp/.hpp
│   └── statistics_widget.cpp/.hpp
├── src/
│   ├── analysis_engine.cpp
│   ├── decoder.cpp
│   ├── ieee80211_parser.cpp
│   ├── radiotap_parser.cpp
│   ├── dns_parser.cpp
│   ├── http_parser.cpp
│   ├── main.cpp
│   ├── pcap_io.cpp
│   ├── tcp_reassembler.cpp
│   ├── tcp_tracker.cpp
│   └── tls_parser.cpp
├── tests/
├── tools/generate_demo_pcaps.py
└── fixtures/
```

## License

WireScope is licensed under the MIT License. See [LICENSE](LICENSE) for details.
