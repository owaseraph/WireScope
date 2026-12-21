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
- Explicit PCAP LinkType 105/127 and Linux ARPHRD 801/803 routing. Unprotected 802.11 data frames with RFC 1042 LLC/SNAP IPv4 or IPv6 payloads enter the existing network/transport analysis path.
- Interface enumeration and optional promiscuous mode.
- Ethernet II and stacked 802.1Q/802.1ad VLAN headers.
- IPv4 and IPv6 decoding, including supported IPv6 extension headers.
- TCP and UDP header decoding, IPv4/IPv6 endpoint formatting, TCP flags and parse-error reporting.
- Truncated-packet and malformed-header bounds checks.
- Configurable TCP idle timeout.
- Ctrl+C graceful shutdown for live capture.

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

## Prebuilt executable

A Linux x86-64 Release CLI executable is included at `dist/wirescope-linux-x86_64`. It uses the system glibc/libstdc++ runtime. Rebuilding on your own Arch Linux installation is recommended for the most reliable runtime compatibility. The Qt GUI is built locally when `qt6-base` is installed; it is not bundled as a prebuilt executable.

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

Four tiny generated captures are included in `fixtures/`:

- `dns-demo.pcap`: one DNS A query and response for `example.com`.
- `http-demo.pcap`: one HTTP GET request and a Content-Length response.
- `tls-clienthello-demo.pcap`: a TLS ClientHello containing SNI (`example.test`), ALPN (`h2`) and a TLS 1.3 supported-version offer.
- `wireless-radiotap-demo.pcap`: a Radiotap beacon with SSID, channel and signal metadata, followed by a truncated Radiotap record.

Regenerate them with:

```bash
python tools/generate_demo_pcaps.py
python tools/generate_demo_pcaps.py --wireless-only
```

The original local `tcp-test.pcap` and `ipv6-loopback.pcap` referenced in the development workflow were not present in the source bundle available for this packaging run, so they are not replaced with fabricated files. Place your original captures in the project directory to run the same manual checks:

```bash
./build/wirescope ./tcp-test.pcap
./build/wirescope ./ipv6-loopback.pcap
```

## Current limitations (not implemented)

- The offline reader preserves classic PCAP network fields; the low 16-bit LinkType selects decoding while upper metadata bits remain preserved. Ethernet, raw IEEE 802.11 (105), and Radiotap (127) PCAP types are decoded. Other types are retained and marked unsupported. PCAPNG remains unsupported.
- `CapturedPacket` carries a distinct PCAP link type or Linux hardware type, plus Linux `sll_protocol` separately. Linux live capture obtains both from `sockaddr_ll`; the namespaces are not interchangeable.
- Live capture is Linux-specific and uses `AF_PACKET` raw sockets. Startup diagnostics preserve the failing operation and errno, distinguish permission/interface/socket failures, and provide targeted remediation. Unsupported hardware types are reported and are never passed to the Ethernet decoder.
- Live AF_PACKET receive uses a 256 KiB buffer and preserves wire length separately if a larger packet is truncated. Timeout setup failures are reported, and RAII closes the socket on every exit.
- Offline Radiotap and raw IEEE 802.11 frames are routed through the shared decoder and shown in CLI/GUI packet details. Linux hardware types 801 (raw 802.11) and 803 (Radiotap) also route when reported by AF_PACKET. Available Radiotap channel frequency and signal strength are interpreted, and its FCS-present flag is honored. The GUI Statistics → Wireless view summarizes parsed frame type/subtypes and per-BSSID packet, SSID-byte, channel-frequency and available signal observations. Physical monitor-interface capture has not been verified; no interface mode or channel is changed. Other Radiotap values and raw-802.11 PCAP FCS metadata are not interpreted.
- Wireless aggregate statistics are available in the shared `AnalysisEngine` API and GUI only. CLI JSON/CSV currently exports wireless metadata per packet and does not provide aggregate wireless reports.
- For valid, unprotected 802.11 data frames, RFC 1042 LLC/SNAP IPv4 and IPv6 payloads use the existing network/transport analysis. Protected data and non-IP/unknown SNAP payloads remain wireless-only. Wireless data payloads are not decrypted, and bridge-tunnel SNAP OUI variants are not interpreted.
- The built-in reader rejects capture records larger than 64 MiB.
- The CLI's built-in no-libpcap filter grammar does not implement parentheses, `or`, CIDR networks, or arbitrary BPF primitives. IP/transport filters can match recognized LLC/SNAP IPv4/IPv6 wireless data; MAC, BSSID and SSID filters are not implemented. Ethernet-compiled libpcap BPF filters skip wireless packets with a warning. Live capture filtering is evaluated in user space.
- TCP stream reconstruction cannot recover bytes sent before capture began. It retains directional streams independently and does not combine application requests and responses into a single transaction.
- TCP reassembly buffers are bounded, but packet history and overall analysis state have no retention limit.
- IP fragment reassembly is absent; fragmented transport datagrams are skipped by application analysis. DNS over TCP, DNS over TLS, and DNS over HTTPS are not decoded.
- HTTP/2 and HTTP/3 are not parsed. TLS decryption and certificate-chain parsing are absent.
- TLS SNI is available only when visible in a plaintext ClientHello; Encrypted ClientHello is not decoded.
- There is no automated full GUI workflow test. The offscreen `statistics_widget_tests` target covers wireless Statistics widget population when Qt is available; interactive desktop behavior still needs the manual checklist. Some test source files are not registered with CMake and are not run by the standard CTest suite.

## Planned features

The next planned milestone is physical validation of the existing wireless route on an already configured monitor interface, followed by broader Radiotap metadata. WireScope will not automatically change interface mode or channel. See [`IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) for the phased roadmap.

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
