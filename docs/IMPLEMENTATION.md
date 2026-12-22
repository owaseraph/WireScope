# Implementation Plan — WireScope

This is the project roadmap and working sequence. Update status as work is merged. Do not mark a phase complete merely because code has been drafted; require build/test evidence.

## Current baseline

The current baseline contains the C++20 CLI, optional Qt 6 Widgets GUI, Ethernet PCAP/live capture, TCP tracking/reassembly, HTTP/1.x, DNS/mDNS over UDP, TLS ClientHello metadata, stream inspection and statistics. The GUI uses `AnalysisEngine`; the CLI has its own processing context and orchestration while reusing the shared decoder, TCP, and protocol libraries. GUI capture reads run in a worker thread, but packet ingestion, decoding, and analysis currently run on the GUI thread.

Check the current GitHub head before starting a task; branch and commit names in older notes can become stale.

## Engineering rules for every phase

- Start from an up-to-date `develop` branch and use one feature branch per cohesive feature.
- Inspect working-tree status before switching branches. Preserve any local work.
- Review current code and tests before designing interfaces.
- Keep the core independent of Qt.
- Prefer small, testable modules with clear value types and explicit ownership.
- Add parser tests using handcrafted bytes; avoid requiring privileged network access.
- Keep CLI functionality working when Qt is unavailable.
- Update `TECHNICAL-REQUIREMENTS.md`, `APP-FLOW.md` and `TESTING-GUIDE.md` if behavior or user journeys change.
- Run targeted checks after each meaningful change and the full suite before completing a milestone.

## Phase 1 — Wi-Fi capture and datalink-aware architecture

**Status: In progress — offline PCAP routing, shared representation, CLI/GUI details, explicit Linux ARPHRD 801/803 routing, structured live-capture diagnostics and wireless statistics implemented; physical monitor-interface verification and broader metadata remain**
**Suggested branch:** `feat/wifi-monitor-mode`

### Goal

Add wireless packet capture from a monitor-mode interface without breaking existing Ethernet capture or decoding.

### Work sequence

1. ~~Introduce explicit datalink metadata at capture and packet boundaries.~~ Implemented with distinct PCAP link type, Linux hardware type, and Linux packet protocol metadata; do not infer link type from frame bytes.
2. ~~Keep decoder dispatch explicit.~~ Ethernet uses the Ethernet decoder; PCAP LinkTypes 105 and 127 use raw 802.11 and Radiotap-aware routes respectively; Linux hardware types 801 and 803 select raw 802.11 and Radiotap respectively. Other types remain unsupported.
3. ~~Implement Radiotap parsing as a dedicated core parser, including variable present bitmaps, field alignment, bounds checks, and safe handling of unknown fields. Test it independently.~~ Implemented and tested for version 0 headers and known standard field layouts; unknown layouts are reported as unsupported.
4. ~~Add focused IEEE 802.11 decoding: frame control and type/subtype, address roles for covered frame types, and management information elements such as SSID. Represent unavailable or ambiguous fields explicitly.~~ Implemented as an independent core parser with management/control/data classification, checked header lengths, defined address roles and SSID information-element parsing for supported management subtypes.
5. ~~Integrate parsed Radiotap metadata and IEEE 802.11 decoding through shared core APIs.~~ Offline PCAP types 105 and 127 and Linux hardware types 801 and 803 are represented in the shared packet summary; channel frequency and signal strength are read when present. Physical monitor-interface validation and broader Radiotap interpretation remain planned.
6. ~~Route Linux hardware types 801 (raw 802.11) and 803 (Radiotap) from AF_PACKET into the shared wireless decoder without changing interface configuration.~~ Implemented with syscall-wrapper coverage; validate on a physically configured monitor interface before claiming hardware support. Improve processing performance: live capture ingestion still runs on the GUI thread after queued packet delivery.
7. ~~Add deterministic synthetic parser and routing tests that need no hardware or privileges, followed by fixture-based regression checks and CLI/Qt-enabled build verification.~~ Implemented for offline PCAP and Linux hardware routes with a synthetic Radiotap beacon fixture, syscall-wrapper capture routing coverage, and Ethernet regression coverage.
8. ~~Detect live-capture readiness and report useful failures through shared diagnostics.~~ Implemented using the actual AF_PACKET creation, interface-state, bind, configuration and receive operations. CLI and GUI use the shared diagnostic model/formatter; raw socket permission failures explain CAP_NET_RAW and display an executable-specific remediation command. No automatic capability or interface changes occur.
9. Update documentation only to describe behavior implemented and verified. Keep implemented features, current limitations, and planned work clearly separated.

### Offline wireless integration milestone

**Architectural decision:** dispatch only from explicit classic PCAP LinkType metadata. LinkType 105 enters the raw 802.11 parser; LinkType 127 enters Radiotap first and uses its validated payload offset for 802.11. Both results live in an optional wireless value on the shared `PacketSummary`, while the original `CapturedPacket` bytes, timestamp, lengths and full link metadata remain intact. Linux hardware types are not inferred from PCAP values and remain outside this offline milestone.

The Radiotap integration interprets only channel frequency, dBm signal and the FCS-present flag. Unknown Radiotap layouts stop composition with an explicit error. FCS bytes are trimmed only when the full packet was captured; the raw LinkType 105 PCAP FCS metadata is not interpreted. CLI and GUI presentation consume the shared result and contain no packet parsers.

**Acceptance criteria:** valid synthetic LinkTypes 105 and 127 produce the expected frame metadata; malformed/truncated Radiotap and 802.11 data stay retained with clear errors and original capture lengths; Ethernet routing remains unchanged and wireless bytes never enter the Ethernet decoder; CLI and GUI display the shared wireless summary without claiming live wireless capture.

### Acceptance criteria

- Existing Ethernet packet decoding and all current PCAP fixtures remain unchanged.
- Radiotap is never passed to `decode_ethernet`.
- Unknown/unsupported datalink types fail with a clear message instead of being mis-decoded.
- Truncated or malformed Radiotap/802.11 frames do not crash the application.
- Management, control and data frames are classified correctly for the covered frame types.
- BSSID and transmitter/receiver addresses are selected according to frame type, with ambiguous/unknown values represented honestly.
- SSID, frequency/channel and signal strength are shown only when present and valid.
- Capture initially uses an already configured monitor interface. WireScope does not automatically change interface mode or channel.
- GUI and CLI continue to build; all existing tests pass plus new wireless tests.

### Risks to resolve before coding

- Linux monitor interfaces may deliver different link types depending on driver and interface configuration.
- Radiotap fields have alignment rules and a variable present bitmap; do not assume a fixed header size.
- Some drivers omit metadata or expose channel/frequency information differently.
- Wireless frame address semantics vary by To DS / From DS and frame subtype.
- Monitor mode generally requires a separate interface/configuration and can disrupt connectivity if users alter their active interface.

## Phase 2 — Wireless GUI workflows

**Status: Partially implemented for offline and routed live packets; shared wireless statistics are implemented. Physical capture validation remains planned.**

- Clearly distinguish Ethernet and Wi-Fi capture sources.
- Show frame type/subtype, BSSID, transmitter, receiver, SSID, channel frequency and signal strength for supported offline PCAP types.
- ~~Add wireless protocol distribution and top observed BSSID statistics.~~ Shared frame type/subtype and per-BSSID packet, SSID, channel-frequency and signal summaries are available in the GUI Statistics tab.
- Provide a concise warning when a frame type is unsupported or metadata is unavailable.
- Keep wireless-specific columns optional/configurable so Ethernet views remain readable.

### Wireless data-to-analysis and reporting milestone

**Status: Implemented — valid unprotected data frames with RFC 1042 LLC/SNAP IPv4/IPv6 enter the existing network and transport analysis. CLI JSON/CSV retain structured wireless fields; live routing and statistics are covered synthetically. Physical monitor-interface behavior remains unverified.**

- Preserve explicit PCAP and Linux hardware namespaces and retain original captured bytes and metadata.
- Decode SNAP IPv4/IPv6 only after validating the complete 802.11 data header and SNAP header. Protected and unknown/non-IP payloads remain wireless-only.
- Reuse existing IP, TCP, UDP, DNS, HTTP and TLS analysis after the validated inner offset; do not add wireless-specific copies of those parsers.
- Export wireless encapsulation, parser status, frame type/subtype, receiver/transmitter/BSSID, SSID bytes and available frequency/signal as structured CLI fields.
- Verify raw LinkType 105 PCAP reading through AnalysisEngine, malformed payload retention, wireless DNS analysis, live syscall-double metadata ingestion and Ethernet regressions.
- Keep FCS interpretation for raw LinkType 105, broader Radiotap metadata, decryption, MAC/BSSID/SSID filters and hardware validation as separate work.

### Wireless statistics milestone

**Status: Implemented — deterministic `AnalysisEngine` aggregates are displayed in the GUI Statistics → Wireless tab; shared analysis tests cover raw and Radiotap fixtures. Physical monitor-interface validation remains pending.**

- Count successfully parsed wireless frames by 802.11 type/subtype.
- Group frames by defined, non-group BSSID and report packet counts, distinct observed SSID bytes, channel-frequency observations, and signal sample count/minimum/mean/maximum where available. Wildcard/multicast address observations remain in frame distribution only; PS-Poll and CF-End BSSID roles are explicit.
- Preserve unknown signal and channel metadata as unavailable, and show raw SSID bytes as hexadecimal in the GUI.
- Limit the GUI BSSID list to the 20 busiest entries while retaining complete aggregates in the shared API.
- Cache the shared aggregate and increment it during ingestion after first use, avoiding a full capture rescan on each GUI refresh. Aggregate storage follows retained packet history; capture retention remains unbounded pending the hardening milestone.
- Scope: shared API and GUI only. CLI wireless JSON/CSV remains per-packet metadata, not an aggregate report.

### Next wireless milestone decision

Prioritize **wireless device and management relationships** over adding a CLI duplicate of aggregate reporting: the shared model already supports GUI statistics and future frontends. Extend role evidence carefully from supported management and data frames (AP/BSSID versus station/transmitter/receiver), surface association/probe/authentication observations with explicit confidence and incomplete states, and add deterministic capture-level relationships. Avoid presenting a complete station association or authentication state when packets are missing. Physical monitor-interface validation remains an owner/hardware check and broader Radiotap support can be selected from real driver captures.

**Implementation status:** Core packet-linked observations and device/pair summaries are implemented on the current feature branch, including validated association status, probe requests/responses, data direction and teardown evidence. The GUI has a capped evidence table. This phase remains in progress until full Debug/ASan CTest, CLI regression, GUI checks and review are complete. Evidence summaries are capture-scoped; they do not claim uninterrupted or present association.

## Phase 3 — Product hardening

**Status: In progress — automated GUI capture lifecycle coverage and source-review-informed hidden-view refresh reduction are implemented on this feature branch; Debug/ASan verification and independent review passed. Physical capture and merge verification remain.**

- **Capture history, memory management and long-running reliability: implemented and verified on `develop`.** `AnalysisEngine` uses 100,000 packet / 128 MiB captured-byte rolling history by default with lifetime counters independent from retention; DNS, TCP and wireless state have separate cardinality/history budgets. The CLI defaults to 100,000 packet summaries and exposes `--history-packets`; exports identify retained scope. GUI packets use a bounded 1,024-packet / 16 MiB handoff, backpressure offline file reads, reject newest live overflow and batch model updates/removals. Core and Qt tests exercise sustained input, queue bounds, offline worker delivery and model notifications.
- **Live-capture loss accounting: implemented and verified on this feature branch.** Each AF_PACKET socket now returns its session-end `PACKET_STATISTICS` snapshot (`tp_packets`/`tp_drops`) when available, separate from app queue drops, analyzed packets and detail eviction. Syscall-wrapper tests validate successful/unavailable snapshots, reset semantics and binding metadata. This environment denied raw sockets, so real-kernel counter values and physical wireless capture remain unverified.
- **Automated GUI capture lifecycle and responsiveness:** a GUI-only injectable capture service feeds the real worker and bounded queue. An optional Qt Test target exercises mixed offline fixtures, ordering, repeated sessions, categorized diagnostics, active stop, socket/application loss presentation, deferred close and GUI event-loop progress. Hidden TCP/DNS/application/Statistics views are no longer reconstructed on each refresh; they update when selected. This does not replace physical capture checks.
- Add further GUI tests for selection details, stream dialogs and worker shutdown where practical.
- Improve PCAPNG support and multi-datalink capture only after the datalink abstraction is stable.
- Improve filter grammar while preserving clear, testable semantics.
- Add packaging/install targets and application metadata for Linux desktop distribution.

### Capture-boundary reliability milestone

**Status: Implemented — Debug build succeeded and all ten Linux CTest targets passed after wireless parser registration.**

- Preserve raw PCAP network-field metadata while routing by the base 16-bit LinkType.
- Preserve true AF_PACKET wire length when the fixed receive buffer truncates captured bytes.
- Make live socket cleanup and timeout setup reliable, with deterministic syscall-wrapped tests that require no packet socket privileges.

### Live-capture permission and socket diagnostics milestone

**Status: Implemented — structured capture diagnostics use actual Linux operation results and are shared by the CLI and GUI.**

- The one capture setup path is also the live-capture preflight; no redundant permission-only socket probe is made.
- Retain errno and distinguish raw-socket permission denial, unsupported AF_PACKET, invalid/unavailable/down interfaces, unsupported hardware type, bind/configuration/receive failure, and unexpected socket termination.
- Show an executable-specific `sudo setcap cap_net_raw+ep` command only after the kernel denies raw socket creation. Never execute it or start WireScope elevated; executable replacement may remove the capability.
- Preserve unsupported hardware packets and report them as nonfatal unsupported-link diagnostics.
- Verify failures with deterministic syscall wrappers and keep offline PCAP analysis independent of raw-socket permission.

## Phase 4 — Further protocol coverage

**Status: Backlog.**

Candidates, in priority order after wireless foundation:

1. DNS over TCP with correct two-byte message-length framing and stream reassembly.
2. Better HTTP request/response correlation (including HEAD and informational response handling).
3. TLS handshake/certificate metadata where visible without decryption.
4. Additional protocol dissectors selected based on actual user needs and testable captures.

Do not add protocol names to the feature list until the parser and integration exist.

## Working agreement for agents

At the start of a milestone, report the files/interfaces inspected, the design risks and a concise task plan. Then implement the coherent milestone; do not stop after producing only a plan. Before finishing, report changed files, commands run, test results, platform/hardware checks not run, known limitations and any follow-up needed.
