# Application Flow — WireScope

## 1. Application entry points

WireScope has two frontends over shared C++ packet-analysis components:

- **Desktop GUI:** interactive packet inspection and live capture.
- **CLI:** command-line offline/live analysis and report export.

The GUI uses `AnalysisEngine`. The CLI has its own processing context and orchestration, but reuses the shared decoder, TCP, and protocol libraries. Protocol parsing remains in shared core libraries rather than being reimplemented in either frontend.

## 2. Desktop GUI user journey

```text
Launch WireScope
       |
       v
Main window
       |
       +-----------------------------+
       |                             |
       v                             v
Open capture file              Select interface
       |                             |
       v                             v
Read PCAP packets              Start live capture
       |                             |
       +-------------+---------------+
                     |
                     v
             Shared AnalysisEngine (GUI)
                     |
                     v
                Packet table
                     |
          +----------+-----------+
          |          |           |
          v          v           v
    Select row   Apply filter  Statistics
          |
          v
   Packet inspection
          |
    +-----+----------------------+
    |             |              |
    v             v              v
Protocol tree   Hex/ASCII    Application metadata
                              |
                 +------------+-----------+
                 |            |           |
                 v            v           v
              TCP stream    DNS details  HTTP/TLS details
                 |
                 v
         Directional ASCII/hex views
```

## 3. Main window

### Capture controls

- Open classic PCAP through a file dialog. Ethernet frames are decoded using the base LinkType, while raw link metadata remains preserved; unsupported link types remain visible with an explicit decode message.
- Select a listed Linux network interface.
- Toggle promiscuous capture where supported.
- Start and stop live capture.
- On start, use the actual AF_PACKET socket setup as the preflight; do not make a separate permission probe. Display structured permission, interface, link-layer, socket-setup and receive diagnostics with errno and actionable remediation where available.
- For raw-socket permission denial, explain the `CAP_NET_RAW` requirement and show `sudo setcap cap_net_raw+ep` with the exact running executable path. Explain that rebuilding may remove the file capability and that container/security policy can still block capture. Never run the command or elevate the application automatically.
- Keep offline PCAP opening available when live capture permission is unavailable.
- Capture reads run in a worker thread and place packets in a bounded 1,024-packet / 16 MiB handoff. The GUI drains batches of at most 256 packets every 10 ms. Offline reads wait for queue room; live capture drops newest packets on queue overflow and reports those application drops separately. At live-session end, WireScope reports the AF_PACKET socket's `PACKET_STATISTICS` packet/drop snapshot when available; it is not interface-wide loss. Decoding and analysis still run on the GUI thread.
- If the window is closed during active capture, it requests stop and defers destruction until the worker finishes; the GUI event loop remains available while shutdown completes.
- Summary labels stay current while secondary TCP, DNS, HTTP/TLS and Statistics views are rebuilt only when their tab is selected, avoiding repeated hidden-table reconstruction during ingestion.

### Packet table

Each row represents one captured packet and should provide, where available:

- Packet number.
- Timestamp.
- Source and destination address.
- Protocol.
- Source and destination port.
- Length.
- Short information/summary.

The display filter applies to the current retained capture view. Filtering must not mutate or delete the underlying packet history. Packet rows use stable packet numbers and are removed as oldest records leave the rolling history window.

### Selected packet inspection

Selecting a row updates:

1. The expandable protocol tree.
2. The raw hexadecimal/ASCII byte view.
3. Any available application-protocol context.

The details panel must clearly distinguish absent fields, parse errors and fields that are not decoded by the current implementation.

## 4. Analysis navigation

### TCP connections and streams

- The user opens the TCP connections view.
- Selecting or double-clicking a connection opens **Follow TCP Stream**.
- The stream view displays each direction separately.
- ASCII and hexadecimal representations are available.
- Stream counters and incomplete/pending data must be visible.
- Connection matching must account for connection generations and timestamps, not only the four-tuple, because TCP endpoint tuples can be reused.

### DNS

- DNS messages are associated with the packet that carried them.
- Selecting a DNS message should allow navigation back to its source packet.
- Display query/response state, transaction ID, questions, response code and decoded records when available.

### HTTP and TLS

- Application analysis is derived from reassembled directional TCP streams.
- Selecting an HTTP message or TLS ClientHello opens its metadata view.
- Display HTTP start line, headers, framing and completeness flags.
- Display TLS ClientHello version metadata, SNI, ALPN and cipher suites when present.
- Do not imply that encrypted TLS application data has been decrypted.

## 5. Statistics flow

The Statistics view summarizes the current capture:

- Total packets and wire bytes.
- Capture duration.
- Average packet rate and throughput.
- Protocol distribution.
- Top TCP conversations.
- Traffic timeline.
- Wireless frame type/subtype counts and per-BSSID packet totals, observed SSID bytes, available channel frequencies, and signal range/mean.
- Wireless device and management evidence with station/BSSID roles, event kind, packet number, SSID bytes and parsed status/reason codes where available. Association requests remain attempts; successful responses are reported as accepted evidence, not current connection state.
- The wireless event view shows the latest 1,000 retained evidence rows; station/BSSID summaries are separately capped for presentation.
- Lifetime analyzed packets, wire bytes and protocol counters are distinguished from retained packet detail and retained-history traffic timeline. The default GUI packet history retains up to 100,000 records or 128 MiB of captured packet bytes; oldest packet details are evicted first.

Statistics must derive from captured/decoded records and use explicit units. Missing data must not be replaced with invented values.

## 6. CLI flow

```text
Start CLI
   |
   +--> Read classic PCAP file
   |        or
   +--> Capture from Linux interface
   |
   v
Apply supported packet filter
   |
   v
Decode and analyze packets using the CLI's processing context and shared core libraries
   |
   v
Print packet/connection/protocol summaries
   |
   +--> Optional JSON export
   |
   +--> Optional CSV export
```

## 7. Error and empty states

The UI must handle these states explicitly:

- No capture loaded: show a useful empty state and available actions.
- Empty capture: show zero packets without errors.
- Unsupported PCAP datalink: retain packets and explain the numeric link type that is not decoded. Unsupported PCAP format: explain what is unsupported.
- Interface disappeared or is unavailable: show the capture error and allow refresh/retry.
- Invalid interface or administratively down interface: identify the selected interface and explain how to refresh/select it or bring it up through the system's network manager.
- Unsupported AF_PACKET environment, socket creation/bind/configuration failure, receive failure or unexpected socket termination: identify the operation and preserve its errno when available.
- Permission denied: distinguish raw-socket permission from bind/promiscuous permission. For raw-socket denial, explain `CAP_NET_RAW` and show an executable-specific capability command; do not automatically change privileges.
- Unsupported Linux hardware type: retain and show captured packets with an explicit unsupported-link diagnostic rather than decoding them as Ethernet.
- Invalid display filter: show the parser error without clearing the packet list.
- Malformed packet or protocol message: preserve the packet and show a decode/parse warning.
- Capture stopped: preserve the captured data and statistics.
- Live receive truncation: preserve the captured prefix and report captured length separately from wire length.
- Old packet detail evicted: preserve the stable packet number and lifetime totals; clear packet-specific detail/hex when the selected row leaves retained history.
- Application capture queue overflow: report packets dropped before analysis separately from history eviction and AF_PACKET socket drops; do not imply hardware/interface loss is measured.
- Analysis-history limits: show retained versus lifetime counts and indicate when DNS, TCP, or wireless detail histories are capped/evicted.

## 8. Wireless flow

**Implemented for offline analysis and synthetic Linux routing.** Offline classic PCAP LinkTypes 105 and 127 route through the shared raw 802.11 and Radiotap-aware decoders. AF_PACKET packets reporting Linux hardware types 801 or 803 use the same shared route. Packet details show supported frame type/subtype, address roles, SSID, channel frequency and signal strength. The Statistics tab includes parsed frame subtype counts, per-BSSID observations and packet-linked device/management evidence. Physical monitor-interface capture has not been verified.

Valid unprotected wireless data frames with RFC 1042 LLC/SNAP IPv4 or IPv6 payloads continue into the existing network, transport and application analysis. Protected or unrecognized payloads remain wireless-only. Wireless statistics count successfully parsed frames and aggregate only metadata present in the capture. The GUI displays the 20 busiest BSSIDs and summarizes SSID/frequency cells when they contain more values; the full aggregate remains available through `AnalysisEngine`. The CLI still exports wireless metadata per packet and has no aggregate wireless report. Remaining work is physical monitor-interface validation and broader Radiotap metadata support. Live-capture startup diagnostics are shared with Ethernet capture and do not change interface configuration. Synthetic parser and PCAP tests require no radio hardware or privileges.

```text
Choose an existing monitor-mode interface
                 |
                 v
          Start wireless capture
                 |
                 v
       Detect capture datalink type
                 |
          +------+------+
          |             |
          v             v
       Ethernet     Radiotap/802.11
          |             |
          v             v
    Ethernet decoder  Wireless decoder
          |             |
          +------+------+
                 |
                 v
      Shared packet model and GUI
                 |
       +---------+----------+
       |                    |
       v                    v
  Wireless details     Wireless statistics
```

Initially, capture only through an already configured monitor interface. WireScope must not automatically change interface mode or channel, alter the active managed Wi-Fi interface, or disconnect the user.
