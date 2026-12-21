# Testing Guide — WireScope

## 1. Testing goals

WireScope processes untrusted packet bytes and must remain safe with malformed, truncated and unusual inputs. Tests should verify both decoded results and failure behavior.

Favor deterministic tests that run offline and do not require root, a live network, a Wi-Fi adapter or an external server.

## 2. Build configurations

### Release build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

### Debug build

```bash
cmake -S . -B build-debug -DCMAKE_BUILD_TYPE=Debug
cmake --build build-debug -j"$(nproc)"
ctest --test-dir build-debug --output-on-failure
```

### AddressSanitizer and UndefinedBehaviorSanitizer

```bash
cmake -S . -B build-asan \
  -DCMAKE_BUILD_TYPE=Debug \
  -DWIRESCOPE_ENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

Qt is optional. If `qt6-base` is installed, CMake should configure `wirescope-gui`; otherwise the CLI and core should still build. For GUI work, ensure CMake actually reports that the GUI target is enabled, then build and launch it rather than treating a CLI-only build as GUI verification.

## 3. Current automated test targets

CMake registers nine portable CTest executables and adds `live_capture_tests` on Linux. When Qt 6 Widgets is available, it also registers offscreen `statistics_widget_tests` and `packet_table_model_tests` targets (twelve tests on Linux with Qt):

| Test | Responsibility |
|---|---|
| `decoder_tests` | Ethernet/VLAN/IP/transport plus raw 802.11/Radiotap dispatch, FCS trimming and malformed packet behavior |
| `tcp_tests` | TCP analysis behavior |
| `http_tests` | HTTP parser behavior |
| `dns_tests` | DNS parser behavior |
| `tls_tests` | TLS ClientHello parser behavior |
| `analysis_engine_tests` | End-to-end Ethernet and wireless PCAP ingestion and display-filter checks |
| `pcap_io_tests` | Classic PCAP link-type preservation |
| `radiotap_tests` | Radiotap version, present bitmaps, field alignment, bounds and unsupported layouts |
| `ieee80211_tests` | IEEE 802.11 frame classification, header bounds, address roles, SSID elements, selected management fixed fields and malformed inputs |
| `live_capture_tests` | AF_PACKET metadata, structured permission/interface/socket diagnostics, Linux wireless hardware routing, truncation, stop/error handling and cleanup using syscall doubles |
| `statistics_widget_tests` | Offscreen Statistics widget empty state, wireless BSSID display cap, evidence table, SSID byte rendering and missing metadata |
| `packet_table_model_tests` | Bounded capture handoff overflow/FIFO/backpressure accounting, offline worker delivery/closure, batched model insertion, stable packet IDs and oldest-row removal |

Other test source files may exist in `tests/`, but files not referenced by the CMake test setup are not built or run by the standard CTest commands above. There is no automated full GUI workflow target; the offscreen Statistics widget target covers its wireless table population. GUI interaction verification is covered by the manual checklist below.

Run one focused test by name:

```bash
ctest --test-dir build -R analysis_engine_tests --output-on-failure
```

Run all tests before completing a feature milestone or preparing a release:

```bash
ctest --test-dir build --output-on-failure
```

Do not change a test to make it pass by weakening meaningful assertions. Do not rely only on successful compilation for parser changes.

## 4. Bundled fixtures

Fixtures are stored in `fixtures/` and are safe synthetic examples:

- `dns-demo.pcap`: DNS A query and response.
- `http-demo.pcap`: HTTP request/response.
- `tls-clienthello-demo.pcap`: ClientHello with SNI and ALPN metadata.
- `wireless-radiotap-demo.pcap`: Radiotap beacon with SSID/frequency/signal followed by a truncated Radiotap record.
- `wireless-raw-80211-demo.pcap`: raw 802.11 beacon, unprotected data carrying LLC/SNAP IPv4/IPv6 DNS and IPv4 HTTP, and a truncated LLC/SNAP record.
- `wireless-relationships-demo.pcap`: raw 802.11 beacon, binary SSID probe exchange, association request/retry/success and a second incomplete request.

Regenerate the standard demos and relationship fixture using:

```bash
python tools/generate_demo_pcaps.py
```

The existing Radiotap and raw-data wireless fixtures are maintained separately and are not overwritten by the standard generator.

The original development captures `tcp-test.pcap` and `ipv6-loopback.pcap` are user-local fixtures and may not be present in a clean checkout. Never fabricate a claim that those captures were tested if they were unavailable.

## 5. Manual CLI smoke checks

```bash
./build/wirescope --help
./build/wirescope fixtures/dns-demo.pcap --export-json /tmp/wirescope-dns.json
./build/wirescope fixtures/http-demo.pcap --export-json /tmp/wirescope-http.json
./build/wirescope fixtures/tls-clienthello-demo.pcap --export-json /tmp/wirescope-tls.json
./build/wirescope fixtures/wireless-radiotap-demo.pcap --export-json /tmp/wirescope-radiotap.json
./build/wirescope fixtures/wireless-raw-80211-demo.pcap \
  --export-json /tmp/wirescope-wireless.json --export-csv /tmp/wirescope-wireless.csv
```

Validate JSON syntax with:

```bash
python -m json.tool /tmp/wirescope-dns.json >/dev/null
python -m json.tool /tmp/wirescope-http.json >/dev/null
python -m json.tool /tmp/wirescope-tls.json >/dev/null
python -m json.tool /tmp/wirescope-radiotap.json >/dev/null
python -m json.tool /tmp/wirescope-wireless.json >/dev/null
```

If `tcp-test.pcap` and `ipv6-loopback.pcap` are present locally, also test them. Expected historical characteristics are documented in the project's development notes/README; verify packet counts and protocol behavior against the actual files.

## 6. GUI manual smoke checklist

With Qt 6 Widgets installed and `wirescope-gui` built:

- [ ] Launch the GUI without a capture loaded; verify a useful empty state.
- [ ] Open each bundled PCAP fixture.
- [ ] Confirm packet rows are displayed and selection changes the protocol tree and hex view.
- [ ] Select a malformed/unknown packet if a fixture is available; verify graceful error presentation.
- [ ] Follow a TCP stream from a connection and from a packet context menu when the capture contains TCP payload.
- [ ] Inspect both stream directions and compare byte counts with the reassembled data.
- [ ] Open DNS details and navigate to the packet that contained the DNS message.
- [ ] Open HTTP/TLS details where the selected capture contains those protocols.
- [ ] Check protocol distribution, top conversations and traffic timeline.
- [ ] Open Statistics → Wireless on both Ethernet-only and wireless fixtures; verify parsed frame subtype counts, BSSID/SSID bytes, channel frequencies, and unavailable signal fields.
- [ ] Open Statistics → Wireless → Device / management evidence; verify event wording, packet references, and that request-only evidence remains incomplete. The event table shows the latest 1,000 retained rows.
- [ ] Apply a valid display filter, then an invalid one; invalid input must not destroy the capture.
- [ ] Start and stop live capture on a permitted Linux interface; verify the window remains responsive.
- [ ] Close the window during or immediately after capture; verify the worker stops safely.
- [ ] Confirm packet rows remain bounded during a long capture, selection clears if its packet is evicted, and lifetime counters remain larger than retained-row count.
- [ ] Verify application-queue drops are reported separately from history eviction; kernel-level packet loss is not measured here.

Live capture permission checks must be performed by the developer. Do not add automatic privilege escalation to the test suite.

Current implementation note: capture reads run in a worker thread; packet ingestion, decoding, and analysis remain on the GUI thread but use a bounded handoff and batches of at most 256. The live-capture checklist is still needed for interactive responsiveness and does not imply that all packet processing is off-thread.

The analysis-engine tests also cover Ethernet routing, PCAP upper-bit metadata, Linux namespace collisions, separate captured/wire lengths and safe retention of unsupported link types. These checks are synthetic and require no capture privileges.

`wireless-radiotap-demo.pcap` is a synthetic classic PCAP with LinkType 127. It contains a beacon with an SSID, channel frequency and signal-strength fields, followed by a truncated Radiotap record. `wireless-raw-80211-demo.pcap` uses LinkType 105 and includes a beacon, unprotected data frames carrying RFC 1042 LLC/SNAP IPv4/IPv6 DNS and IPv4 HTTP, and a malformed short LLC/SNAP payload. `analysis_engine_tests` reads both through the actual PCAP reader and shared analysis engine; it checks metadata retention, DNS/HTTP analysis from wireless data, and malformed-record retention.

The shared wireless-statistics tests verify multiple BSSIDs, no-DS/To-DS/From-DS/four-address data roles, PS-Poll/CF-End BSSID roles, wildcard probe requests, exact-byte SSID deduplication (including embedded NUL and hidden SSIDs), malformed management information elements, separate channel/signal availability, and signal min/mean/max across multiple samples. A malformed-only engine remains empty in the aggregate. When Qt is available, `statistics_widget_tests` constructs the real Statistics widget with the offscreen platform, checks the 20-row display cap while retaining all 25 BSSIDs in `AnalysisEngine`, and verifies hex/hidden/absent SSID and metadata cells. This validates widget population, not interactive desktop usability; the GUI fixture checklist still requires a manual session. The CLI does not expose these aggregate statistics; its wireless JSON/CSV fields remain per-packet exports.

Wireless management/control and undecapsulated data records do not satisfy IP/transport filters. Valid unprotected LLC/SNAP IPv4/IPv6 data uses the existing IP, port and host filters. MAC/BSSID/SSID filters remain unimplemented. The CLI skips all wireless records when a libpcap Ethernet BPF expression is active and prints a warning.

Wireless relationship tests verify management status/authentication fields, wildcard probe BSSID handling, request/retry/response lifecycle evidence, unmatched responses, malformed response exclusion, stable packet references, role observations and clear/reset behavior. The GUI separates raw evidence events from capture-scoped station/BSSID summaries; summaries do not assert present association state. Retry transmissions remain separate evidence rows.

Capture retention coverage uses a 20,000-packet synthetic AnalysisEngine run with 128-record / 4 KiB limits and asserts retained IDs, byte bounds, lifetime counters, and eviction totals without RSS timing thresholds. Byte-limit, oversized packet, DNS history, wireless evidence/cardinality, TCP stream/connection, active-flow rejection, queue drop accounting, model batch insertion, and model row removal boundaries are deterministic. Default engine limits are 100,000 packet records / 128 MiB captured bytes, 10,000 DNS observations / 16 MiB estimated message data, 10,000 TCP connections / 2,000 active connections, 2,000 streams / 64 MiB aggregate stream payload and pending bytes, and bounded wireless detail. New TCP flows are not tracked while the active-flow cap is full. These byte counts exclude container allocator overhead and are not an exact process RSS guarantee.

Repeat the deterministic sustained-ingestion workload with:

```bash
ctest --test-dir build-debug -R 'analysis_engine_tests|tcp_tests|packet_table_model_tests' --output-on-failure
```

For an operational CLI history-bound check, use `--history-packets N`; JSON `capture_summary` reports analyzed totals, retained/evicted summaries and `packet_history_complete`. CLI DNS history is capped at 10,000 observations / 16 MiB estimated message data and reports `dns_history_complete` and retained estimated bytes. CSV exports only retained packet summaries, and the CLI prints the retained/evicted summary to standard output.

On Linux, `live_capture_tests` calls the actual `capture_live` implementation while wrapping socket syscalls; it does not open a real packet socket and needs no root or network interface. It checks successful initialization, `EACCES` and `EPERM` socket creation, `EAFNOSUPPORT`/`EPROTONOSUPPORT`/`ESOCKTNOSUPPORT` unsupported AF_PACKET results, invalid and down interfaces, bind/configuration/receive failures, unexpected socket termination, unsupported hardware diagnostics, link metadata, distinct captured/wire lengths, stop behavior and descriptor cleanup. It also checks the shared CLI/GUI diagnostic formatter includes the executable-specific `setcap` command and returns a nonzero failure status. Frontend event wiring and CLI `/proc/self/exe` resolution remain covered by the build and manual checks rather than a dedicated GUI/CLI test target.

Live-capture startup diagnostics are driven by actual kernel operation results. There is no UID/root heuristic and no extra raw-socket probe. Manual checks should confirm that offline PCAP open remains available when live capture is denied, and that WireScope only displays capability guidance without invoking `sudo` or modifying executable capabilities.

## 7. Implemented wireless parser tests

`radiotap_tests` uses handcrafted bytes and verifies the bounded version 0 header parser, extended present bitmaps, known field layouts including TLV, alignment, truncation and explicit unsupported-field results. The parser does not decode IEEE 802.11 frames or interpret all Radiotap metadata.

`ieee80211_tests` uses handcrafted bytes to check management/control/data classification, DS address roles, four-address and QoS header lengths, SSID extraction including empty SSIDs, and truncated or malformed input. `decoder_tests` combines the parsers through explicit PCAP LinkType 105 and 127 routes and checks Radiotap offsets, FCS removal, metadata extraction and Ethernet separation.

Linux wireless route tests use syscall wrappers and do not require changing interface configuration. Physical monitor-interface capture still requires manual validation on a preconfigured interface; tests must not change interface mode or channel.

Monitor-mode capture uses an already configured monitor interface. Tests and application workflows must not automatically change interface mode or channel. Synthetic AF_PACKET tests prove metadata routing, but cannot verify driver behavior. For physical validation, first inspect an already configured interface with `ip -details link show dev <iface>` and `iw dev <iface> info`; confirm it is up, already in monitor mode and on the intended channel. Capture existing traffic without changing configuration, then confirm packet count, reported hardware framing, visible Radiotap fields and 802.11 details against an independent decoder if available. Record interface, kernel/driver and observed framing. Do not treat an idle/no-packet capture as proof of a decoder failure.

## 8. Completion criteria

A feature is not complete until:

1. The affected targets compile with the repository warning flags.
2. Focused tests pass.
3. The complete CTest suite passes at the milestone/release boundary.
4. Relevant CLI/GUI manual smoke checks are done or clearly marked not run.
5. Documentation describes actual behavior and known limitations.
6. The final summary names exact commands and reports any unverified configuration.
