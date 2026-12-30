# Demo captures

All bundled captures are small synthetic examples, not personal traffic or copies of the developer's local captures.

- `dns-demo.pcap`, `http-demo.pcap`, `tls-clienthello-demo.pcap` and `wireless-relationships-demo.pcap` can be regenerated with `../tools/generate_demo_pcaps.py`.
- `wireless-radiotap-demo.pcap` and `wireless-raw-80211-demo.pcap` are routing/malformed-input fixtures, regenerated separately with the same generator's `--wireless-only` and `--wireless-raw-only` options. These and the relationship fixture have unknown FCS boundaries: ambiguous SSID, transaction and application fields are deliberately withheld. Positive body-analysis tests explicitly label their test-only known-absence replays rather than changing these captures.
- `wireless-integrity-demo.pcap` has nine records covering protected management bodies, padded QoS DNS, partial/reported-bad FCS, reordered complete fragments and an incomplete chain. Regenerate only this file with `python tools/generate_wireless_integrity_fixture.py --force` from the repository root. Its per-record Flags make boundaries explicit; trailer bytes are illustrative, not verified CRCs. Protected bodies contain deliberately plaintext-shaped test bytes, not encrypted traffic.
