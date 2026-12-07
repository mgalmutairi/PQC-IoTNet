# Dataset and measurement definitions

`data/combined_verified.csv`: 3,000 frozen attempts from the three completed corrected runs. `data/ECC-P256.csv`, `data/RSA-2048.csv`, and `data/ML-KEM-768.csv` are the per-profile versions of the same records. `data/packet_audited_trials.csv` adds independent packet-derived measurements. These CSVs contain seven unsuccessful MQTT attempts and all 3,000 verified key-establishment selections. The certificate fingerprint has been replaced by the same redaction token in every row; the original fingerprint comparison was performed before redaction. The original incomplete ECC run and all check runs are excluded, not silently mixed with the complete rerun. Preserve the original evidence privately.

| Field(s) | Meaning |
|---|---|
| algorithm | ECC-P256, RSA-2048, ML-KEM-768; labels denote configurations, not isolated primitive timings |
| latency_ms, packet_loss_percent, run_number | netem configured delay and packet loss; replication 1–50 within each scenario |
| handshake_time_ms | Legacy column name. End-to-end successful MQTT connection establishment, starting before client.connect and ending at CONNACK callback; includes TCP, TLS, and MQTT. 0 on failure, never interpreted as successful duration. |
| attempt_time_ms | Elapsed time through measurement end, including unsuccessful attempts |
| cpu_time_ms | Change in total client process user/system CPU time; includes monitoring and client processing |
| memory_peak_mb, memory_delta_mb | Peak sampled client RSS and change from starting RSS; units are MiB, despite legacy field names |
| bytes_transmitted | Original sum of loopback transmit/receive counter changes; retained for traceability, NOT primary communication measure |
| was_successful, error_msg | Accepted MQTT CONNACK within timeout (1/0); error details for unsuccessful attempts |
| client_port, tcp_stream | TCP connection identifiers within a batch |
| actual_tls_version, actual_cipher_suite, session_reused, peer_cert_sha256, policy_error | Client TLS observations, session reuse, certificate fingerprint (redacted here), and policy violation |
| expected_group_id, actual_group_id, wire_tls_version, wire_cipher_id | Expected and observed wire values; blank group for legacy RSA |
| negotiation_verified, verification_status | Original TShark-based result; success in this field is not synonymous with MQTT success |
| independent_verified, server_hellos, rsa_cke_lengths, recorded_verified | Independent binary audit evidence and original recorded result |
| unique_tcp_payload_bytes | Primary communication-volume metric: sum of unique TCP sequence-space payload bytes in both directions over the captured connection, excluding retransmitted copies and lower-layer headers |
| captured_tcp_payload_bytes, repeated_payload_bytes | Observed payload including repeated sequence-space bytes, and their difference from unique payload |
| captured_frame_bytes, packet_count | Captured Ethernet-format frame lengths and count; not a physical-radio on-wire measurement |
| client_stream_gap, server_stream_gap | Reassembly gap or conflicting byte overlap detected by the independent parser |

Unique payload covers captured connection lifecycle, including TLS records, encrypted MQTT and any captured termination data. It is not a pure handshake-only metric. It excludes retransmissions to characterize protocol payload demand rather than total physical transmission cost; captured payload and frame volumes are provided for complementary interpretation. Original interface counters can double-count loopback traffic and include unrelated traffic. Do not compare their absolute byte values with unique payload as if the metrics were identical.

`validation/capture_integrity.csv` summarizes 60 captures (56,655 packets, zero reported kernel drops, 12 extra client-port appearances excluded from assigned records). `validation/packet_volume_summary.csv` contains scenario-level packet-volume descriptive statistics. Raw captures and original unsanitized logs are retained by the researcher, not included in this public-release candidate because they can expose original certificate identity and host metadata. Without them, third parties can reproduce the statistical analysis but cannot independently repeat the historical packet audit. New captures can be generated using the experimental scripts.
