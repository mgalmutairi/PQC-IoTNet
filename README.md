# PQC-IoTNet Framework — corrected experimental artifact (v2)

**Release candidate — private review recommended.** This repository contains the corrected software-in-the-loop MQTT/TLS experiment, frozen data, independent packet-audit code and derived evidence, and regenerated statistical analysis. It is a separate experimental version, not a silent replacement for historical results.

## Experimental design

Three configurations × 20 scenarios × 50 attempts = 3,000 observations. The MQTT client and Mosquitto broker run on the same host, using IPv4 loopback. Start the broker manually in Terminal 1; run the controller in Terminal 2. The controller automates netem, packet capture, repeated connections, measurements and TShark verification.

| Configuration | Key establishment | TLS | Group | Cipher suite |
|---|---|---|---|---|
| ECC-P256 | ECDHE secp256r1 | 1.3 | 23 | 0x1302 |
| RSA-2048 | RSA key transport | 1.2 | N/A | 0x009D |
| ML-KEM-768 | ML-KEM encapsulation | 1.3 | 513 | 0x1302 |

All use RSA-2048 server authentication certificates and AES-256-GCM/SHA-384 cipher-suite families. This is a laboratory-only configuration; it does not establish post-quantum authentication or recommend RSA key transport for production.

## Reproduce the statistical results (no broker, sudo or packet captures required)

From repository root using Python 3.11 or newer:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python analysis/analyze.py data/packet_audited_trials.csv reproduced_analysis
```

The frozen output is in `analysis/results/`. The above command writes a separate directory. Compare the regenerated CSVs and figures with those provided. Tiny floating-point differences across versions/platforms are expected. The analysis uses successful, independently verified connections for performance and all attempts for reliability. The primary communication metric is unique TCP payload bytes; legacy interface counters are retained only as historical measurement fields. See [analysis notes](analysis/README.md).

## Run new experiments

Read [the two-terminal runbook](docs/EXPERIMENT.md). On a dedicated Ubuntu VM, execute `bash setup.sh`, prepare both terminals, and complete all three `check` runs before pilot, stress, or full mode. Setup builds pinned liboqs/OQS Provider source revisions locally, creates the virtual environment and generates a new test certificate. It does not publish secrets or change system OpenSSL configuration. A full clean-install test remains required.

## Files

- `setup.sh`, `requirements.txt`, `openssl_*.cnf`, `mosquitto*.conf`: installation and test configurations.
- `handshake_cpu_memory_full_v2.py`, `manual_experiment_controller.py`, `run_manual_experiment.sh`: semi-automated experiment.
- `verify_tls.py`: TShark verification (two-pass analysis and out-of-order TCP reassembly).
- `merge_results.py`, `packet_audit.py`: merge completed runs and independently audit the packet captures.
- `data/`: frozen corrected per-profile/merged data and packet-audited data (certificate fingerprint redacted consistently).
- `analysis/`: reproducible statistical scripts and outputs.
- `validation/`: capture integrity and packet volume summaries.
- `provenance/`: original experiment source files from the validation archive, and sanitized environment/run records. The executable controller differs from the archived source only in local dependency path handling. Root configuration files use a portable provider lookup and loopback-only listener. No performance measurement code changed for packaging.
- `docs/`: execution instructions, data schema, limitations and release checklist.

## Verification and limitations

The completed archive contained 60 packet captures, 3,000 correctly selected cryptographic mechanisms, and 2,993 successful MQTT connections. The analysis and packet audit were rerun during packaging. Original packet captures, private keys, session secrets, personal certificate fingerprints and local host identifiers are not shipped here. Statistical reproduction from frozen data is supported; independent historical packet-level reproduction requires access to the retained private archive. See [data definitions](docs/DATASET.md) and [limitations](docs/LIMITATIONS.md).

## Release and citation

Confirm institutional/coauthor approval, review implications for previously published findings, and select an appropriate license before making the repository public. No software/data redistribution license has been selected on the author's behalf. Cite the corrected artifact version separately from prior publications; add a verified citation/DOI and authorship metadata when approved. Until then this is a review candidate, not a claim of an officially published correction.
