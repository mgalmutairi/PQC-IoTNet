# Run the experiment (Ubuntu, two terminals)

Use a dedicated Ubuntu 24.04 x86-64 VM or lab machine. This is a research-only localhost broker; the legacy RSA transport is not recommended for production. The experiment changes the root queue discipline on `lo` using sudo; this affects ALL loopback traffic. Do not run on a production machine or concurrently with other experiments. The controller refuses to replace a pre-existing custom loopback qdisc. Do not run the entire script as root.

## Install

From repository root, as a normal user:

```bash
bash setup.sh
```

This installs apt packages, builds the archived liboqs and OQS Provider commits in `.pqc-deps`, creates a Python `venv`, and generates a fresh self-signed RSA-2048 test certificate and private key. It does not intentionally change system OpenSSL configuration. Apt packages may differ from the original laboratory machine; use a snapshot of a compatible Ubuntu environment when possible. Python 3.11+ is required for the pinned analysis dependencies; Ubuntu 24.04's Python 3.12 is a suitable starting point. The original lab used Python 3.11.14. For a specific compatible installed interpreter use `PYTHON_BIN=python3.11 bash setup.sh`. Review the setup script before running. The clean Ubuntu build and full end-to-end tests have not been performed in the packaging environment.

The provider is built at the pinned source revisions, not a newer replacement. Check that `oqsprovider` appears and that `mlkem768` is available. Exact TLS negotiation is verified by the experiment's `check` mode; a provider listing alone is insufficient. Keep the same test certificate across all three profiles; a new certificate will change absolute byte counts and may affect timing. The current setup binds the broker to IPv4 loopback only. Hostname validation is disabled for this pinned self-signed lab certificate, but trust and exact certificate fingerprint checks remain enabled. Never use this configuration for a production broker.

## Prepare both terminals

In BOTH terminals, change to the repository root and run:

```bash
source venv/bin/activate
source .pqc-deps/env.sh
```

Ensure port 8883 is unused before starting the broker, and that no custom qdisc is installed:

```bash
ss -ltn 'sport = :8883'
tc qdisc show dev lo
```

The expected root qdisc for the tested setup is `noqueue`. Do not delete a pre-existing custom qdisc to force the experiment to run. If a previous interrupted experiment left its own netem qdisc, inspect it first and remove only that known experiment-created qdisc with `sudo tc qdisc del dev lo root`.

## Run each configuration separately

Start the matching broker in Terminal 1, then execute the client in Terminal 2. Stop Terminal 1 with Ctrl+C after the client finishes, before starting a different profile. Keep both terminals in the repository root. Use the same verbosity and background workload throughout. The broker stays running across the 20 network scenarios for a profile.

### ECC-P256

Terminal 1:

```bash
OPENSSL_CONF="$PWD/openssl_ecc.cnf" mosquitto -c mosquitto.conf -v
```

Terminal 2:

```bash
bash run_manual_experiment.sh ECC-P256 check
```

Expected: TLS 1.3, Named Group 23, cipher 0x1302.

### RSA-2048

Terminal 1:

```bash
OPENSSL_CONF="$PWD/openssl_rsa.cnf" mosquitto -c mosquitto_rsa.conf -v
```

Terminal 2:

```bash
bash run_manual_experiment.sh RSA-2048 check
```

Expected: TLS 1.2, cipher 0x009D, RSA ClientKeyExchange (not a TLS 1.3 group).

### ML-KEM-768

Terminal 1:

```bash
OPENSSL_CONF="$PWD/openssl_mlkem768.cnf" mosquitto -c mosquitto.conf -v
```

Terminal 2:

```bash
bash run_manual_experiment.sh ML-KEM-768 check
```

Expected: TLS 1.3, Named Group 513, cipher 0x1302.

## Execution modes

After checks pass, use the same matching broker commands and replace `check` in the Terminal 2 command with `pilot`, `stress`, or `full`. Run each configuration separately. Do not launch multiple controllers simultaneously. The seed controls the scenario ordering, not the kernel's random packet loss. Repeated experiments need not produce identical timings.

| Mode | Scenarios | Repetitions | Trials per profile |
|---|---:|---:|---:|
| check | 1 (0 ms/0%) | 1 | 1 |
| pilot | 1 (0 ms/0%) | 10 | 10 |
| stress | 3 (0/0, 100/2, 500/10) | 10 | 30 |
| full | 20 | 50 | 1000 |

Full mode uses configured per-direction loopback netem delay settings 0, 50, 100, 300, 500 ms crossed with loss 0, 2, 5, 10%. This is not a measured RTT or an actual radio link. Default timeout setting is 10 seconds for socket connect and separately for CONNACK waiting; it is not a single global 10-second attempt limit. Each full run generates a timestamped directory under `results_manual_v2/` with per-batch raw.csv, verified.csv, traffic.pcap, qdisc.txt, capture.log; run settings, environment, and aggregate CSV; COMPLETE.txt only on completion. Keep all runs, including failed/incomplete ones, privately for audit. A successful MQTT connection lacking verification is a validation violation and stops the run. Real connection failures are recorded, not discarded to inflate reliability. After a capture decoding failure, retain the capture and investigate; do not disable verification.

## Merge and audit a fresh experiment

Substitute your actual three complete full-run directory names below (not the check or incomplete run):

```bash
python merge_results.py \
  results_manual_v2/ECC-P256_full_TIMESTAMP \
  results_manual_v2/RSA-2048_full_TIMESTAMP \
  results_manual_v2/ML-KEM-768_full_TIMESTAMP \
  --output new_combined.csv

zip -r new_validation.zip \
  results_manual_v2/ECC-P256_full_TIMESTAMP \
  results_manual_v2/RSA-2048_full_TIMESTAMP \
  results_manual_v2/ML-KEM-768_full_TIMESTAMP

python packet_audit.py new_validation.zip new_audit
python analysis/analyze.py new_audit/packet_audited_trials.csv new_analysis
```

The independent audit script targets classic PCAP (Ethernet, IPv4 TCP, port 8883) captures produced by this specific harness; it is not a general-purpose TLS analyzer. It reconstructs TCP payload by sequence numbers, counts repeated bytes, and verifies the clear handshake metadata. It requires the expected raw/verified CSV and capture log per batch. New analyses will fail the included strict validation assertions if all 3000 selections are not independently verified, so investigate failed negotiations and explicitly document any adapted analysis. Do not overwrite the frozen historical datasets in `data/`. Original captures may contain certificate identities and should be reviewed before disclosure. Do not publish private keys or session secrets.
