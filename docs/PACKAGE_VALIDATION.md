# Packaging verification

- Source archive reprocessed: 60 captures, 56,655 packets, zero reported capture-kernel drops, 3,000 independently verified selections, 2,993 successful MQTT connections. Original certificate fingerprint consistency checked before redaction. Packet-derived measurements matched the packaged records on re-audit.
- All included statistical CSV outputs reproduced in a separate output directory using the packaged scripts and frozen data. Analysis environment: Python 3.13, pandas 2.2.3, NumPy 2.3.5, SciPy 1.17.0, statsmodels 0.14.6, matplotlib 3.10.8.
- Python compilation and Bash syntax checks passed. Known personal-path/key/certificate marker scan passed; no raw PCAP, PEM, private key, dissertation, or original validation ZIP included. This is not a comprehensive security audit.
- Clean dependency installation, live Mosquitto runs, and full experiment reproduction have NOT been tested in this packaging environment.
- Statistical warnings and environmental differences remain documented in LIMITATIONS.md.
