#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
# Prevent overlapping manual runs in the same project.
exec flock -n .manual_experiment.lock venv/bin/python manual_experiment_controller.py "$@"
