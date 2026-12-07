#!/usr/bin/env bash
# Research-only setup. Run as a normal user on a dedicated Ubuntu VM.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
if [[ $(uname -s) != Linux || $EUID -eq 0 ]]; then
  echo 'Run as a non-root user on a dedicated Ubuntu Linux VM.' >&2; exit 1
fi
[[ -f /etc/os-release ]] && source /etc/os-release
if [[ ${ID:-} != ubuntu ]]; then echo 'This installer targets Ubuntu.' >&2; exit 1; fi
PYTHON_BIN=${PYTHON_BIN:-python3}
JOBS=${JOBS:-2}
WORK="$ROOT/.pqc-deps"
PREFIX="$WORK/install"
MODULES="$PREFIX/lib/ossl-modules"
LIBOQS_COMMIT=46e2719ab0affc6b68577639657880cc882dab59
PROVIDER_COMMIT=c95bd0dd8e4ea964c24a665ca6da0f99135bbec8
sudo apt-get update
sudo apt-get install -y build-essential git cmake ninja-build pkg-config libssl-dev openssl mosquitto mosquitto-clients iproute2 python3 python3-venv python3-dev python3-yaml ca-certificates tcpdump tshark util-linux
command -v "$PYTHON_BIN" >/dev/null
mkdir -p "$WORK" "$PREFIX" "$MODULES"
checkout() {
  local url=$1 dir=$2 commit=$3
  if [[ ! -d "$dir/.git" ]]; then
    git clone "$url" "$dir"
  fi
  if [[ -n $(git -C "$dir" status --porcelain --untracked-files=no) ]]; then
    echo "Modified dependency checkout: $dir; refusing to overwrite." >&2; exit 1
  fi
  git -C "$dir" fetch origin "$commit"
  git -C "$dir" checkout --detach "$commit"
}
checkout https://github.com/open-quantum-safe/liboqs.git "$WORK/liboqs" "$LIBOQS_COMMIT"
cmake -S "$WORK/liboqs" -B "$WORK/build-liboqs" -G Ninja \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_INSTALL_LIBDIR=lib \
  -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=ON -DOQS_DIST_BUILD=ON -DOQS_BUILD_ONLY_LIB=OFF
cmake --build "$WORK/build-liboqs" --parallel "$JOBS"
cmake --install "$WORK/build-liboqs"
checkout https://github.com/open-quantum-safe/oqs-provider.git "$WORK/oqs-provider" "$PROVIDER_COMMIT"
cmake -S "$WORK/oqs-provider" -B "$WORK/build-provider" -G Ninja \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_INSTALL_LIBDIR=lib \
  -Dliboqs_DIR="$PREFIX/lib/cmake/liboqs" -DOPENSSL_MODULES_PATH="$MODULES"
cmake --build "$WORK/build-provider" --parallel "$JOBS"
cmake --install "$WORK/build-provider"
test -f "$MODULES/oqsprovider.so"
# Local provider environment; no global OpenSSL modifications.
{
 printf 'export OPENSSL_MODULES=%q\n' "$MODULES"
 printf 'export LD_LIBRARY_PATH=%q${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\n' "$PREFIX/lib"
} > "$WORK/env.sh"
source "$WORK/env.sh"
OPENSSL_CONF="$ROOT/openssl_mlkem768.cnf" openssl list -providers
OPENSSL_CONF="$ROOT/openssl_mlkem768.cnf" openssl list -kem-algorithms
"$PYTHON_BIN" -m venv "$ROOT/venv"
"$ROOT/venv/bin/python" -m pip install -r "$ROOT/requirements.txt"
umask 077
if [[ ! -e broker_cert.pem && ! -e broker_key.pem ]]; then
 openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 365 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout broker_key.pem -out broker_cert.pem
fi
test -f broker_cert.pem && test -f broker_key.pem
printf 'Setup finished. Run check for all three profiles before full experiments.\n'
