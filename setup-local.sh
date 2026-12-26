#!/bin/sh
# Linux amd64 only. All generated artifacts and caches stay in this checkout.
set -eu
umask 077
cd "$(dirname "$0")"
test "$(uname -sm)" = 'Linux x86_64'
case "$#:${1:-}" in
    0:) requirements=requirements.txt ;;
    1:--host) requirements=requirements-host.txt ;;
    *) printf 'usage: sh setup-local.sh [--host]\n' >&2; exit 2 ;;
esac
mkdir -p .local
export TMPDIR="$PWD/.local" UV_CACHE_DIR="$PWD/.local/uv" UV_NO_CONFIG=1 UV_PYTHON_DOWNLOADS=never
archive=.local/age.tar.gz
if ! test -f "$archive"; then
    curl -qfsSL --proto '=https' --proto-redir '=https' \
        https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz \
        -o "$archive.part" || {
            test "$#" = 0 || exit 1
            curl -qfsS https://muninn.pew-pew.xyz/age-v1.4.0.tar.gz -o "$archive.part"
        }
    mv "$archive.part" "$archive"
fi
printf '%s  %s\n' 63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd "$archive" | sha256sum -c -
tar -xzf "$archive" -C .local age/age age/age-keygen age/age-inspect age/LICENSE
.local/age/age --version
py=${MUNINN_PYTHON:-python3}
"$py" -c 'import sys;sys.exit(sys.version_info<(3,11))' || { printf 'Python 3.11+ required; set MUNINN_PYTHON\n' >&2; exit 1; }
if command -v uv >/dev/null 2>&1; then
    test -x .venv/bin/python || uv venv --python "$(command -v "$py")" .venv
    uv pip sync --python .venv/bin/python --require-hashes --only-binary :all: "$requirements"
else
    test -x .venv/bin/python || "$py" -m venv .venv
    .venv/bin/python -m pip install --disable-pip-version-check --require-hashes --only-binary :all: -r "$requirements"
fi
ln -sfnT ../../muninn .venv/bin/muninn
.venv/bin/muninn --help >/dev/null
printf '%s\n' 'Muninn by Pewpew: run . .venv/bin/activate && muninn --help'
