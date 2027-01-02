#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH UV_NO_SYNC
if (( $# )); then
  echo 'Usage: bash scripts/check-package.sh' >&2; exit 2
fi
uv lock --check
uv sync --frozen --no-build --no-install-project --extra wallet
# Install this checkout explicitly after the locked dependency sync.
uv pip install --python "${UV_PROJECT_ENVIRONMENT:-.venv}/bin/python" --no-deps --editable .
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
uv run --no-sync pytest --junitxml="$scratch/source.xml"
uv run --no-sync pytest -q tests_tools
uv build --out-dir "$scratch/dist"
uv run --no-sync python scripts/verify_wheel.py "$scratch/dist"
sha256sum "$scratch"/dist/*.whl
uv venv --python 3.13 "$scratch/venv"
uv export --frozen --no-dev --no-emit-project --format requirements-txt --output-file "$scratch/base.txt" >/dev/null
uv pip sync --python "$scratch/venv/bin/python" --require-hashes "$scratch/base.txt"
uv pip install --python "$scratch/venv/bin/python" --no-deps "$scratch"/dist/*.whl
uv pip check --python "$scratch/venv/bin/python"
"$scratch/venv/bin/python" -I - <<'PY'
from importlib.util import find_spec

from controlplane_identity.security import api_key_exchange_jwt, keycloak_jwt, tenant_session_jwt

for module in ('eth_account', 'eth_abi', 'eth_utils', 'eth_keys'):
    assert find_spec(module) is None, f'{module} is installed by default'
PY

uv export --frozen --extra wallet --no-emit-project --format requirements-txt --output-file "$scratch/requirements.txt" >/dev/null
uv pip sync --python "$scratch/venv/bin/python" --require-hashes "$scratch/requirements.txt"
uv pip install --python "$scratch/venv/bin/python" --no-deps "$scratch"/dist/*.whl
cp -R tests contracts "$scratch/"
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function tests --junitxml="$scratch/wheel.xml")
# Rebuild from the sdist; a checkout must not supply omitted package files.
uv run --no-sync python - "$scratch" <<'PY'
import pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1])
with tarfile.open(next((root / 'dist').glob('*.tar.gz'))) as archive:
    archive.extractall(root / 'sdist', filter='data')
PY
uv build --wheel "$scratch"/sdist/* --out-dir "$scratch/rebuilt"
uv run --no-sync python scripts/verify_wheel.py "$scratch/rebuilt"
python3 - "$scratch"/dist/*.whl "$scratch"/rebuilt/*.whl <<'CHECK'
from sys import argv
from zipfile import ZipFile

with ZipFile(argv[1]) as fresh, ZipFile(argv[2]) as rebuilt:
    def payload(archive):
        return [name for name in sorted(archive.namelist()) if ".dist-info/" not in name]

    names = payload(fresh)
    if names != payload(rebuilt) or any(fresh.read(name) != rebuilt.read(name) for name in names):
        raise SystemExit("The rebuilt wheel differs from the fresh wheel")
CHECK
uv pip install --python "$scratch/venv/bin/python" --no-deps --reinstall "$scratch"/rebuilt/*.whl
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function tests --junitxml="$scratch/sdist.xml")

# Retain the exact validated bytes for the release channel; never rebuild them.
if [[ -n "${RELEASE_ARTIFACT_DIR:-}" ]]; then
  mkdir -p "$RELEASE_ARTIFACT_DIR"
  cp "$scratch/dist"/* "$RELEASE_ARTIFACT_DIR/"
fi

python3 scripts/verify-test-results.py "$scratch/source.xml" "$scratch/wheel.xml" "$scratch/sdist.xml"
if [[ -n "${TEST_EVIDENCE_DIR:-}" ]]; then
  mkdir -p "$TEST_EVIDENCE_DIR"
  cp "$scratch"/*.xml "$TEST_EVIDENCE_DIR/"
fi

# Qualify the standalone service-token module from both Git and the sdist.
uv build --wheel service-tokens --out-dir "$scratch/standalone"
uv build service-tokens --out-dir "$scratch/rebuilt-tokens"
for dist in standalone rebuilt-tokens; do
  uv pip install --python "$scratch/venv/bin/python" --no-deps --reinstall "$scratch/$dist"/*.whl
  "$scratch/venv/bin/python" -I - <<'PY'
from pathlib import Path
import controlplane_service_tokens as tokens

assert Path(tokens.__file__).read_bytes() == Path("src/controlplane_identity/security/service_tokens.py").read_bytes()
assert callable(tokens.configured_client)
PY
done
