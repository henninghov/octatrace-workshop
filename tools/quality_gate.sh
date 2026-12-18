#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
workshop_sdk="$(python3 -B tools/flutter_sdk.py)"
mkdir -p build coverage
python3 -B tools/verify_claim_qr.py
python3 -B tools/verify_device_credential.py
python3 -B tools/verify_device_authority.py
python3 -B tools/verify_proof_context.py
python3 -B tools/verify_qr_custody.py
python3 -B tools/verify_authority_storage.py
python3 -B tools/verify_authority_layout.py
python3 -B tools/verify_credential_layout.py
python3 -B tools/verify_credential_inspection.py
python3 -B tools/verify_credential_readiness.py
python3 -B tools/verify_crypto_probe.py
python3 -B tools/verify_crypto_reentry.py
python3 -B tools/verify_crypto_keys.py
python3 -B tools/verify_credential_delivery.py
python3 -B tools/verify_credential_installation.py
python3 -B tools/verify_field_handshake.py
python3 -B tools/verify_setup_transfer.py
python3 -B tools/verify_setup_bluetooth.py
python3 -B tools/verify_setup_bootstrap.py
python3 -B tools/verify_setup_first_channel.py
python3 -B tools/verify_radio_validation.py
python3 -B -m unittest discover -s tools/tests -v
"$workshop_sdk/bin/flutter" --version --machine > build/flutter-version.json
python3 -B - <<'PY'
import json
from pathlib import Path
v=json.loads(Path('build/flutter-version.json').read_text())
assert v['frameworkVersion']=='3.47.6' and v['dartSdkVersion'].split()[0]=='3.13.5', 'Pinned Flutter/Dart toolchain required'
for name in ['lcov.info','default.info','configured.info','result.json']:
 Path('coverage',name).unlink(missing_ok=True)
PY
"$workshop_sdk/bin/dart" format --output=none --set-exit-if-changed lib test
"$workshop_sdk/bin/flutter" analyze --no-pub --fatal-infos
firmware_root="${WORKSHOP_FIRMWARE_ROOT:-}"
if [[ -z "$firmware_root" && -f config/development.local.json ]]; then
  firmware_root="$(python3 -B -c 'import json; from pathlib import Path; print(json.loads(Path("config/development.local.json").read_text()).get("WORKSHOP_FIRMWARE_ROOT", ""))')"
fi
WORKSHOP_FIRMWARE_ROOT="$firmware_root" "$workshop_sdk/bin/flutter" test --no-pub --coverage --timeout=30s
cp coverage/lcov.info coverage/default.info
# Synthetic config constructs/disposes real SDK adapters; no login/network/USB.
"$workshop_sdk/bin/flutter" test --no-pub --coverage --timeout=30s test/bootstrap_test.dart \
 --dart-define=SUPABASE_URL=https://example.invalid \
 --dart-define=SUPABASE_PUBLISHABLE_KEY=synthetic-publishable \
 --dart-define=WORKSHOP_FIRMWARE_ROOT=/nonexistent
cp coverage/lcov.info coverage/configured.info
python3 -B tools/check_coverage.py coverage/default.info coverage/configured.info

# Native independent decoder verifies exact synthetic QR payloads from goldens.
swift tools/check_factory_qr.swift
