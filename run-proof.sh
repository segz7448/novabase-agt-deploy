#!/bin/sh
# The AGT Linux/ARM64 test bundle never touches an existing deployment.
set -eu
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
export NOVABASE_ANDROID=1 PYTHONDONTWRITEBYTECODE=1
printf '%s\n' 'AGT_CANARY_BEGIN target=linux/arm64 prebuilt=true'
probe=0
./agt-dns-probe || probe=$?
smoke=0
python3 ./outbound_dns_smoke.py ./novabase android-auto || smoke=$?
printf 'AGT_CANARY_RESULTS probe=%s smoke=%s\n' "$probe" "$smoke"
if [ "$probe" -eq 0 ] && [ "$smoke" -eq 0 ]; then
  printf '%s\n' 'AGT_CANARY_PASS synthetic_mail_only'
else
  printf '%s\n' 'AGT_CANARY_FAIL see_probe_and_smoke_results'
  exit 1
fi
