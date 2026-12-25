#!/usr/bin/env bash
# Offline tests: every external tool is replaced by a fake, no network is used.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/bin"

fake() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"$TMP/bin/$1"; chmod +x "$TMP/bin/$1"; }

fake subfinder 'printf "A.example.com\ndev.example.com\nexample.com.evil.net\nbadexample.com\n"'
fake assetfinder 'printf "a.example.com\nx.internal.example.com\n"'
fake amass 'echo "api.example.com (FQDN) --> a_record --> 10.0.0.1 (IPAddress)"'
fake curl 'echo "[{\"name_value\":\"*.www.example.com\nuser@example.com\"}]"'
# shellcheck disable=SC2016
fake httpx '
if [[ $1 == -h ]]; then echo "-tech-detect"; exit; fi
while [[ $# -gt 0 ]]; do
    case $1 in -l) list=$2 ;; -o) out=$2 ;; esac
    shift
done
while read -r h; do echo "{\"url\":\"https://$h\",\"status_code\":200}"; done <"$list" >"$out"'

export PATH="$TMP/bin:$PATH" RETRY_DELAY=0
fail() { echo "FAIL: $*"; exit 1; }
run() { "$ROOT/recon.sh" -o "$TMP/out" "$@" 2>"$TMP/stderr"; }

printf '# comment\r\ndev.example.com\r\n*.internal.example.com\r\n' >"$TMP/exclude"
run -x "$TMP/exclude" Example.com || { cat "$TMP/stderr"; fail "run"; }
expected=$'a.example.com\napi.example.com\nwww.example.com'
[[ $(cat "$TMP/out/subs.txt") == "$expected" ]] || fail "filtering: $(cat "$TMP/out/subs.txt")"
[[ $(wc -l <"$TMP/out/new_urls.txt") -eq 3 ]] || fail "first run new URLs"

run -x "$TMP/exclude" example.com || fail "second run"
[[ ! -s "$TMP/out/new_urls.txt" && ! -s "$TMP/out/new_subs.txt" ]] || fail "history"

for bad in '../etc' 'a;id.com' '-x.com'; do
    if run -- "$bad"; then fail "accepted invalid domain: $bad"; fi
done

for t in subfinder assetfinder amass curl; do fake "$t" 'exit 1'; done
if run example.com; then fail "total source failure must exit non-zero"; fi
[[ -s "$TMP/out/subs.txt" ]] || fail "previous results were lost"

echo "All tests passed"
