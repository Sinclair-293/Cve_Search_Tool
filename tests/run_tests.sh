#!/bin/sh
# Offline tests for cve-tool against a local mock NVD server.
set -u
cd "$(dirname "$0")/.."
PORT=${PORT:-18765}
BIN=./cve
TMP=$(mktemp -d)
export XDG_CONFIG_HOME="$TMP/cfg" CVE_API_URL="http://127.0.0.1:$PORT/rest/json/cves/2.0"
export NO_COLOR=1 COLUMNS=140 no_proxy=127.0.0.1 NO_PROXY=127.0.0.1
unset NVD_API_KEY
python3 tests/mock_nvd.py "$PORT" & PID=$!
trap 'kill $PID 2>/dev/null; rm -rf "$TMP"' EXIT
sleep 1

pass=0; fail=0
check() { # name, expected-substring, command...
    name=$1; want=$2; shift 2
    out=$("$@" 2>&1)
    if printf '%s' "$out" | grep -qF -- "$want"; then pass=$((pass+1)); echo "ok   - $name"
    else fail=$((fail+1)); echo "FAIL - $name (expected: $want)"; printf '%s\n' "$out" | head -20; fi
}

check "help"                 "cve search"            $BIN help
check "no key warns"         "API 키가 없습니다"      $BIN search -n 1
check "set-key"              "저장되었습니다"          $BIN config set-key abcd1234-ef56-7890-abcd-ef1234567890
check "config file is 600"   "600"                   stat -c %a "$TMP/cfg/cve-tool/config"
check "show masks key"       "abcd****************7890" $BIN config show
check "set-key via stdin"    "저장되었습니다"          sh -c "echo 'abcd1234-ef56-7890-abcd-ef1234567890' | $BIN config set-key"
check "reject bad key"       "올바르지 않은"           $BIN config set-key 'bad key!'
check "latest first"         "CVE-2026-10000"        sh -c "$BIN search -n 1 | sed -n 3p"
check "latest order"         "CVE-2026-10001"        sh -c "$BIN search -n 2 | sed -n 4p"
check "keyword"              "openssl"               sh -c "$BIN search -k openssl -n 3 | sed -n 3p"
check "keyword positional"   "apache remote"         sh -c "$BIN search apache remote -n 1 | sed -n 3p"
check "severity order"       "9.8 CRITICAL"          sh -c "$BIN search -s severity -n 1 | sed -n 3p"
check "severity last N/A"    "N/A"                   sh -c "$BIN search -s severity -n 1000 -d 0 | grep CVE- | tail -1"
check "level filter"         "HIGH"                  sh -c "$BIN search -l high -n 5 | grep -c CRITICAL; $BIN search -l high -n 1"
check "level filter only"    "0"                     sh -c "$BIN search -l high -n 100 | grep -c -E 'CRITICAL|MEDIUM|LOW'"
check "days window"          "총 103건"               $BIN search -d 30
check "days > 120 split"     "총 400건"               $BIN search -d 200 -n 1
check "all-time newest tail" "CVE-2026-10000"        sh -c "$BIN search -d 0 -m 10 -n 1 | sed -n 3p"
check "show detail"          "CWE-787"               $BIN show cve-2026-10005
check "show not found"       "찾을 수 없습니다"        $BIN show CVE-1999-0001
check "verbose"              "CVSS v3.1"             $BIN search -n 1 -v
check "bad sort"             "latest 또는 severity"  $BIN search -s foo
check "korean sort alias"    "위험도순"               $BIN search -s 위험도순 -n 1
check "invalid key error"    "HTTP 404"              env NVD_API_KEY=bad-key-0000 $BIN search -n 1
check "remove key"           "삭제했습니다"            $BIN config remove

echo "---- $pass passed, $fail failed"
[ "$fail" -eq 0 ]
