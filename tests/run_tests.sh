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
check "show detail"          "CWE-120"               $BIN show cve-2026-10005
check "show attack path"     "네트워크 (인터넷 등 원격에서 공격 가능)" $BIN show CVE-2026-10005
check "show summary"         "원격의 공격자가 인증 없이, 사용자 개입 없이" $BIN show CVE-2026-10005
check "show cwe korean"      "고전적 버퍼 오버플로"   $BIN show CVE-2026-10005
check "show products"        "openssl openssl (2.0 이상 ~ 2.6.0 미만)" $BIN show CVE-2026-10005
check "show product version" "openssl openssl (1.5)" $BIN show CVE-2026-10005
check "non-vulnerable cpe hidden" "0"                sh -c "$BIN show CVE-2026-10005 | grep -c windows"
check "local vector"         "로컬 접근 권한이 있는 공격자가 일반 사용자 권한으로" $BIN show CVE-2026-10002
check "user interaction"     "링크 클릭"             $BIN show CVE-2026-10001
check "scope changed"        "변경됨"                $BIN show CVE-2026-10001
check "unscored"             "CVSS 미분석"           $BIN show CVE-2026-10010
check "table path column"    "원격"                  sh -c "$BIN search -n 1 | sed -n 3p"
check "table type column"    "Overflow"              sh -c "$BIN search -n 1 | sed -n 3p"
check "table rce tag"        "RCE"                   sh -c "$BIN search -k apache -n 1 | sed -n 3p"
check "info: shorthand cmd"   "대상 / 공격자 OS 정보"  $BIN CVE-2025-20001 -info
check "info: vulnerable OS"  "Microsoft Windows 10 22H2 (10.0.19045.5131 미만)" $BIN CVE-2025-20001 -info
check "info: server OS"      "Microsoft Windows Server 2022 (10.0.20348.2849 미만)" $BIN cve-2025-20001 --info
check "info: local attacker" "대상 OS와 동일해야 함 (Microsoft Windows 10 22H2" $BIN CVE-2025-20001 -info
check "info: needs account"  "대상 시스템의 일반 사용자 계정" $BIN CVE-2025-20001 -info
check "info: show --info"    "취약한 OS"             $BIN show CVE-2025-20001 --info
check "info: linux kernel os" "Linux Kernel (2.0 이상" $BIN CVE-2026-10002 -info
check "info: platform os"    "실행 환경 OS"          $BIN CVE-2026-10000 -info
check "info: network attacker" "제한 없음 - Windows, Linux, macOS" $BIN CVE-2026-10000 -info
check "info: physical"       "물리적 접근"           $BIN CVE-2026-10004 -info
check "info: android app"    "Google Chrome (2.0 이상 ~ 2.5.0 미만) - Android 용" $BIN CVE-2026-10004 -info
check "info: desc OS guess"  "Apple macOS"           $BIN CVE-2025-20002 -info
check "info: desc guess note" "설명문에서 추정"       $BIN CVE-2025-20002 -info
check "info: no bios->ios"   "0"                     sh -c "$BIN CVE-2025-20002 -info | grep -c 'Apple iOS'"
check "info: victim action"  "피해자가 Microsoft Windows, Apple macOS에서" $BIN CVE-2025-20002 -info
check "info: unscored"       "아직 판단할 수 없음"   $BIN CVE-2026-10010 -info
check "info: disclaimer"     "공격자 OS 항목이 없습니다" $BIN CVE-2026-10000 -info
check "plain id = show"      "공격 분석"             $BIN CVE-2026-10000
check "show not found"       "찾을 수 없습니다"        $BIN show CVE-1999-0001
check "verbose"              "CVSS v3.1"             $BIN search -n 1 -v
check "verbose analysis"     "공격 복잡도"           $BIN search -n 1 -v
check "watch once"           "새 CVE 발견"           $BIN watch --once --since 24
check "watch summary line"   "└ "                    $BIN watch --once --since 24
check "watch since 0"        "기존 CVE 기록 완료"     $BIN watch --once --since 0
check "watch log"            "CVE-2026-10000"        sh -c "$BIN watch --once -o $TMP/w.log >/dev/null; cat $TMP/w.log"
check "bad sort"             "latest 또는 severity"  $BIN search -s foo
check "korean sort alias"    "위험도순"               $BIN search -s 위험도순 -n 1
check "invalid key error"    "HTTP 404"              env NVD_API_KEY=bad-key-0000 $BIN search -n 1
check "remove key"           "삭제했습니다"            $BIN config remove

# watch detects a CVE published between polls (separate mock instance)
kill $PID 2>/dev/null; sleep 0.5
MOCK_PUBLISH_NEW=1 python3 tests/mock_nvd.py "$PORT" & PID=$!
sleep 1
$BIN watch --since 0 --polls 2 -i 5 > "$TMP/watch.out" 2>&1
check "watch new between polls" "CVE-2026-99999"     cat "$TMP/watch.out"
check "watch baseline not shown" "0"                 sh -c "grep -c '^CVE-2026-1' '$TMP/watch.out'"
check "watch shows once"     "1"                     sh -c "grep -c '^CVE-2026-99999' '$TMP/watch.out'"
echo "---- $pass passed, $fail failed"
[ "$fail" -eq 0 ]
