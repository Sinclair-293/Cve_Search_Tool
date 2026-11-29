#!/bin/sh
# Offline tests for cve-tool against a local mock NVD server.
set -u
cd "$(dirname "$0")/.."
PORT=${PORT:-18765}
BIN=${BIN:-./cve}
TMP=$(mktemp -d)
export XDG_CONFIG_HOME="$TMP/cfg" CVE_API_URL="http://127.0.0.1:$PORT/rest/json/cves/2.0" CVE_EPSS_URL="http://127.0.0.1:$PORT/epss"
export NO_COLOR=1 COLUMNS=140 no_proxy=127.0.0.1 NO_PROXY=127.0.0.1
unset NVD_API_KEY
python3 -I tests/mock_nvd.py "$PORT" & PID=$!
trap 'kill $PID $RPID 2>/dev/null; rm -rf "$TMP"' EXIT
RPID=
sleep 1

pass=0; fail=0
check() { # name, expected-substring, command...
    name=$1; want=$2; shift 2
    out=$("$@" 2>&1)
    if printf '%s' "$out" | grep -qF -- "$want"; then pass=$((pass+1)); echo "ok   - $name"
    else fail=$((fail+1)); echo "FAIL - $name (expected: $want)"; printf '%s\n' "$out" | head -20; fi
}
check_not() { # name, forbidden-substring, command...
    name=$1; bad=$2; shift 2
    out=$("$@" 2>&1)
    if printf '%s' "$out" | grep -qF -- "$bad"; then fail=$((fail+1)); echo "FAIL - $name (must not contain: $bad)"
    else pass=$((pass+1)); echo "ok   - $name"; fi
}

echo "# config"
check "help"                 "cve search"            $BIN help
check "no key warns"         "API 키가 없습니다"      $BIN search -n 1
check "set-key"              "저장되었습니다"          $BIN config set-key abcd1234-ef56-7890-abcd-ef1234567890
check "config file is 600"   "600"                   stat -c %a "$TMP/cfg/cve-tool/config"
check "config dir is 700"    "700"                   stat -c %a "$TMP/cfg/cve-tool"
check "show masks key"       "abcd****************7890" $BIN config show
check "set-key via stdin"    "저장되었습니다"          sh -c "echo 'abcd1234-ef56-7890-abcd-ef1234567890' | $BIN config set-key"
check "reject bad key"       "올바르지 않은"           $BIN config set-key 'bad key!'
check "bad key: says why"    "4번째 글자가 공백"      $BIN config set-key 'bad key!'
check "bad key: no echo"     "0"                     sh -c "$BIN config set-key 'abcd1234-ef56-7890-abcd-ef12345!' 2>&1 | grep -c 'abcd1234'"
check "bad key: korean char" "영문/숫자가 아닌 문자"  $BIN config set-key 'abcd1234-ef56-7890-가bcd-ef1234567890'
check "bad key: length"      "길이가 3자"            $BIN config set-key 'abc'
check "paste: spaces trimmed" "저장되었습니다"        $BIN config set-key '  abcd1234-ef56-7890-abcd-ef1234567890  '
check "paste: quotes stripped" "저장되었습니다"       $BIN config set-key '"abcd1234-ef56-7890-abcd-ef1234567890"'
check "paste: <> stripped"   "저장되었습니다"          $BIN config set-key '<abcd1234-ef56-7890-abcd-ef1234567890>'
check "paste: NBSP/ZWSP"     "저장되었습니다"          $BIN config set-key "$(printf '\302\240abcd1234-ef56-7890-abcd-ef1234567890\342\200\213')"
check "paste: CRLF via stdin" "저장되었습니다"         sh -c "printf ' abcd1234-ef56-7890-abcd-ef1234567890\r\n' | $BIN config set-key"
check "stored key is clean"  "abcd****************7890" $BIN config show
check "reject env CRLF key"  "형식이 올바르지 않아 무시" env "NVD_API_KEY=$(printf 'abcdefgh\r\nX-Evil: 1')" $BIN config show
check "symlinked tmp not followed" "저장되었습니다"   sh -c "ln -sf $TMP/victim $TMP/cfg/cve-tool/config.tmp.123; $BIN config set-key abcd1234-ef56-7890-abcd-ef1234567890"
check "victim file untouched" "No such file"         ls "$TMP/victim"
check "loose dir perms fixed" "700"                  sh -c "chmod 755 $TMP/cfg/cve-tool; $BIN config set-key abcd1234-ef56-7890-abcd-ef1234567890 >/dev/null; stat -c %a $TMP/cfg/cve-tool"

echo "# search / table"
check "latest first"         "CVE-2026-10000"        sh -c "$BIN search -n 1 | sed -n 3p"
check "latest order"         "CVE-2026-10001"        sh -c "$BIN search -n 2 | sed -n 4p"
check "keyword"              "openssl"               sh -c "$BIN search -k openssl -n 3 | sed -n 3p"
check "keyword positional"   "apache remote"         sh -c "$BIN search apache remote -n 1 | sed -n 3p"
check "severity order"       "9.8 CRITICAL"          sh -c "$BIN search -s severity -n 1 | sed -n 3p"
check "severity last N/A"    "N/A"                   sh -c "$BIN search -s severity -n 1000 -d 0 | grep CVE- | tail -1"
check "level filter only"    "0"                     sh -c "$BIN search -l high -n 100 | grep -c -E 'CRITICAL|MEDIUM|LOW'"
check "days window"          "총 103건"               $BIN search -d 30
check "days > 120 split"     "총 400건"               $BIN search -d 200 -n 1
check "all-time newest tail" "CVE-2026-10000"        sh -c "$BIN search -d 0 -m 10 -n 1 | sed -n 3p"
check "table path column"    "원격"                  sh -c "$BIN search -n 1 | sed -n 3p"
check "table type from CWE"  "BOF "                  sh -c "$BIN search -n 1 | sed -n 3p"
check "table legend"         "TYPE = NVD CWE 기준"   $BIN search -n 1
check "keyword-only tag has *" "RCE*"                sh -c "$BIN search -d 0 -k desktop -n 1"
check "max-fetch capped"     "1~50000"               $BIN search -m 999999
check "bad sort"             "latest 또는 severity"  $BIN search -s foo
check "korean sort alias"    "위험도순"               $BIN search -s 위험도순 -n 1
check "narrow terminal ok"   "CVE-2026-10000"        env COLUMNS=21 $BIN search -n 1
check "huge COLUMNS ok"      "CVE-2026-10000"        env COLUMNS=99999999999999999999 $BIN search -n 1

echo "# show (CVSS v3.1)"
check "show detail"          "CWE-120 입력 크기 확인 없는 버퍼 복사" $BIN info cve-2026-10005
check "cwe concept line"     "입력 크기를 확인하지 않고" $BIN info CVE-2026-10005
check "memory-safety class"  "메모리 안전성"          $BIN info CVE-2026-10005
check "AV:N text"            "네트워크 (원격"         $BIN info CVE-2026-10005
check "summary (cvss only)"  "원격(네트워크)에서, 권한 없이, 사용자 개입 없이 공격 가능" $BIN info CVE-2026-10005
check "score source shown"   "(CVSS v4.0, psirt@example.com)" $BIN info CVE-2025-20004
check_not "no fake source"   "(CVSS v3.1,"           $BIN info CVE-2026-10005
check "products raw names"   "openssl (2.0 이상 ~ 2.6.0 미만)" $BIN info CVE-2026-10005
check "AV:L text"            "로컬 (대상 시스템에 로컬/원격 로그인" $BIN info CVE-2026-10002
check "UI:R text"            "필요 (공격 성공에 사용자의 어떤 행동이 필요)" $BIN info CVE-2026-10001
check "scope changed"        "변경됨 (취약 컴포넌트의 보안 범위 밖" $BIN info CVE-2026-10001
check "unscored"             "CVSS 미분석"           $BIN info CVE-2026-10010
check "keyword quoted"       "\"remote code execution\" → 원격 코드 실행" $BIN info CVE-2026-10001
check "keyword caveat"       "부정문일 수 있으니"     $BIN info CVE-2026-10001
check_not "loose kw removed" "권한 상승"             $BIN info CVE-2026-10001
check_not "search -v removed" "공격 복잡도"         $BIN search -n 1 -v
check "plain id = info"      "[공격 분석]"           $BIN CVE-2026-10000
check "show is info alias"   "[악용 점수]"           $BIN show CVE-2026-10000
check "old -info flag ok"    "[대상 / 공격자]"       $BIN CVE-2026-10000 -info
check "show not found"       "찾을 수 없습니다"        $BIN info CVE-1999-0001
check "bad id rejected"      "CVE ID 형식이 아닙니다" $BIN info CVE-12-x
check "id with junk rejected" "CVE ID 형식이 아닙니다" $BIN info "CVE-2021-44228&cveId=1"

echo "# CVSS v4.0 / v2 accuracy"
check "v4 AC:H means mitigations" "ASLR·DEP"         $BIN CVE-2025-20004
check "v4 AT:P"              "공격 전제조건 (AT)  : 있음" $BIN CVE-2025-20004
check "v4 UI:P passive"      "수동적 상호작용 필요"   $BIN CVE-2025-20004
check "v4 subsequent impact" "후속 시스템 영향    : 기밀성 낮음" $BIN CVE-2025-20004
check "v4 E:A"               "Attacked - 실제 공격 또는 공격 도구가 보고됨" $BIN CVE-2025-20004
check "v4 AU:Y"              "v4 자동화 가능성    : Yes" $BIN CVE-2025-20004
check_not "v4 S:X not scope" "범위 (S)"              $BIN CVE-2025-20004
check "v4 summary label"     "취약 시스템 영향: 기밀성·무결성·가용성 모두 높음 (CVSS v4.0)" $BIN CVE-2025-20004
check "nested phrase dedup"  "1"                     sh -c "$BIN CVE-2025-20004 | grep -c '\"buffer overflow\"\\|\"heap-based buffer overflow\"'"
check "v2 AV:L"              "로컬 (물리적 접근 또는 로컬(셸) 계정 필요)" $BIN CVE-2010-0001
check "v2 AC:M"              "보통"                  $BIN CVE-2010-0001
check "v2 Au:S"              "1회 인증 필요"         $BIN CVE-2010-0001
check "v2 impact C"          "기밀성 완전(Complete)" $BIN CVE-2010-0001
check "NVD-CWE-noinfo"       "NVD-CWE-noinfo 정보 부족" $BIN CVE-2025-20004

echo "# -info"
check "info: sections"       "[대상 / 공격자]"       $BIN CVE-2025-20001
check "info: vulnerable OS"  "Microsoft windows 10 22h2 (10.0.19045.5131 미만)" $BIN CVE-2025-20001 -info
check "info: server OS"      "Microsoft windows server 2022 (10.0.20348.2849 미만)" $BIN cve-2025-20001 --info
check "info: local runs on target" "공격 코드는 대상 시스템에서 실행됨 → 대상 OS: Microsoft windows 10 22h2" $BIN CVE-2025-20001 -info
check "info: account PR:L"   "대상 시스템의 일반 사용자 수준 권한" $BIN CVE-2025-20001 -info
check "info: --info ignored" "취약한 OS"             $BIN info CVE-2025-20001 --info
check "info: linux kernel"   "Linux Kernel (2.0 이상" $BIN CVE-2026-10002 -info
check "info: platform cond"  "함께 있어야 하는 조건"  $BIN CVE-2026-10000 -info
check "info: '-' version"    "버전 구분 없음(-)"     $BIN CVE-2026-10000 -info
check_not "info: no 전체 버전" "전체 버전"            $BIN CVE-2026-10000 -info
check "info: network attacker" "조건 없음 - CVSS는 공격자 기기의 OS를 평가하지 않음" $BIN CVE-2026-10000 -info
check_not "info: no OS claims" "Windows, Linux, macOS 등" $BIN CVE-2026-10000 -info
check "info: physical"       "대상 장비 앞 (물리적 접근)" $BIN CVE-2026-10004 -info
check "info: target_sw"      "[대상 환경: android]"  $BIN CVE-2026-10004 -info
check "info: OS mention verbatim" ": Windows, macOS"  sh -c "$BIN CVE-2025-20002 -info | grep '설명문에 언급된 OS'"
check "info: mention caveat" "영향 여부는 원문 확인" $BIN CVE-2025-20002 -info
check_not "info: BIOS != iOS" "iOS"                  $BIN CVE-2025-20002 -info
check "info: no CPE"         ": 없음 (NVD 분석 전이거나 제품이 지정되지 않음)" $BIN CVE-2025-20002 -info
check "info: victim action"  "피해자 행동"           $BIN CVE-2025-20002 -info
check "info: unscored"       "아직 판단할 수 없음"   $BIN CVE-2026-10010 -info
check "info: disclaimer"     "'공격자 OS' 항목이 없습니다" $BIN CVE-2026-10000 -info
check "info: status"         "Analyzed - 분석 완료"  $BIN CVE-2025-20004 -info
check "info: CNA"            "psirt@example.com"     $BIN CVE-2025-20004 -info
check "info: cve tag"        "disputed - 취약점 여부에 이의" $BIN CVE-2025-20004 -info
check "info: KEV listed"     "등재됨 - 실제 공격에 악용된 것으로 CISA가 확인" $BIN CVE-2025-20004 -info
check "info: KEV date"       "2025-02-10"            $BIN CVE-2025-20004 -info
check "info: KEV not listed" "미등재 (출처: NVD) - 미등재가 '악용되지 않음'을 뜻하지는 않음" $BIN CVE-2026-10000
check "info: all scores"     "v3.1 Primary        : 8.1 HIGH  (nvd@nist.gov)" $BIN CVE-2025-20004
check_not "subscores not duplicated" "악용성 2.2 / 영향"   $BIN CVE-2025-20004
check "info: v2 score"       "v2.0 Primary        : 7.5 HIGH" $BIN CVE-2025-20004 -info
check "poc: exploit-db ref"  "PoC/익스플로잇      : https://www.exploit-db.com/exploits/50000" $BIN CVE-2025-20004 -info
check "poc: exploit-db label" "Exploit-DB [NVD:Exploit]" $BIN CVE-2025-20004 -info
check "poc: github by host"  "https://github.com/someone/CVE-2025-20004-poc" $BIN CVE-2025-20004 -info
check_not "poc: no github tag" "GitHub [NVD:Exploit]" $BIN CVE-2025-20004 -info
check "poc: exploit-db search" "https://www.exploit-db.com/search?cve=2025-20004" $BIN CVE-2025-20004 -info
check "poc: metasploit search" "https://www.rapid7.com/db/?q=CVE-2025-20004" $BIN CVE-2025-20004 -info
check "poc: search label"    "검색 Exploit-DB"       $BIN CVE-2025-20004 -info
check "poc: nuclei search"   "검색 Nuclei"           $BIN CVE-2025-20004 -info
check "poc: caveat"          "실제 작동하는 PoC라는 보장은 아닙니다" $BIN CVE-2025-20004 -info
check "poc: none found"      "NVD 참고 링크 중 PoC/익스플로잇 사이트로 보이는 것 없음" $BIN CVE-2026-10005
check "info: patch ref"      "패치                : https://example.com/patch" $BIN CVE-2025-20004 -info
check "info: analyst note"   "debug interface"       $BIN CVE-2025-20004 -info
check "info: firmware update" "router firmware (1.2 sp1)" $BIN CVE-2025-20004 -info
check "info: hw platform"    "[하드웨어] examplecorp rt-100" $BIN CVE-2025-20004 -info
check "info: ZDI stays in meta" "zerodayinitiative.com/advisories/ZDI-25-001" $BIN CVE-2025-20004 -info
check "info: meta ref label"  "└ ZDI(권고문)"          $BIN CVE-2025-20004 -info
check "exploit ref shown once" "1"                   sh -c "$BIN CVE-2025-20004 -info | grep -c 'exploit-db.com/exploits/50000'"
check "github ref shown once" "1"                    sh -c "$BIN CVE-2025-20004 -info | grep -c 'github.com/someone/CVE-2025-20004-poc'"
check "youtube shown in meta" "youtube.com/watch"    $BIN CVE-2025-20004 -info
check "info: cwe link"       "cwe.mitre.org/data/definitions/122.html" $BIN CVE-2025-20004 -info
check_not "no dup exploit-db search in meta" "Exploit-DB 검색" $BIN CVE-2025-20004 -info
check "info: v2 modified"    "Modified - 분석 후"    $BIN CVE-2010-0001 -info

echo "# EPSS / exploit section"
check "table EPSS column"    "EPSS     PUBLISHED"    $BIN search -n 1
check "table EPSS value"     "0.04%"                 sh -c "$BIN search -n 1 | sed -n 3p"
check "table EPSS invalid !" "!"                     sh -c "$BIN search -n 2 | sed -n 4p | cut -c35-45"
check "table EPSS missing -" " -  "                  sh -c "$BIN search -n 5 | sed -n 7p | cut -c32-45"
check "table EPSS legend"    "! = 응답 값 오류"      $BIN search -n 1
check "--no-epss"            "SCORE/SEVERITY  PUBLISHED" $BIN search -n 1 --no-epss
check "info EPSS score"      "0.94431 (= 94.4310%)"  $BIN info CVE-2025-20004
check "info EPSS percentile" "EPSS 점수가 이 CVE와 같거나 낮은 CVE의 비율" $BIN info CVE-2025-20004
check "info EPSS date"       "2026-11-28  (출처: FIRST EPSS" $BIN info CVE-2025-20004
check "info EPSS missing"    "FIRST EPSS 데이터에 없음" $BIN info CVE-2025-20001
check "info EPSS invalid"    "올바르지 않아 표시하지 않음" $BIN info CVE-2026-10002
check "info EPSS bad date"   "날짜 정보 없음"        $BIN info CVE-2026-10003
check_not "unrequested id ignored" "0.99"            $BIN info CVE-2026-10005
check "EPSS failure != 0"    "조회 실패 - 점수를 알 수 없음 (0점이라는 뜻이 아님)" env MOCK_EPSS_FAIL=1 CVE_EPSS_URL=http://127.0.0.1:1/epss $BIN info CVE-2026-10000
check "search EPSS failure ?" "조회에 실패한 항목은 '?'" env CVE_EPSS_URL=http://127.0.0.1:1/epss $BIN search -n 1
check "cvss exploitability"  "CVSS v3.1 악용성    : 2.2 (최대 3.9)  Primary, nvd@nist.gov" $BIN info CVE-2025-20004
check "cvss v2 exploitability" "10.0 (최대 10.0)"    $BIN info CVE-2025-20004
check "exploit section KEV"  "CISA KEV            : 등재됨" $BIN info CVE-2025-20004
check "v4 E in exploit sect" "v4 익스플로잇 성숙도: Attacked" $BIN info CVE-2025-20004
check "KEV shown once"       "1"                     sh -c "$BIN info CVE-2025-20004 | grep -c 'CISA KEV'"
check "E shown once"         "1"                     sh -c "$BIN info CVE-2025-20004 | grep -c 'Attacked'"
check "NVD link once"        "1"                     sh -c "$BIN info CVE-2025-20004 | grep -c 'nvd.nist.gov/vuln/detail'"
check_not "no products in attack" "영향 제품"        $BIN info CVE-2026-10005

echo "# interactive shell"
shell() { printf '%s\n' "$@" | $BIN 2>&1; }
check "shell prompt"         "cve > search -n 3"     shell "search -n 3" exit
check "shell info by number" "CVE-2026-10001"        sh -c "printf 'search -n 3\ninfo 2\nexit\n' | $BIN 2>&1 | grep -A1 'cve > info 2' | tail -1"
check "shell use + info"     "cve(CVE-2026-10000) > info" shell "search -n 3" "use 1" info exit
check "shell use message"    "선택됨: CVE-2026-10000  (CVSS v3.1 9.8 CRITICAL)" shell "use CVE-2026-10000" exit
check "shell info cached"    "[악용 점수]"           shell "use CVE-2026-10000" info exit
check "shell back"           "선택된 CVE가 없습니다" shell "use CVE-2026-10000" back info exit
check "shell bad number"     "번호는 1~3 사이"        shell "search -n 3" "use 9" exit
check "shell no search yet"  "먼저 search 로 검색하세요" shell "info 1" exit
check "shell bare CVE id"    "[공격 분석]"           shell "CVE-2026-10000" exit
check "shell quoted keyword" "키워드=remote code"    shell 'search "remote code" -d 0 -n 1' exit
check "shell unclosed quote" "따옴표가 닫히지 않았습니다" shell 'search "remote' exit
check "shell unknown cmd"    "알 수 없는 명령: bogus" shell bogus exit
check "shell bad option no exit" "cve > info 1"     shell "search -n 0" "search -n 1" "info 1" exit
check "shell help"           "use <CVE-ID | #번호>"  shell help exit
check "shell EOF exits"      "cve > version"         shell version
check "shell getopt reset"   "키워드=apache"         shell "search -k openssl -n 1" "search -k apache -n 1" exit

echo "# security regressions"
check "long OS names: no crash" "공격 코드는 대상 시스템에서 실행됨" $BIN CVE-2025-20003 -info
check "escape bytes stripped" "0"                    sh -c "$BIN CVE-2025-20003 -info | LC_ALL=C grep -c \"\$(printf '\\033')\""
check "BEL stripped"         "0"                     sh -c "$BIN CVE-2025-20003 | LC_ALL=C grep -c \"\$(printf '\\007')\""
check "C1 CSI stripped"      "0"                     sh -c "$BIN CVE-2025-20003 | LC_ALL=C grep -c \"\$(printf '\\302\\233')\""

# redirect must not leak the API key
cat > "$TMP/redir.py" <<'EOF'
import sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
port = int(sys.argv[1])
class R(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(302); self.send_header("Location", f"http://127.0.0.1:{port+1}/x"); self.end_headers()
class E(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        print("LEAKED", self.headers.get("apiKey"), flush=True)
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"totalResults":0,"vulnerabilities":[]}')
threading.Thread(target=HTTPServer(("127.0.0.1", port + 1), E).serve_forever, daemon=True).start()
HTTPServer(("127.0.0.1", port), R).serve_forever()
EOF
python3 -I "$TMP/redir.py" $((PORT+10)) > "$TMP/redir.out" 2>&1 & RPID=$!
sleep 1
check "redirect refused"     "리다이렉트 응답 - 보안상 따라가지 않습니다" env CVE_API_URL="http://127.0.0.1:$((PORT+10))/x" NVD_API_KEY=SECRETKEY-1234 $BIN CVE-2021-44228
check_not "api key not leaked" "LEAKED"              cat "$TMP/redir.out"

echo "# misc"
check "invalid key error"    "HTTP 404"              env NVD_API_KEY=bad-key-0000 $BIN search -n 1
check "server message shown" "서버 응답 메시지: Invalid apiKey" env NVD_API_KEY=bad-key-0000 $BIN search -n 1
check "remove key"           "삭제했습니다"            $BIN config remove
check "watch removed (cli)"  "알 수 없는 명령: watch" $BIN watch
check "watch removed (shell)" "알 수 없는 명령: watch" shell watch exit
check_not "watch not in help" "watch"               $BIN help

echo "---- $pass passed, $fail failed"
[ "$fail" -eq 0 ]
