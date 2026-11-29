
made by AI 
It is JUST BACK-UP




# cve-tool

NVD(National Vulnerability Database) API 2.0 과 FIRST EPSS 를 사용하는 C 언어 기반 CVE 조회 도구입니다.
`cve` 만 입력하면 msfconsole 처럼 대화형 셸이 열리고, `search` → `use` → `info` 흐름으로 CVE를 조사할 수 있습니다.

## 빌드 & 설치

```sh
# Ubuntu / Debian / WSL
sudo apt install build-essential libcurl4-openssl-dev libcjson-dev libreadline-dev
# macOS (Homebrew)
brew install curl cjson readline

make
sudo make install      # /usr/local/bin/cve
```

`libreadline-dev` 가 있으면 셸에서 방향키 히스토리·Tab 자동완성이 켜집니다 (없어도 빌드됩니다. 끄려면 `make READLINE=0`).

## API 키

```sh
cve config set-key            # 키 입력 (화면에 표시되지 않음)
cve config show               # 저장된 키 확인 (마스킹)
cve config remove             # 삭제
```

키 발급: https://nvd.nist.gov/developers/request-an-api-key — `~/.config/cve-tool/config` 에 권한 600으로 저장되며,
환경변수 `NVD_API_KEY` 가 있으면 그 값이 우선합니다. 키 없이도 동작하지만 NVD 요청 한도가 낮습니다.
(EPSS 는 키가 필요 없습니다.)

## 대화형 셸 (msfconsole 방식)

```
$ cve
cve > search -k openssl -s severity -n 5
   # CVE ID           SCORE/SEVERITY  EPSS     PUBLISHED   경로  TYPE   DESCRIPTION
   1 CVE-2024-xxxx      9.8 CRITICAL  12.34%   ...
cve > info 1                 # 검색 결과 번호로 바로 보기
cve > use 3                  # 3번 CVE 선택 (CVE-ID 도 가능: use CVE-2021-44228)
cve(CVE-2024-xxxx) > info    # 선택한 CVE 정보 (다시 조회하지 않고 바로 표시)
cve(CVE-2024-xxxx) > back    # 선택 해제
cve > CVE-2021-44228         # = info CVE-2021-44228
cve > watch -l critical      # 감시 (Ctrl+C 로 셸로 복귀)
cve > exit
```

| 명령 | 설명 |
|------|------|
| `search [옵션] [키워드...]` | 검색. 결과에 `#` 번호가 붙음 |
| `info <CVE-ID \| 번호>` | CVE 전체 정보 (아래 참고) |
| `use <CVE-ID \| 번호>` / `info` / `back` | CVE 선택 → `info` 만 입력해도 표시 / 선택 해제 |
| `watch [옵션]` | 새 CVE 감시 |
| `config set-key \| show \| remove` | API 키 관리 |
| `help`, `clear`, `version`, `exit` | |

- `Ctrl+C`: 진행 중인 검색/조회/감시만 중단하고 셸로 돌아옵니다. `Ctrl+D` 또는 `exit` 로 종료.
- 따옴표 지원: `search "remote code execution" -d 0`
- 명령을 파이프로 넣을 수도 있습니다: `printf 'use CVE-2021-44228\ninfo\n' | cve`

셸 없이 한 줄로도 쓸 수 있습니다: `cve search ...`, `cve info <ID>`, `cve <ID>`, `cve watch ...`, `cve config ...`

## 검색 (search)

| 옵션 | 설명 |
|------|------|
| `-k, --keyword <텍스트>` | 키워드 (여러 단어는 모두 포함된 CVE). 위치 인자도 키워드로 사용 |
| `-s, --sort <latest\|severity>` | 최신순(기본) / 위험도순 (`최신순`, `위험도순`도 가능) |
| `-l, --level <critical\|high\|medium\|low>` | CVSS v3 등급 필터 |
| `-d, --days <N>` | 최근 N일 (기본 30, `0` = 전체 기간; 120일 초과는 자동 분할 조회) |
| `-n, --limit <N>` | 표시 개수 (기본 20) |
| `-m, --max-fetch <N>` | 정렬 대상으로 수집할 최대 건수 (기본 5000) |
| `--no-epss` | EPSS 조회 생략 |

표 항목:
- `EPSS`: 30일 내 악용 활동 확률 추정 (FIRST). `-` = EPSS 데이터 없음, `?` = 조회 실패, `!` = 응답 값 오류.
  조회 실패/오류는 **0점으로 표시하지 않습니다.** 0이 아닌 아주 작은 값은 `<0.01%`.
- `경로`: CVSS 공격 경로 (원격/인접/로컬/물리)
- `TYPE`: NVD CWE 기준 유형 (UAF, OOB-Write, SQLi ...). CWE가 없어 설명문 단어로 표시한 경우 `*`

## CVE 정보 (info)

`info` 하나로 모든 정보를 보여줍니다. 각 섹션에 출처를 표시하며, 한 정보는 한 섹션에만 나옵니다.

| 섹션 | 내용 | 출처 |
|------|------|------|
| 머리말 | 대표 위험도(가장 최신 CVSS 버전, NVD Primary 우선)와 그 출처, 벡터, 공개/수정일, Rejected 경고 | NVD |
| 설명 | NVD 원문 | NVD |
| **악용 점수** | EPSS 점수·백분위·기준일 / CISA KEV 등재 여부·등재일·조치 기한 / CVSS 악용성 하위 점수(v2 최대 10.0, v3.x 최대 3.9) / v3·v4 익스플로잇 성숙도(E), v4 자동화 가능성(AU) | FIRST, NVD |
| 공격 분석 | CVSS 벡터 해석(버전별 공식 정의: v2 / v3.x / v4.0), 원인 CWE(MITRE 명칭)와 메모리 손상 계열 개념, 설명문에서 일치한 표현(원문 그대로) | CVSS 정의, NVD |
| 대상 / 공격자 | 취약한 OS·소프트웨어·하드웨어와 버전 범위, 함께 있어야 하는 플랫폼, 설명문에 언급된 OS(원문 표기), CVSS 기준 공격자 위치·필요 권한·피해자 행동 | NVD CPE, CVSS 정의 |
| 추가 정보 | 분석 상태, CVE 등록 기관, CVE 태그, 버전·기관별 모든 CVSS 점수, NVD 분석가 의견, NVD 태그별 참고 링크(익스플로잇/PoC, 패치 ...), 조사용 링크 | NVD |

### 악용 점수 읽는 법

| 지표 | 의미 | 주의 |
|------|------|------|
| EPSS 점수 | 향후 30일 안에 실제 악용 활동이 관측될 확률 추정치 (0~1) | 예측값이며 심각도(CVSS)와 다른 지표 |
| EPSS 백분위 | EPSS 점수가 이 CVE와 같거나 낮은 CVE의 비율 | |
| CISA KEV | 실제 공격에 악용된 것으로 CISA가 확인한 목록에 등재 | 미등재 ≠ 악용되지 않음 |
| CVSS 악용성 하위 점수 | 공격 조건(AV/AC/PR/UI 등)으로 계산한 값 | 실제 악용 여부와 무관, v4 에는 없음 |
| 익스플로잇 성숙도(E) | 벡터에 포함된 경우에만 표시 | NVD 벡터에는 보통 없음 |

EPSS 정의와 API 형식은 FIRST 문서(https://www.first.org/epss)에서 확인할 수 있습니다.

### 정확성 원칙
- CVSS 버전마다 같은 글자의 의미가 다른 것을 구분합니다 (v3 `S` = 범위, v4 `S` = 안전(Safety); v4 `AC:H` = ASLR/DEP 등 보안 기법 우회 필요).
- CPE 버전 `*` 는 `모든 버전(*)`, `-` 는 `버전 구분 없음(-)`. 제품명은 알려진 이름만 다듬고 나머지는 CPE 표기 그대로.
- 설명문 단어 일치·OS 언급은 원문 그대로 보여주고 "원문 확인" 안내를 붙입니다 (사실로 단정하지 않음).
- CVE/NVD 에는 "공격자 OS" 항목이 없으므로 만들어내지 않습니다.
- EPSS 응답은 CVE ID 일치, 0~1 범위, 날짜 형식을 검증하고, 어긋나면 표시하지 않습니다.

## 실시간 감시 (watch)

주기적으로 NVD를 확인해 **새로 공개된 CVE만** 표시합니다 (이미 본 CVE는 다시 표시하지 않음).

```sh
cve watch                                  # 5분마다, 시작 시 최근 24시간 표시
cve watch -l critical -b                   # CRITICAL만 + 알림음
cve watch -k fortinet -i 600 -o fortinet.log
cve watch --since 0                        # 지금부터 새로 나오는 것만
cve watch --once -l critical -o crit.log   # 한 번만 확인 (cron 용) = --count 1
```

| 옵션 | 설명 |
|------|------|
| `-k`, `-l` | search 와 동일 |
| `-i, --interval <초>` | 확인 주기 (기본 300) |
| `--since <시간>` | 시작 시 최근 N시간 표시 (기본 24, `0` = 표시 안 함) |
| `-c, --count <N>` / `--once` | N번 확인 후 종료 / 1번 |
| `-b, --bell` | 새 CVE 발견 시 알림음 |
| `-o, --log <파일>` | 새 CVE를 파일에 기록 |

새 CVE는 대개 EPSS 점수가 아직 없어서(EPSS는 매일 갱신) watch 표에는 EPSS 열을 넣지 않았습니다. `info <CVE-ID>` 로 확인하세요.

## 보안

외부(NVD/CNA) 데이터를 다루는 도구이므로 다음을 적용했습니다.

- **터미널 이스케이프 차단**: 설명·링크 등 모든 외부 문자열에서 제어 문자(C0, DEL, C1), 잘못된 UTF-8, 양방향(bidi) 재배열 문자를 제거
- **API 키 보호**: 리다이렉트를 따라가지 않음(커스텀 헤더 유출 방지), HTTP(S) 외 프로토콜 차단, TLS 검증 강제, 키 형식 검증(헤더 CRLF 인젝션 방지)
- **설정 파일**: 디렉터리 0700 / 파일 0600, 심볼릭 링크를 따라가지 않는 임시 파일(`O_EXCL|O_NOFOLLOW`) 후 원자적 rename
- **메모리 안전**: 모든 문자열 누적을 경계 검사 함수로 처리, 응답 크기 제한(256MiB), 수집 건수 상한
- **빌드 하드닝**: `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`
- 테스트: AddressSanitizer/UBSan, `_FORTIFY_SOURCE=3`, `gcc -fanalyzer`, cppcheck 로 검사

## 테스트

네트워크 없이 로컬 mock 서버(NVD + EPSS 형식, Python 3)로 테스트합니다.

```sh
make test
```

`CVE_API_URL`, `CVE_EPSS_URL` 환경변수로 API 주소를 바꿀 수 있습니다(테스트용).
