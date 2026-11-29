
made by AI 
It is JUST BACK-UP




# cve-tool

NVD(National Vulnerability Database) API 2.0을 사용하는 C 언어 기반 CVE 검색 CLI 도구입니다.
API 키를 한 번 저장해 두면 `cve search` 명령으로 최신 CVE를 **키워드 검색**, **최신순 / 위험도순 정렬**로 조회할 수 있습니다.

## 빌드 & 설치

의존성: `libcurl`, `libcjson`

```sh
# Ubuntu / Debian
sudo apt install build-essential libcurl4-openssl-dev libcjson-dev
# macOS (Homebrew)
brew install curl cjson

make
sudo make install      # /usr/local/bin/cve
```

## API 키 등록

API 키 발급: https://nvd.nist.gov/developers/request-an-api-key

```sh
cve config set-key <API_KEY>   # 인자로 저장
cve config set-key             # 프롬프트로 입력 (화면에 표시되지 않음, 셸 히스토리에 남지 않음)
cve config show                # 저장된 키 확인 (마스킹 표시)
cve config remove              # 키 삭제
```

키는 `~/.config/cve-tool/config` (또는 `$XDG_CONFIG_HOME/cve-tool/config`)에 권한 `600`으로 저장됩니다.
환경변수 `NVD_API_KEY`가 있으면 저장된 키보다 우선합니다. 키 없이도 동작하지만 NVD 요청 한도가 낮습니다(30초당 5회 → 키 사용 시 50회).

## 검색

```sh
cve search                                  # 최근 30일 CVE, 최신순 20개
cve search -k openssl                       # 키워드 검색
cve search apache log4j                     # 위치 인자도 키워드로 사용
cve search -k "remote code execution" -s severity -n 10   # 위험도순
cve search -s severity -d 7 -l critical     # 최근 7일 CRITICAL만
cve search -k chrome -d 0                   # 기간 제한 없이 검색
cve search -n 5 -v                          # 설명 전체 + CVSS 벡터 출력
cve show CVE-2021-44228                     # 단일 CVE 상세 (CWE, 참고 링크 등)
```

| 옵션 | 설명 |
|------|------|
| `-k, --keyword <텍스트>` | 키워드 검색 (여러 단어는 모두 포함된 CVE) |
| `-s, --sort <latest\|severity>` | 정렬: 최신순(기본) / 위험도순 (`최신순`, `위험도순`도 가능) |
| `-l, --level <critical\|high\|medium\|low>` | CVSS v3 위험도 필터 |
| `-d, --days <N>` | 최근 N일 내 공개된 CVE (기본 30, `0` = 전체 기간) |
| `-n, --limit <N>` | 출력 개수 (기본 20) |
| `-m, --max-fetch <N>` | 정렬 대상으로 수집할 최대 건수 (기본 5000) |
| `-v, --verbose` | 설명 전체 출력 |
| `--no-color` | 색상 끄기 (`NO_COLOR` 환경변수도 지원) |

## 공격 경로 분석 (어떻게 발생하는가)

`cve show <ID>` 또는 `cve search -v` 에서 각 CVE가 **어떤 경로로, 어떤 방식으로** 공격되는지 한글로 풀어서 보여줍니다.

```
공격 분석 (어떻게 발생하는가)
  ▶ 원격의 공격자가 인증 없이, 사용자 개입 없이 원격 코드 실행/안전하지 않은 역직렬화 취약점을 악용해 시스템을 완전히 장악할 수 있음 (정보 유출·변조·서비스 중단)
  공격 경로       : 네트워크 (인터넷 등 원격에서 공격 가능)
  공격 복잡도     : 낮음 (쉽게 재현 가능)
  필요 권한       : 없음 (로그인 불필요)
  사용자 상호작용 : 불필요 (자동으로 공격 가능)
  영향 범위       : 변경됨 (취약 컴포넌트 밖의 시스템까지 영향)
  피해 영향       : 기밀성 높음 / 무결성 높음 / 가용성 높음
  공격 유형       : 원격 코드 실행, 안전하지 않은 역직렬화
  발생 원인(CWE)  : CWE-502 신뢰할 수 없는 데이터 역직렬화
  영향 제품       : apache log4j (2.0.1 이상 ~ 2.12.2 미만)
```

- **공격 경로 / 복잡도 / 권한 / 사용자 상호작용 / 피해 영향**: CVSS 벡터(v4.0, v3.x, v2)를 해석한 결과
- **공격 유형**: 설명문 키워드(RCE, SQL injection 등)와 CWE에서 추론
- **발생 원인(CWE)**: 주요 CWE 약 80개를 한글 이름으로 표시
- **영향 제품**: NVD의 CPE 정보에서 취약한 제품과 버전 범위 추출

검색 결과 표에도 `경로`(원격/인접/로컬/물리)와 `TYPE`(RCE, SQLi, XSS, Overflow, UAF, DoS ...) 열이 표시됩니다.

## 상세 정보 (`-info`)

```sh
cve CVE-2024-3400 -info        # 또는: cve show CVE-2024-3400 --info
cve CVE-2024-3400              # -info 없이 ID만 쓰면 show 와 동일
```

`-info` 는 다음을 모두 보여줍니다. **각 항목마다 출처를 표시**하며, NVD에 없는 내용을 사실처럼 만들어내지 않습니다.

| 섹션 | 내용 | 출처 |
|------|------|------|
| 공격 분석 | 공격 경로·복잡도·권한·사용자 상호작용·범위·영향, v4 의 전제조건(AT)/후속 시스템 영향/익스플로잇 성숙도(E)/자동화(AU) | CVSS 벡터를 **버전별 공식 정의**(v2 / v3.x / v4.0)로 해석 |
| 원인 CWE | CWE 번호 + MITRE 공식 명칭 한글화, 메모리 손상 계열은 개념 한 줄 + `메모리 안전성` 분류 | NVD weaknesses |
| 설명문 표현 | `"use-after-free" → 해제 후 사용` 처럼 **일치한 원문 그대로** 표시 | 설명문 단어 일치 (원문 확인 필요 표시) |
| 피해(대상) 시스템 | 취약한 OS / 소프트웨어 / 하드웨어 + 버전 범위, 함께 있어야 하는 플랫폼(running on/with), CPE target_sw | NVD CPE 구성 |
| 설명문에 언급된 OS | 설명문에 나온 OS 단어를 **원문 표기 그대로** | 설명문 (영향 여부는 원문 확인) |
| 가해(공격자) 측 조건 | 공격자 위치, 필요 권한, 피해자 행동, 로컬 공격이면 공격 코드가 실행되는 대상 OS | CVSS 정의 (CVE에는 공격자 OS 항목이 없음을 명시) |
| 상태 | 분석 상태(Analyzed, Awaiting Analysis, Rejected …), CVE 등록 기관(CNA), CVE 태그(disputed 등) | NVD |
| CISA KEV | 실제 악용 확인 여부, 등재일, 조치 기한, 필요 조치 | NVD (CISA KEV 필드) |
| CVSS 점수 전체 | 버전별·기관별 모든 점수 (NVD Primary / CNA Secondary), 악용성·영향 하위 점수, 벡터 | NVD |
| 참고 링크 | 익스플로잇/PoC, 패치, 완화, 제조사 권고 등 **NVD 태그별로 분류** | NVD references |
| 조사용 링크 | NVD, CVE.org, CWE 정의, Exploit-DB 검색, GitHub 검색 | 검색 링크 (결과는 직접 확인) |

정확성 원칙:
- CVSS 버전마다 같은 글자의 의미가 다른 것을 구분합니다 (예: v3 `S` = 범위(Scope), v4 `S` = 안전(Safety); v4 `AC:H` = ASLR/DEP 등 보안 기법 우회 필요).
- CPE 버전 `*` 는 `모든 버전(*)`, `-` 는 `버전 구분 없음(-)` 으로 구분합니다.
- 제품명은 알려진 이름만 보기 좋게 바꾸고, 나머지는 CPE 표기 그대로 보여줍니다.
- 검색 결과 표의 `TYPE` 은 NVD CWE 기준이며, CWE가 없어 설명문 단어로 표시한 경우 `*` 가 붙습니다.

## 보안

외부(NVD/CNA) 데이터를 다루는 도구이므로 다음을 적용했습니다.

- **터미널 이스케이프 차단**: 설명·링크 등 모든 외부 문자열에서 제어 문자(C0, DEL, C1), 잘못된 UTF-8, 양방향(bidi) 재배열 문자를 제거
- **API 키 보호**: 리다이렉트를 따라가지 않음(커스텀 헤더 유출 방지), HTTP(S) 외 프로토콜 차단, TLS 검증 강제, 키 형식 검증(헤더 CRLF 인젝션 방지)
- **설정 파일**: 디렉터리 0700 / 파일 0600, 심볼릭 링크를 따라가지 않는 임시 파일(`O_EXCL|O_NOFOLLOW`) 후 원자적 rename
- **메모리 안전**: 모든 문자열 누적을 경계 검사 함수로 처리, 응답 크기 제한(256MiB), 수집 건수 상한
- **빌드 하드닝**: `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`
- 테스트: AddressSanitizer/UBSan, `_FORTIFY_SOURCE=3`, `gcc -fanalyzer`, cppcheck 로 검사

## 실시간 감시 (watch)

주기적으로 NVD를 확인하다가 **새로 공개된 CVE만** 표시합니다. 이미 본 CVE는 다시 표시하지 않습니다.

```sh
cve watch                                 # 5분마다 전체 새 CVE 감시 (시작 시 최근 24시간 표시)
cve watch -l critical -b                  # CRITICAL만 + 발견 시 알림음
cve watch -k "fortinet" -i 600 -o fortinet.log   # 10분 주기, 파일에도 기록
cve watch --since 0                       # 기존 것은 표시하지 않고 지금부터 새로 나오는 것만
cve watch --once -l critical -o crit.log  # 한 번만 확인 (cron 등록용)
```

| 옵션 | 설명 |
|------|------|
| `-k`, `-l`, `-v` | search 와 동일 (키워드, 위험도, 상세 분석) |
| `-i, --interval <초>` | 확인 주기 (기본 300초) |
| `--since <시간>` | 시작 시 최근 N시간 CVE 표시 (기본 24, `0` = 표시 안 함) |
| `-b, --bell` | 새 CVE 발견 시 터미널 알림음 |
| `-o, --log <파일>` | 새 CVE를 파일에 추가 기록 (요약·제품·링크 포함) |
| `--once` | 한 번만 확인하고 종료 |

`Ctrl+C` 로 종료합니다.

### 동작 방식

- 위험도는 CVSS **v4.0 → v3.1 → v3.0 → v2** 순으로 가장 최신 버전의 점수(NVD Primary 우선)를 사용합니다. 아직 점수가 없는 CVE는 `N/A`로 표시되고 위험도순에서 맨 뒤로 갑니다.
- NVD는 날짜 범위를 120일까지만 허용하므로, `-d`가 120보다 크면 120일 단위 구간으로 나누어 최신 구간부터 조회합니다.
- 결과가 `--max-fetch`보다 많으면 가장 최근에 공개된 N건만 수집해서 정렬합니다(안내 메시지 표시).
- 요청 한도 초과/일시 오류(403, 5xx)는 자동으로 재시도합니다.

## 테스트

네트워크 없이 로컬 mock NVD 서버(Python 3)로 테스트합니다.

```sh
make test
```

`CVE_API_URL` 환경변수로 API 엔드포인트를 바꿀 수 있습니다(테스트용).
