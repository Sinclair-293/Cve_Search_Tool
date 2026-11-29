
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
