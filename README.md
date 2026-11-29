
#made by ai

this code use nvd api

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

###setting
cve config set-key            # 키 입력 
cve config show               # 저장된 키 확인
cve config remove             # 저장된 키 삭제


| 명령 | 설명 |
|------|------|
| `search [옵션] [키워드...]` | 검색. 결과에 `#` 번호가 붙음 |
| `info <CVE-ID \| 번호>` | CVE 전체 정보 (아래 참고) |
| `use <CVE-ID \| 번호>` / `info` / `back` | CVE 선택 → `info` 만 입력해도 표시 / 선택 해제 |
| `config set-key \| show \| remove` | API 키 관리 |
| `help`, `clear`, `version`, `exit` | |

- `Ctrl+C`: 진행 중인 검색/조회만 중단하고 셸로 돌아옵니다. `Ctrl+D` 또는 `exit` 로 종료.
- 따옴표 지원: `search "remote code execution" -d 0`
- 명령을 파이프로 넣을 수도 있습니다: `printf 'use CVE-2021-44228\ninfo\n' | cve`

셸 없이 한 줄로도 쓸 수 있습니다: `cve search ...`, `cve info <ID>`, `cve <ID>`, `cve config ...`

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


### 악용 점수 읽는 법

| 지표 | 의미 | 주의 |
|------|------|------|
| EPSS 점수 | 향후 30일 안에 실제 악용 활동이 관측될 확률 추정치 (0~1) | 예측값이며 심각도(CVSS)와 다른 지표 |
| EPSS 백분위 | EPSS 점수가 이 CVE와 같거나 낮은 CVE의 비율 | |
| CISA KEV | 실제 공격에 악용된 것으로 CISA가 확인한 목록에 등재 | 미등재 ≠ 악용되지 않음 |
| CVSS 악용성 하위 점수 | 공격 조건(AV/AC/PR/UI 등)으로 계산한 값 | 실제 악용 여부와 무관, v4 에는 없음 |
| 익스플로잇 성숙도(E) | 벡터에 포함된 경우에만 표시 | NVD 벡터에는 보통 없음 |


