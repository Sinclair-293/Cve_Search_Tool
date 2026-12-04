
## this code use nvd api

# cve-tool

It is a C-language CVE lookup tool that uses NVD (National Vulnerability Database) API 2.0 and FIRST EPSS.

## 설치 (Installation)

### 1. 의존성 설치

**Ubuntu / Debian / WSL**
```sh
sudo apt update
sudo apt install -y build-essential pkg-config git \
    libcurl4-openssl-dev libcjson-dev libreadline-dev
```

**Fedora / RHEL**
```sh
sudo dnf install -y gcc make pkgconf-pkg-config git \
    libcurl-devel cjson-devel readline-devel
```

**Arch Linux**
```sh
sudo pacman -S --needed base-devel git curl cjson readline
```

**macOS (Homebrew)**
```sh
brew install curl cjson readline pkg-config
```

> `libreadline-dev`는 선택 사항입니다. 있으면 셸에서 방향키 히스토리와 Tab 자동완성이 켜지고, 없어도 빌드됩니다. 강제로 끄려면 `make READLINE=0`.

### 2. 빌드 & 설치

```sh
git clone https://github.com/Sinclair-293/Cve_Search_Tool.git
cd Cve_Search_Tool
make                  # ./cve 생성
sudo make install     # /usr/local/bin/cve 로 설치
```

- 다른 경로에 설치: `make install PREFIX=$HOME/.local` (이 경우 `sudo` 불필요, `~/.local/bin`이 `PATH`에 있어야 함)
- 테스트 실행: `make test`
- 삭제: `sudo make uninstall`

### 3. 확인

```sh
cve version
```

### 4. NVD API 키 등록 (권장)

키 없이도 동작하지만 NVD 요청 제한이 훨씬 빡빡합니다. 키는 https://nvd.nist.gov/developers/request-an-api-key 에서 무료로 발급받을 수 있습니다.

```sh
cve config set-key    # 키 입력 → ~/.config/cve-tool/ 에 저장
```

또는 환경변수로 지정 (저장된 키보다 우선):
```sh
export NVD_API_KEY=your-key-here
```

## API key setting

### setting
```sh
cve config set-key            # key input
cve config show               # Check the saved key
cve config remove             # Delete the stored key
```

###
| Command | Explanation |
|------|------|
| `search [options] [keyword...]` | Search. The result is `#` numbered |
| `info <CVE-ID \| Number>` | Full CVE Information (see below) |
| `use <CVE-ID \| Number>` / `info` / `back` | CVE selection → Display / Unselect `info` alone |
| `config set-key \| show \| remove` | API key management |
| `help`, `clear`, `version`, `exit` | |

- `Ctrl+C`: It only stops ongoing searches/inquiries and returns to the shell. `Ctrl+D` or `exit`.
- Quotation Mark Support: `search "remote code execution" -d 0`
- Commands can also be inserted into the pipe: `printf 'use CVE-2021-44228\ninfo\n' | cve`

It can be written in one line without a shell: `cve search ...`, `cve info <ID>`, `cve <ID>`, `cve config ...`

## Search

| Options | Explanation |
|------|------|
| `-k, --keyword <text>` | Keyword (CVE that includes multiple words). Location factors are also used as keywords |
| `-s, --sort <latest\|severity>` | In order of the latest (basic) / In order of risk (`in order of the latest`, `in order of risk` also possible) |
| `-l, --level <critical\|high\|medium\|low>` | CVSS v3 grade filter |
| `-d, --days <N>` | Recent N days (basic 30, `0` = total period; automatic split-up inquiry for those exceeding 120 days) |
| `-n, --limit <N>` | Number of marks (basic 20) |
| `-m, --max-fetch <N>` | Maximum number of cases to be collected for sorting (basic 5000) |
| `-no-epss` | EPSS inquiry omitted |

## CVE Information (info)

`info` shows all the information in one place. The source is indicated in each section, and one piece of information appears in only one section.



