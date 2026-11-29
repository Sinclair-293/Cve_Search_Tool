
# made by ai (claude opus5.5 , 4.8)
왜 만들었는가? = 포너블을 배우다 한국어로된 cve 검색기가 필요해 제작하였습니다.

바이브코딩 제작물을 왜 올리는가? = 솔직히 좋다고는 못하겠습니다. 그러나 누군가 혹시 필요한사람이 있다면 쓸수있도록 배포하고자 합니다.

## this code use nvd api

# cve-tool

It is a C-language CVE lookup tool that uses NVD (National Vulnerability Database) API 2.0 and FIRST EPSS.

## build & install

```sh
# Ubuntu / Debian / WSL

git clone https://github.com/sinclair-sec/Cve_Search_Tool.git

sudo apt install build-essential 

libcurl4-openssl-dev libcjson-dev libreadline-dev

make

sudo make install      # /usr/local/bin/cve
```

If there is `libreadline-dev`, the arrow key history and Tab autocomplete will be enabled in the shell (it can be built without it). To turn it off, `make READLINE=0`).

## API key setting

### setting
cve config set-key            # key input
cve config show               # Check the saved key
cve config remove             # Delete the stored key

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



