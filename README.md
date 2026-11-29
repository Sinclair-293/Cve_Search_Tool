
# made by ai
왜만들었는가? = 한국어로된 cve검색기를 못찾아서 공부목적으로 제작
## this code use nvd api

# cve-tool

It is a C-language CVE lookup tool that uses NVD (National Vulnerability Database) API 2.0 and FIRST EPSS.

## build & install

```sh
# Ubuntu / Debian / WSL
sudo apt install build-essential libcurl4-openssl-dev libcjson-dev libreadline-dev
# macOS (Homebrew)
brew install curl cjson readline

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

Table Items:
- `EPSS`: Estimation of the probability of abuse activity within 30 days (FIRST). `-` = No EPSS data, `? ` = Inquiry failure, `! ` = Response value error.
Inquiry failures/errors are not marked as **0 points.** Very small values that are not 0 are `<0.01%`.
- `Route`: CVSS attack path (remote/adjacent/local/physical)
- `TYPE`: NVD CWE standard type (UAF, OOB-Write, SQLi ...). If there is no CWE and it is marked with explanatory words, `*`

## CVE Information (info)

`info` shows all the information in one place. The source is indicated in each section, and one piece of information appears in only one section.


How to read misused scores

| Indicator | Meaning | Caution |
|------|------|------|
| EPSS Score | Estimates of the probability that actual abuse activities will be observed within the next 30 days (0~1) | Predicted value and different indicators from severity (CVSS) |
| EPSS percentile | The ratio of CVEs with EPSS scores equal to or lower than this CVE | |
| 