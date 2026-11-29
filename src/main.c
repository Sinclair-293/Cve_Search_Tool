#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "analysis.h"
#include "config.h"
#include "nvd.h"

#include <ctype.h>
#include <signal.h>
#include <time.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#define CVE_TOOL_VERSION "1.1.0"

/* ---------- colors ---------- */

static int use_color = 0;

#define C_RESET  (use_color ? "\033[0m" : "")
#define C_BOLD   (use_color ? "\033[1m" : "")
#define C_DIM    (use_color ? "\033[2m" : "")
#define C_CYAN   (use_color ? "\033[36m" : "")

static const char *sev_color(const char *sev)
{
    if (!use_color)
        return "";
    if (strcasecmp(sev, "CRITICAL") == 0) return "\033[1;97;41m";
    if (strcasecmp(sev, "HIGH") == 0)     return "\033[1;31m";
    if (strcasecmp(sev, "MEDIUM") == 0)   return "\033[1;33m";
    if (strcasecmp(sev, "LOW") == 0)      return "\033[1;32m";
    return "\033[2m";
}

static int term_width(void)
{
    struct winsize ws;
    const char *cols = getenv("COLUMNS");
    if (cols && *cols) {
        char *end;
        long v = strtol(cols, &end, 10);
        if (*end == '\0' && v > 20)
            return v > 1000 ? 1000 : (int)v;
    }
    if (isatty(STDOUT_FILENO) && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 20)
        return ws.ws_col > 1000 ? 1000 : ws.ws_col;
    return 120;
}

/* ---------- usage ---------- */

static void usage_main(void)
{
    printf(
        "cve - NVD 기반 CVE 검색 CLI 도구 (v" CVE_TOOL_VERSION ")\n\n"
        "사용법:\n"
        "  cve config set-key [API_KEY]   NVD API 키 저장 (생략 시 입력 프롬프트)\n"
        "  cve config show                저장된 API 키 확인 (마스킹)\n"
        "  cve config remove              저장된 API 키 삭제\n"
        "  cve search [옵션] [키워드...]   CVE 검색\n"
        "  cve show <CVE-ID>              특정 CVE 상세 정보 + 공격 경로 분석\n"
        "  cve <CVE-ID> -info             대상 OS·버전, 공격자 조건, KEV, 전체 CVSS, 익스플로잇 링크\n"
        "  cve watch [옵션] [키워드...]    새 CVE 실시간 감시 (주기적으로 확인)\n"
        "  cve help                       도움말\n\n"
        "검색 옵션:\n"
        "  -k, --keyword <텍스트>   키워드 검색 (예: \"apache log4j\")\n"
        "  -s, --sort <방식>        정렬: latest(최신순, 기본) | severity(위험도순)\n"
        "  -l, --level <등급>       위험도 필터: critical | high | medium | low\n"
        "  -d, --days <N>          최근 N일 내 공개된 CVE (기본 30, 0 = 기간 제한 없음)\n"
        "  -n, --limit <N>         출력 개수 (기본 20)\n"
        "  -m, --max-fetch <N>     최대 수집 건수 (기본 5000)\n"
        "  -v, --verbose           설명 전체 출력\n"
        "      --no-color          색상 끄기\n\n"
        "감시(watch) 옵션: -k, -l, -v 는 search 와 동일\n"
        "  -i, --interval <초>     확인 주기 (기본 300초 = 5분)\n"
        "      --since <시간>      처음 시작 시 최근 N시간 CVE 표시 (기본 24, 0 = 표시 안 함)\n"
        "  -b, --bell              새 CVE 발견 시 터미널 알림음\n"
        "  -o, --log <파일>        새 CVE를 파일에 기록\n"
        "      --once              한 번만 확인하고 종료 (cron 용)\n\n"
        "표 항목: 경로 = CVSS 공격 경로(원격/인접/로컬/물리), TYPE = NVD CWE 기준 유형\n"
        "         (* 표시 = CWE가 없어 설명문 단어 일치로 표시한 것)\n\n"
        "예시:\n"
        "  cve config set-key 1234abcd-....\n"
        "  cve search                          # 최근 30일 최신 CVE 20개\n"
        "  cve search -k openssl               # 키워드 검색 (최신순)\n"
        "  cve search -k \"remote code\" -s severity -n 10\n"
        "  cve search -s severity -d 7 -l critical\n"
        "  cve show CVE-2021-44228\n"
        "  cve CVE-2024-3400 -info             # 대상 OS/버전 + 공격자 환경\n"
        "  cve watch -l critical -b            # CRITICAL 새 CVE 감시 + 알림음\n"
        "  cve watch -k \"fortinet\" -i 600 -o fortinet.log\n\n"
        "API 키 발급: https://nvd.nist.gov/developers/request-an-api-key\n"
        "환경변수 NVD_API_KEY 가 설정되어 있으면 저장된 키보다 우선합니다.\n");
}

/* ---------- config command ---------- */

static struct termios saved_tty;
static volatile sig_atomic_t tty_saved = 0;

static void restore_tty_and_exit(int sig)
{
    if (tty_saved)
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_tty); /* async-signal-safe */
    if (write(STDERR_FILENO, "\n", 1) < 0) { /* nothing else to do */ }
    _exit(128 + sig);
}

static int read_hidden(const char *prompt, char *buf, size_t len)
{
    struct termios noecho;
    struct sigaction sa, old_int, old_term;
    int tty = isatty(STDIN_FILENO);
    size_t n;

    fputs(prompt, stderr);
    fflush(stderr);
    if (tty && tcgetattr(STDIN_FILENO, &saved_tty) == 0) {
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = restore_tty_and_exit;
        sigaction(SIGINT, &sa, &old_int);
        sigaction(SIGTERM, &sa, &old_term);
        tty_saved = 1;
        noecho = saved_tty;
        noecho.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho);
    } else {
        tty = 0;
    }
    if (!fgets(buf, (int)len, stdin))
        buf[0] = '\0';
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_tty);
        tty_saved = 0;
        sigaction(SIGINT, &old_int, NULL);
        sigaction(SIGTERM, &old_term, NULL);
        fputc('\n', stderr);
    }
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
        buf[--n] = '\0';
    return n > 0 ? 0 : -1;
}

static int cmd_config(int argc, char **argv)
{
    char key[256], path[1100];

    if (argc < 2) {
        fprintf(stderr, "사용법: cve config <set-key|show|remove>\n");
        return 1;
    }
    if (strcmp(argv[1], "set-key") == 0 || strcmp(argv[1], "set") == 0) {
        if (argc >= 3) {
            snprintf(key, sizeof key, "%s", argv[2]);
        } else if (read_hidden("NVD API 키를 입력하세요: ", key, sizeof key) != 0) {
            fprintf(stderr, "오류: API 키가 입력되지 않았습니다.\n");
            return 1;
        }
        if (!config_valid_key(key)) {
            fprintf(stderr, "오류: 올바르지 않은 API 키 형식입니다.\n");
            return 1;
        }
        if (config_save_key(key) != 0) {
            perror("오류: 설정 파일 저장 실패 (설정 디렉터리 권한/소유자 확인)");
            return 1;
        }
        config_path(path, sizeof path);
        printf("API 키가 저장되었습니다: %s (권한 600)\n", path);
        return 0;
    }
    if (strcmp(argv[1], "show") == 0) {
        size_t n;
        if (config_load_key(key, sizeof key) != 0) {
            printf("저장된 API 키가 없습니다. 'cve config set-key' 로 등록하세요.\n");
            return 1;
        }
        n = strlen(key);
        config_path(path, sizeof path);
        printf("설정 파일 : %s\n", path);
        printf("API 키    : %.4s%s%s\n", key, n > 8 ? "****************" : "****",
               n > 8 ? key + n - 4 : "");
        if (getenv("NVD_API_KEY") && *getenv("NVD_API_KEY"))
            printf("(환경변수 NVD_API_KEY 값이 사용 중입니다)\n");
        return 0;
    }
    if (strcmp(argv[1], "remove") == 0 || strcmp(argv[1], "delete") == 0) {
        if (config_remove() != 0) {
            printf("삭제할 API 키가 없습니다.\n");
            return 1;
        }
        printf("저장된 API 키를 삭제했습니다.\n");
        return 0;
    }
    fprintf(stderr, "알 수 없는 config 명령: %s\n", argv[1]);
    return 1;
}

/* ---------- sorting ---------- */

static int cmp_latest(const void *a, const void *b)
{
    const cve_t *x = a, *y = b;
    int r = strcmp(y->published, x->published);
    return r ? r : strcmp(y->id, x->id);
}

static int cmp_severity(const void *a, const void *b)
{
    const cve_t *x = a, *y = b;
    if (x->score != y->score)
        return x->score < y->score ? 1 : -1;
    return cmp_latest(a, b);
}

/* ---------- output ---------- */

/* Copy at most `max` display columns of (already sanitized) UTF-8 text,
 * collapsing whitespace; "..." marks truncation and never splits a character. */
static void clip_utf8(const char *src, char *dst, size_t dstlen, int max)
{
    const unsigned char *s = (const unsigned char *)src;
    size_t o = 0, cut = 0;      /* cut: byte offset where "..." would go */
    int cols = 0, space = 0, cut_cols = 0;

    if (dstlen < 8 || max < 4) {
        if (dstlen)
            dst[0] = '\0';
        return;
    }
    while (*s) {
        size_t clen = 1, k;
        int w = 1;
        if (*s == ' ') {
            space = 1;
            s++;
            continue;
        }
        if (*s >= 0xF0) clen = 4, w = 2;
        else if (*s >= 0xE0) clen = 3, w = (*s == 0xE2) ? 1 : 2;
        else if (*s >= 0xC0) clen = 2;
        for (k = 1; k < clen; k++)
            if (!s[k]) { clen = k; break; }
        if (space && o > 0)
            w += 1;
        if (cols + w > max || o + clen + 2 >= dstlen) {
            /* back off to make room for "..." (3 columns) */
            o = cut;
            cols = cut_cols;
            if (o + 4 <= dstlen) {
                memcpy(dst + o, "...", 3);
                o += 3;
            }
            break;
        }
        if (space && o > 0)
            dst[o++] = ' ';
        space = 0;
        memcpy(dst + o, s, clen);
        o += clen;
        s += clen;
        cols += w;
        if (cols <= max - 3) {
            cut = o;
            cut_cols = cols;
        }
    }
    dst[o] = '\0';
}

static void print_wrapped(const char *text, int indent, int width)
{
    int col = indent, avail = width - indent;
    const char *p = text;

    if (avail < 20)
        avail = 20;
    printf("%*s", indent, "");
    while (*p) {
        const char *w;
        int wl;
        while (*p == ' ' || *p == '\n' || *p == '\t' || *p == '\r')
            p++;
        if (!*p)
            break;
        w = p;
        while (*p && *p != ' ' && *p != '\n' && *p != '\t' && *p != '\r')
            p++;
        wl = (int)(p - w);
        if (col > indent && col + 1 + wl > indent + avail) {
            printf("\n%*s", indent, "");
            col = indent;
        } else if (col > indent) {
            putchar(' ');
            col++;
        }
        fwrite(w, 1, (size_t)wl, stdout);
        col += wl;
    }
    putchar('\n');
}

static void print_score(const cve_t *c)
{
    char sev[16];
    if (c->score < 0) {
        printf("%s  N/A        %s", C_DIM, C_RESET);
        return;
    }
    snprintf(sev, sizeof sev, "%s", c->severity);
    printf("%s %4.1f %-8s%s", sev_color(c->severity), c->score, sev, C_RESET);
}

#define COLS_FIXED (16 + 1 + 15 + 1 + 10 + 2 + 4 + 2 + 12 + 2)

static int table_has_guess = 0;

static void print_row(const cve_t *c, int desc_w)
{
    char buf[4096];
    printf("%s%-16s%s ", C_CYAN, c->id, C_RESET);
    print_score(c);
    printf(" %-10.10s  ", c->published);
    {
        int guess = 0;
        char tag[16];
        const char *t = analysis_type_tag(c, &guess);
        snprintf(tag, sizeof tag, "%.10s%s", t, guess ? "*" : "");
        table_has_guess |= guess;
        analysis_print_pad(analysis_vector_short(c), 4);
        printf("  %-12s  ", tag);
    }
    clip_utf8(c->description, buf, sizeof buf, desc_w);
    printf("%s\n", buf);
}

static void print_verbose_body(const cve_t *c, int width)
{
    print_wrapped(c->description, 4, width);
    printf("\n");
    analysis_print(c, 4, 5);
    if (c->vector[0])
        printf("    %sCVSS v%s: %s%s\n", C_DIM, c->cvss_version, c->vector, C_RESET);
    printf("    %shttps://nvd.nist.gov/vuln/detail/%s%s\n\n", C_DIM, c->id, C_RESET);
}

static void print_legend(void)
{
    printf("%s경로 = CVSS 공격 경로 / TYPE = NVD CWE 기준%s%s\n", C_DIM,
           table_has_guess ? " (* = CWE 없음, 설명문 단어 일치로 표시)" : "", C_RESET);
}

static void print_header(int desc_w)
{
    int i;
    printf("%s%-16s %-15s %-10s  ", C_BOLD, "CVE ID", "SCORE/SEVERITY", "PUBLISHED");
    analysis_print_pad("경로", 4);
    printf("  %-12s  %s%s\n", "TYPE", "DESCRIPTION", C_RESET);
    for (i = 0; i < COLS_FIXED + desc_w && i < 400; i++)
        putchar('-');
    putchar('\n');
}

static int desc_width(void)
{
    int w = term_width() - COLS_FIXED;
    return w < 20 ? 20 : w;
}

static void print_table(const cve_list_t *l, size_t limit, int verbose)
{
    int width = term_width(), desc_w = desc_width();
    size_t i;

    print_header(desc_w);
    table_has_guess = 0;
    for (i = 0; i < l->count && i < limit; i++) {
        print_row(&l->items[i], desc_w);
        if (verbose)
            print_verbose_body(&l->items[i], width);
    }
    print_legend();
}

static void detail_line(const char *label, const char *value)
{
    printf("  ");
    analysis_print_pad(label, 20);
    printf(": %s\n", value);
}

static void print_detail(const cve_t *c, int info)
{
    int width = term_width();
    size_t i;
    char buf[700];

    printf("%s%s%s\n", C_BOLD, c->id, C_RESET);
    if (strcmp(c->status, "Rejected") == 0)
        printf("  %s※ 이 CVE는 거부(Rejected)된 항목입니다 - 유효한 취약점이 아닙니다.%s\n", C_BOLD, C_RESET);
    printf("  ");
    analysis_print_pad("위험도", 20);
    printf(": ");
    print_score(c);
    if (c->score_source[0])
        printf(" %s(CVSS v%s, %s)%s", C_DIM, c->cvss_version, c->score_source, C_RESET);
    printf("\n");
    if (c->vector[0])
        detail_line("벡터", c->vector);
    snprintf(buf, sizeof buf, "%.19s", c->published);
    detail_line("공개일", buf);
    snprintf(buf, sizeof buf, "%.19s", c->modified);
    detail_line("최종 수정일", buf);
    printf("\n%s설명%s (NVD 원문)\n", C_BOLD, C_RESET);
    print_wrapped(c->description, 2, width);

    printf("\n%s공격 분석 (어떻게 발생하는가)%s\n", C_BOLD, C_RESET);
    analysis_print(c, 2, info ? 0 : 10);

    if (info) {
        printf("\n%s대상 / 공격자 정보%s\n", C_BOLD, C_RESET);
        analysis_print_platform(c, 2);
        printf("\n%s추가 정보%s\n", C_BOLD, C_RESET);
        analysis_print_info(c, 2);
        return;
    }
    if (c->nrefs) {
        printf("\n%s참고 링크%s\n", C_BOLD, C_RESET);
        for (i = 0; i < c->nrefs && i < 15; i++) {
            if (c->refs[i].tags && c->refs[i].tags[0])
                printf("  - %s %s[%s]%s\n", c->refs[i].url, C_DIM, c->refs[i].tags, C_RESET);
            else
                printf("  - %s\n", c->refs[i].url);
        }
        if (c->nrefs > 15)
            printf("  ... 외 %zu개\n", c->nrefs - 15);
    }
    printf("\n  https://nvd.nist.gov/vuln/detail/%s\n", c->id);
    printf("  %s(대상 OS·공격자 조건·KEV·전체 점수·익스플로잇 링크: cve %s -info)%s\n", C_DIM, c->id, C_RESET);
}

/* ---------- search / show ---------- */

static long parse_num(const char *s, const char *name, long min, long max)
{
    char *end;
    long v = strtol(s, &end, 10);
    if (*s == '\0' || *end != '\0' || v < min || v > max) {
        fprintf(stderr, "오류: %s 값이 올바르지 않습니다: %s (%ld~%ld)\n", name, s, min, max);
        exit(1);
    }
    return v;
}

static int load_key_or_warn(char *key, size_t len)
{
    if (config_load_key(key, len) == 0)
        return 1;
    fprintf(stderr,
            "%s경고:%s 저장된 API 키가 없습니다. 키 없이도 검색되지만 요청 속도가 크게 제한됩니다.\n"
            "      'cve config set-key <API_KEY>' 로 등록하세요.\n\n",
            use_color ? "\033[33m" : "", C_RESET);
    return 0;
}

static int cmd_search(int argc, char **argv)
{
    static const struct option opts[] = {
        { "keyword",   required_argument, NULL, 'k' },
        { "sort",      required_argument, NULL, 's' },
        { "level",     required_argument, NULL, 'l' },
        { "severity",  required_argument, NULL, 'l' },
        { "days",      required_argument, NULL, 'd' },
        { "limit",     required_argument, NULL, 'n' },
        { "max-fetch", required_argument, NULL, 'm' },
        { "verbose",   no_argument,       NULL, 'v' },
        { "no-color",  no_argument,       NULL, 'C' },
        { "help",      no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    char keyword[512] = "", key[256], level[16] = "", period[32];
    int by_severity = 0, verbose = 0, opt, has_key, i;
    long days = 30, limit = 20, max_fetch = 5000;
    nvd_query_t q;
    cve_list_t list;

    optind = 1;
    while ((opt = getopt_long(argc, argv, "k:s:l:d:n:m:vh", opts, NULL)) != -1) {
        switch (opt) {
        case 'k':
            snprintf(keyword, sizeof keyword, "%s", optarg);
            break;
        case 's':
            if (strcasecmp(optarg, "latest") == 0 || strcasecmp(optarg, "date") == 0 ||
                strcasecmp(optarg, "new") == 0 || strcmp(optarg, "최신") == 0 ||
                strcmp(optarg, "최신순") == 0) {
                by_severity = 0;
            } else if (strcasecmp(optarg, "severity") == 0 || strcasecmp(optarg, "score") == 0 ||
                       strcasecmp(optarg, "risk") == 0 || strcmp(optarg, "위험도") == 0 ||
                       strcmp(optarg, "위험도순") == 0) {
                by_severity = 1;
            } else {
                fprintf(stderr, "오류: 정렬 방식은 latest 또는 severity 입니다: %s\n", optarg);
                return 1;
            }
            break;
        case 'l': {
            static const char *lv[] = { "CRITICAL", "HIGH", "MEDIUM", "LOW" };
            size_t k;
            level[0] = '\0';
            for (k = 0; k < 4; k++)
                if (strcasecmp(optarg, lv[k]) == 0)
                    snprintf(level, sizeof level, "%s", lv[k]);
            if (!level[0]) {
                fprintf(stderr, "오류: 위험도는 critical|high|medium|low 중 하나입니다: %s\n", optarg);
                return 1;
            }
            break;
        }
        case 'd': days = parse_num(optarg, "--days", 0, 36500); break;
        case 'n': limit = parse_num(optarg, "--limit", 1, 10000); break;
        case 'm': max_fetch = parse_num(optarg, "--max-fetch", 1, 50000); break;
        case 'v': verbose = 1; break;
        case 'C': use_color = 0; break;
        case 'h': usage_main(); return 0;
        default:
            fprintf(stderr, "'cve help' 로 사용법을 확인하세요.\n");
            return 1;
        }
    }
    /* remaining positional args are joined as keyword */
    for (i = optind; i < argc; i++) {
        size_t n = strlen(keyword);
        snprintf(keyword + n, sizeof keyword - n, "%s%s", n ? " " : "", argv[i]);
    }
    if (max_fetch < limit)
        max_fetch = limit;

    has_key = load_key_or_warn(key, sizeof key);
    memset(&q, 0, sizeof q);
    q.api_key = has_key ? key : NULL;
    q.keyword = keyword[0] ? keyword : NULL;
    q.severity = level[0] ? level : NULL;
    q.days = (int)days;
    q.max_fetch = max_fetch;

    if (days)
        snprintf(period, sizeof period, "최근 %ld일", days);
    else
        snprintf(period, sizeof period, "전체");
    fprintf(stderr, "%s검색 중:%s 키워드=%s, 기간=%s, 위험도=%s, 정렬=%s\n", C_DIM, C_RESET,
            keyword[0] ? keyword : "(전체)", period, level[0] ? level : "전체",
            by_severity ? "위험도순" : "최신순");

    if (nvd_fetch(&q, &list) != 0) {
        cve_list_free(&list);
        fprintf(stderr, "검색에 실패했습니다.\n");
        return 2;
    }
    if (list.count == 0) {
        printf("검색 결과가 없습니다.\n");
        cve_list_free(&list);
        return 0;
    }

    qsort(list.items, list.count, sizeof *list.items, by_severity ? cmp_severity : cmp_latest);
    print_table(&list, (size_t)limit, verbose);

    printf("\n%s총 %ld건 중 %zu건 수집, %zu건 표시 (%s)%s\n", C_DIM, list.total, list.count,
           list.count < (size_t)limit ? list.count : (size_t)limit,
           by_severity ? "위험도순" : "최신순", C_RESET);
    if (list.total > (long)list.count)
        printf("%s※ 결과가 많아 최신 %zu건만 정렬했습니다. -d 로 기간을 줄이거나 -m 으로 수집량을 늘리세요.%s\n",
               C_DIM, list.count, C_RESET);
    cve_list_free(&list);
    return 0;
}

/* CVE-YYYY-NNNN... : 4-digit year, then 4 to 19 digits */
static int valid_cve_id(const char *id)
{
    size_t i, n = strlen(id);
    if (n < 13 || n > 28 || strncmp(id, "CVE-", 4) != 0 || id[8] != '-')
        return 0;
    for (i = 4; i < n; i++)
        if (i != 8 && !isdigit((unsigned char)id[i]))
            return 0;
    return 1;
}

static int is_info_flag(const char *a)
{
    return strcmp(a, "-info") == 0 || strcmp(a, "--info") == 0 || strcmp(a, "-I") == 0 ||
           strcmp(a, "info") == 0 || strcmp(a, "--os") == 0;
}

/* cve show <ID> [--info]   |   cve <ID> [-info] */
static int cmd_show(int argc, char **argv)
{
    char key[256], id[64] = "";
    size_t i;
    int has_key, info = 0, a;
    nvd_query_t q;
    cve_list_t list;

    for (a = 1; a < argc; a++) {
        if (is_info_flag(argv[a]))
            info = 1;
        else if (strcmp(argv[a], "--no-color") == 0)
            ;
        else if (!id[0])
            snprintf(id, sizeof id, "%s", argv[a]);
        else {
            fprintf(stderr, "알 수 없는 인자: %s\n", argv[a]);
            return 1;
        }
    }
    if (!id[0]) {
        fprintf(stderr, "사용법: cve show <CVE-ID> [-info]  또는  cve <CVE-ID> -info\n");
        return 1;
    }
    for (i = 0; id[i]; i++)
        id[i] = (char)toupper((unsigned char)id[i]);
    if (!valid_cve_id(id)) {
        fprintf(stderr, "오류: CVE ID 형식이 아닙니다 (예: CVE-2021-44228)\n");
        return 1;
    }

    has_key = load_key_or_warn(key, sizeof key);
    memset(&q, 0, sizeof q);
    q.api_key = has_key ? key : NULL;
    q.cve_id = id;
    q.max_fetch = 1;

    if (nvd_fetch(&q, &list) != 0) {
        cve_list_free(&list);
        fprintf(stderr, "조회에 실패했습니다.\n");
        return 2;
    }
    if (list.count == 0) {
        printf("%s 를 찾을 수 없습니다.\n", id);
        cve_list_free(&list);
        return 1;
    }
    print_detail(&list.items[0], info);
    cve_list_free(&list);
    return 0;
}

/* ---------- watch ---------- */

static volatile sig_atomic_t stop_flag = 0;

static void on_signal(int sig)
{
    (void)sig;
    stop_flag = 1;
}

typedef struct {
    char (*ids)[32];
    size_t count, cap;
} seen_t;

static int seen_has(const seen_t *s, const char *id)
{
    size_t i;
    for (i = s->count; i-- > 0;)
        if (strcmp(s->ids[i], id) == 0)
            return 1;
    return 0;
}

static void seen_add(seen_t *s, const char *id)
{
    if (s->count == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 512;
        void *p = realloc(s->ids, nc * sizeof *s->ids);
        if (!p)
            return;
        s->ids = p;
        s->cap = nc;
    }
    snprintf(s->ids[s->count++], 32, "%s", id);
}

static int cmp_oldest(const void *a, const void *b)
{
    return -cmp_latest(a, b);
}

static void now_str(char *buf, size_t len)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm);
}

static void log_cve(FILE *fp, const cve_t *c)
{
    char ts[32], summary[600];
    size_t i;

    now_str(ts, sizeof ts);
    analysis_summary(c, summary, sizeof summary);
    fprintf(fp, "[%s] %s | %s %.1f | 경로:%s | CWE유형:%s | %s\n", ts, c->id, c->severity,
            c->score < 0 ? 0.0 : c->score, analysis_vector_short(c), analysis_type_tag(c, NULL), summary);
    fprintf(fp, "    %s\n", c->description);
    for (i = 0; i < c->nproducts && i < 5; i++)
        fprintf(fp, "    제품: %s\n", c->products[i]);
    fprintf(fp, "    https://nvd.nist.gov/vuln/detail/%s\n", c->id);
    fflush(fp);
}

static int cmd_watch(int argc, char **argv)
{
    static const struct option opts[] = {
        { "keyword",  required_argument, NULL, 'k' },
        { "level",    required_argument, NULL, 'l' },
        { "severity", required_argument, NULL, 'l' },
        { "interval", required_argument, NULL, 'i' },
        { "since",    required_argument, NULL, 'S' },
        { "bell",     no_argument,       NULL, 'b' },
        { "log",      required_argument, NULL, 'o' },
        { "once",     no_argument,       NULL, '1' },
        { "polls",    required_argument, NULL, 'P' },
        { "verbose",  no_argument,       NULL, 'v' },
        { "no-color", no_argument,       NULL, 'C' },
        { "help",     no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    char keyword[512] = "", key[256], level[16] = "", ts[32];
    const char *log_path = NULL;
    long interval = 300, since_h = 24, polls = 0, poll_no = 0;
    int bell = 0, verbose = 0, opt, has_key, i;
    FILE *logfp = NULL;
    seen_t seen = { NULL, 0, 0 };
    time_t last_check;
    struct sigaction sa;

    optind = 1;
    while ((opt = getopt_long(argc, argv, "k:l:i:bo:vh", opts, NULL)) != -1) {
        switch (opt) {
        case 'k': snprintf(keyword, sizeof keyword, "%s", optarg); break;
        case 'l': {
            static const char *lv[] = { "CRITICAL", "HIGH", "MEDIUM", "LOW" };
            size_t k;
            level[0] = '\0';
            for (k = 0; k < 4; k++)
                if (strcasecmp(optarg, lv[k]) == 0)
                    snprintf(level, sizeof level, "%s", lv[k]);
            if (!level[0]) {
                fprintf(stderr, "오류: 위험도는 critical|high|medium|low 중 하나입니다: %s\n", optarg);
                return 1;
            }
            break;
        }
        case 'i': interval = parse_num(optarg, "--interval", 5, 86400); break;
        case 'S': since_h = parse_num(optarg, "--since", 0, 2880); break;
        case 'P': polls = parse_num(optarg, "--polls", 1, 1000000); break;
        case '1': polls = 1; break;
        case 'b': bell = 1; break;
        case 'o': log_path = optarg; break;
        case 'v': verbose = 1; break;
        case 'C': use_color = 0; break;
        case 'h': usage_main(); return 0;
        default:
            fprintf(stderr, "'cve help' 로 사용법을 확인하세요.\n");
            return 1;
        }
    }
    for (i = optind; i < argc; i++) {
        size_t n = strlen(keyword);
        snprintf(keyword + n, sizeof keyword - n, "%s%s", n ? " " : "", argv[i]);
    }
    if (log_path) {
        logfp = fopen(log_path, "a");
        if (!logfp) {
            perror("오류: 로그 파일을 열 수 없습니다");
            return 1;
        }
    }
    has_key = load_key_or_warn(key, sizeof key);
    if (!has_key && interval < 60)
        fprintf(stderr, "경고: API 키 없이 짧은 주기로 요청하면 NVD 에서 차단될 수 있습니다.\n");

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    printf("%sCVE 실시간 감시 시작%s  키워드=%s, 위험도=%s, 주기=%ld초%s\n", C_BOLD, C_RESET,
           keyword[0] ? keyword : "(전체)", level[0] ? level : "전체", interval,
           polls == 1 ? "" : "  (Ctrl+C 로 종료)");
    fflush(stdout);

    /* first poll looks back `since_h` hours; with 0 we only record a baseline */
    last_check = time(NULL) - (since_h > 0 ? since_h : 24) * 3600;

    while (!stop_flag) {
        nvd_query_t q;
        cve_list_t list;
        time_t started = time(NULL);
        size_t k, fresh = 0;
        int baseline_only = (poll_no == 0 && since_h == 0);

        memset(&q, 0, sizeof q);
        q.api_key = has_key ? key : NULL;
        q.keyword = keyword[0] ? keyword : NULL;
        q.severity = level[0] ? level : NULL;
        /* overlap the window by 2h: NVD publish timestamps can lag behind indexing */
        q.since = last_check - 2 * 3600;
        q.max_fetch = 2000;
        q.quiet = 1;

        now_str(ts, sizeof ts);
        if (nvd_fetch(&q, &list) != 0) {
            fprintf(stderr, "[%s] 조회 실패 - 다음 주기에 다시 시도합니다.\n", ts);
        } else {
            qsort(list.items, list.count, sizeof *list.items, cmp_oldest);
            for (k = 0; k < list.count; k++) {
                const cve_t *c = &list.items[k];
                if (seen_has(&seen, c->id))
                    continue;
                seen_add(&seen, c->id);
                if (baseline_only)
                    continue;
                if (fresh++ == 0) {
                    printf("\n%s[%s] 새 CVE 발견%s\n", C_BOLD, ts, C_RESET);
                    print_header(desc_width());
                }
                print_row(c, desc_width());
                if (verbose) {
                    print_verbose_body(c, term_width());
                } else {
                    char summary[600];
                    analysis_summary(c, summary, sizeof summary);
                    printf("%s  └ %s%s\n", C_DIM, summary, C_RESET);
                }
                if (logfp)
                    log_cve(logfp, c);
            }
            if (fresh) {
                printf("%s  → %zu건%s\n", C_DIM, fresh, C_RESET);
                print_legend();
                table_has_guess = 0;
                if (bell)
                    putchar('\a');
            } else {
                printf("%s[%s] 새 CVE 없음%s%s\n", C_DIM, ts,
                       baseline_only ? " (기존 CVE 기록 완료, 이제부터 새 CVE만 표시)" : "", C_RESET);
            }
            fflush(stdout);
            last_check = started;
        }
        cve_list_free(&list);

        poll_no++;
        if (polls && poll_no >= polls)
            break;
        for (k = 0; k < (size_t)interval && !stop_flag; k++)
            sleep(1);
    }

    if (stop_flag)
        printf("\n감시를 종료합니다.\n");
    if (logfp)
        fclose(logfp);
    free(seen.ids);
    return 0;
}

int main(int argc, char **argv)
{
    int i, rc;
    const char *nc = getenv("NO_COLOR");

    use_color = isatty(STDOUT_FILENO) && !(nc && *nc);
    for (i = 1; i < argc; i++)
        if (strcmp(argv[i], "--no-color") == 0)
            use_color = 0;

    if (argc < 2 || strcmp(argv[1], "help") == 0 || strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "--help") == 0) {
        usage_main();
        return 0;
    }
    if (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0) {
        printf("cve-tool " CVE_TOOL_VERSION "\n");
        return 0;
    }
    if (strcmp(argv[1], "config") == 0)
        return cmd_config(argc - 1, argv + 1);
    if (nvd_global_init() != 0) {
        fprintf(stderr, "오류: 네트워크 라이브러리 초기화 실패\n");
        return 2;
    }
    if (strcmp(argv[1], "search") == 0)
        rc = cmd_search(argc - 1, argv + 1);
    else if (strcmp(argv[1], "show") == 0)
        rc = cmd_show(argc - 1, argv + 1);
    else if (strncasecmp(argv[1], "CVE-", 4) == 0)  /* cve CVE-2024-1234 -info */
        rc = cmd_show(argc, argv);
    else if (strcmp(argv[1], "watch") == 0)
        rc = cmd_watch(argc - 1, argv + 1);
    else {
        fprintf(stderr, "알 수 없는 명령: %s\n'cve help' 로 사용법을 확인하세요.\n", argv[1]);
        rc = 1;
    }
    nvd_global_cleanup();
    return rc;
}
