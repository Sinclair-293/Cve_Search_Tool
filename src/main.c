#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "config.h"
#include "nvd.h"

#include <ctype.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#define CVE_TOOL_VERSION "1.0.0"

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
    if (cols && atoi(cols) > 20)
        return atoi(cols);
    if (isatty(STDOUT_FILENO) && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 20)
        return ws.ws_col;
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
        "  cve show <CVE-ID>              특정 CVE 상세 정보\n"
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
        "예시:\n"
        "  cve config set-key 1234abcd-....\n"
        "  cve search                          # 최근 30일 최신 CVE 20개\n"
        "  cve search -k openssl               # 키워드 검색 (최신순)\n"
        "  cve search -k \"remote code\" -s severity -n 10\n"
        "  cve search -s severity -d 7 -l critical\n"
        "  cve show CVE-2021-44228\n\n"
        "API 키 발급: https://nvd.nist.gov/developers/request-an-api-key\n"
        "환경변수 NVD_API_KEY 가 설정되어 있으면 저장된 키보다 우선합니다.\n");
}

/* ---------- config command ---------- */

static int read_hidden(const char *prompt, char *buf, size_t len)
{
    struct termios old, noecho;
    int tty = isatty(STDIN_FILENO);
    size_t n;

    fputs(prompt, stderr);
    fflush(stderr);
    if (tty && tcgetattr(STDIN_FILENO, &old) == 0) {
        noecho = old;
        noecho.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho);
    } else {
        tty = 0;
    }
    if (!fgets(buf, (int)len, stdin))
        buf[0] = '\0';
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fputc('\n', stderr);
    }
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
        buf[--n] = '\0';
    return n > 0 ? 0 : -1;
}

static int valid_key(const char *k)
{
    size_t n = strlen(k);
    if (n < 8 || n > 128)
        return 0;
    for (; *k; k++)
        if (!(isalnum((unsigned char)*k) || *k == '-' || *k == '_'))
            return 0;
    return 1;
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
        if (!valid_key(key)) {
            fprintf(stderr, "오류: 올바르지 않은 API 키 형식입니다.\n");
            return 1;
        }
        if (config_save_key(key) != 0) {
            perror("오류: 설정 파일 저장 실패");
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

/* Copy at most `max` display columns of UTF-8 text, collapsing whitespace. */
static void clip_utf8(const char *src, char *dst, size_t dstlen, int max)
{
    size_t o = 0;
    int cols = 0, space = 0;
    const unsigned char *s = (const unsigned char *)src;

    while (*s && o + 5 < dstlen) {
        int clen = 1, w = 1;
        if (*s == '\n' || *s == '\r' || *s == '\t' || *s == ' ') {
            space = 1;
            s++;
            continue;
        }
        if (space && o > 0) {
            if (cols + 1 > max)
                break;
            dst[o++] = ' ';
            cols++;
        }
        space = 0;
        if (*s >= 0xF0) clen = 4, w = 2;
        else if (*s >= 0xE0) clen = 3, w = 2;
        else if (*s >= 0xC0) clen = 2;
        if (max > 0 && cols + w > max) {
            if (o >= 3) {
                dst[o - 1] = '.';
                dst[o - 2] = '.';
                dst[o - 3] = '.';
            }
            break;
        }
        while (clen-- && *s)
            dst[o++] = (char)*s++;
        cols += w;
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

static void print_table(const cve_list_t *l, size_t limit, int verbose)
{
    int width = term_width();
    int desc_w = width - (16 + 1 + 15 + 1 + 10 + 2);
    size_t i;
    char buf[4096];

    if (desc_w < 20)
        desc_w = 20;
    printf("%s%-16s %-15s %-10s  %s%s\n", C_BOLD, "CVE ID", "SCORE/SEVERITY", "PUBLISHED",
           "DESCRIPTION", C_RESET);
    for (i = 0; i < 16 + 1 + 15 + 1 + 10 + 2 + (size_t)desc_w && i < 400; i++)
        putchar('-');
    putchar('\n');

    for (i = 0; i < l->count && i < limit; i++) {
        const cve_t *c = &l->items[i];
        printf("%s%-16s%s ", C_CYAN, c->id, C_RESET);
        print_score(c);
        printf(" %-10.10s  ", c->published);
        if (verbose) {
            putchar('\n');
            print_wrapped(c->description, 4, width);
            if (c->vector[0])
                printf("    %sCVSS v%s: %s%s\n", C_DIM, c->cvss_version, c->vector, C_RESET);
            printf("    %shttps://nvd.nist.gov/vuln/detail/%s%s\n\n", C_DIM, c->id, C_RESET);
        } else {
            clip_utf8(c->description, buf, sizeof buf, desc_w);
            printf("%s\n", buf);
        }
    }
}

static void print_detail(const cve_t *c)
{
    int width = term_width();
    size_t i;

    printf("%s%s%s\n", C_BOLD, c->id, C_RESET);
    printf("  위험도      : ");
    print_score(c);
    printf("\n");
    if (c->vector[0])
        printf("  CVSS v%-5s: %s\n", c->cvss_version, c->vector);
    printf("  공개일      : %.19s\n", c->published);
    printf("  최종 수정일 : %.19s\n", c->modified);
    if (c->ncwes) {
        printf("  CWE         : ");
        for (i = 0; i < c->ncwes; i++)
            printf("%s%s", i ? ", " : "", c->cwes[i]);
        printf("\n");
    }
    printf("\n%s설명%s\n", C_BOLD, C_RESET);
    print_wrapped(c->description, 2, width);
    if (c->nrefs) {
        printf("\n%s참고 링크%s\n", C_BOLD, C_RESET);
        for (i = 0; i < c->nrefs && i < 15; i++)
            printf("  - %s\n", c->refs[i]);
        if (c->nrefs > 15)
            printf("  ... 외 %zu개\n", c->nrefs - 15);
    }
    printf("\n  https://nvd.nist.gov/vuln/detail/%s\n", c->id);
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
        case 'n': limit = parse_num(optarg, "--limit", 1, 100000); break;
        case 'm': max_fetch = parse_num(optarg, "--max-fetch", 1, 1000000); break;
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

static int cmd_show(int argc, char **argv)
{
    char key[256], id[64];
    size_t i;
    int has_key;
    nvd_query_t q;
    cve_list_t list;

    if (argc < 2) {
        fprintf(stderr, "사용법: cve show <CVE-ID>\n");
        return 1;
    }
    snprintf(id, sizeof id, "%s", argv[1]);
    for (i = 0; id[i]; i++)
        id[i] = (char)toupper((unsigned char)id[i]);
    if (strncmp(id, "CVE-", 4) != 0) {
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
    print_detail(&list.items[0]);
    cve_list_free(&list);
    return 0;
}

int main(int argc, char **argv)
{
    int i;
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
    if (strcmp(argv[1], "search") == 0)
        return cmd_search(argc - 1, argv + 1);
    if (strcmp(argv[1], "show") == 0)
        return cmd_show(argc - 1, argv + 1);

    fprintf(stderr, "알 수 없는 명령: %s\n'cve help' 로 사용법을 확인하세요.\n", argv[1]);
    return 1;
}
