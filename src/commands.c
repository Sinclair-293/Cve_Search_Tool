#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "commands.h"
#include "analysis.h"
#include "config.h"
#include "http.h"
#include "text.h"

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <unistd.h>

int use_color = 0;

#define C_RESET  (use_color ? "\033[0m" : "")
#define C_BOLD   (use_color ? "\033[1m" : "")
#define C_DIM    (use_color ? "\033[2m" : "")
#define C_CYAN   (use_color ? "\033[36m" : "")

/* glibc needs optind = 0 to fully reset getopt between calls (shell reuse) */
static void reset_getopt(void)
{
#ifdef __GLIBC__
    optind = 0;
#else
    optind = 1;
#endif
}

/* ---------- help ---------- */

void print_help(int shell)
{
    const char *p = shell ? "" : "cve ";
    if (!shell)
        printf("cve - NVD 기반 CVE 검색 도구 (v" CVE_TOOL_VERSION ")\n\n"
               "  cve                           대화형 셸 실행 (msfconsole 방식)\n");
    printf("%s명령:\n", shell ? "" : "\n");
    printf("  %ssearch [옵션] [키워드...]     CVE 검색 (결과에 # 번호가 붙음)\n", p);
    printf("  %sinfo <CVE-ID | #번호>        CVE 전체 정보 (악용 점수, 공격 분석, 대상/공격자, 링크)\n", p);
    if (shell) {
        printf("  use <CVE-ID | #번호>         CVE 선택 → 이후 'info' 만 입력해도 정보 표시\n");
        printf("  info                         선택한 CVE 정보\n");
        printf("  back                         선택 해제\n");
        printf("  <CVE-ID>                     'info <CVE-ID>' 와 같음\n");
    } else {
        printf("  cve <CVE-ID>                  'cve info <CVE-ID>' 와 같음\n");
    }
    printf("  %sconfig set-key [API_KEY]     NVD API 키 저장 (생략 시 화면에 안 보이게 입력)\n", p);
    printf("  %sconfig show | remove         저장된 키 확인(마스킹) / 삭제\n", p);
    if (shell)
        printf("  help | clear | version | exit\n");
    printf("\nsearch 옵션:\n"
           "  -k, --keyword <텍스트>  키워드 (여러 단어는 모두 포함)\n"
           "  -s, --sort <방식>       latest(최신순, 기본) | severity(위험도순)\n"
           "  -l, --level <등급>      critical | high | medium | low  (CVSS v3 등급)\n"
           "  -d, --days <N>          최근 N일 (기본 30, 0 = 전체 기간)\n"
           "  -n, --limit <N>         표시 개수 (기본 20)\n"
           "  -m, --max-fetch <N>     정렬용 최대 수집 건수 (기본 5000)\n"
           "      --no-epss           EPSS 조회 생략\n"
           "\n공통: --no-color, 환경변수 NVD_API_KEY (저장된 키보다 우선)\n"
           "API 키 발급: https://nvd.nist.gov/developers/request-an-api-key\n");
    if (shell)
        printf("\n예) search -k openssl -s severity → info 1 → use 3 → info → back\n");
}

/* ---------- small helpers ---------- */

static int parse_num(const char *s, const char *name, long min, long max, long *out)
{
    char *end;
    long v;

    errno = 0;
    v = strtol(s, &end, 10);
    if (*s == '\0' || *end != '\0' || errno == ERANGE || v < min || v > max) {
        fprintf(stderr, "오류: %s 값이 올바르지 않습니다: %s (%ld~%ld)\n", name, s, min, max);
        return -1;
    }
    *out = v;
    return 0;
}

static int parse_level(const char *arg, char *out, size_t len)
{
    static const char *lv[] = { "CRITICAL", "HIGH", "MEDIUM", "LOW" };
    size_t k;
    for (k = 0; k < 4; k++)
        if (strcasecmp(arg, lv[k]) == 0) {
            snprintf(out, len, "%s", lv[k]);
            return 0;
        }
    fprintf(stderr, "오류: 위험도는 critical|high|medium|low 중 하나입니다: %s\n", arg);
    return -1;
}

static void join_args(char *buf, size_t len, int argc, char **argv, int from)
{
    int i;
    for (i = from; i < argc; i++)
        text_append(buf, len, "%s%s", buf[0] ? " " : "", argv[i]);
}

static int load_key_or_warn(char *key, size_t len)
{
    static int warned = 0;
    if (config_load_key(key, len) == 0)
        return 1;
    if (!warned)
        fprintf(stderr,
                "%s경고:%s 저장된 API 키가 없습니다. 키 없이도 검색되지만 요청 속도가 크게 제한됩니다.\n"
                "      'config set-key' 로 등록하세요.\n\n",
                use_color ? "\033[33m" : "", C_RESET);
    warned = 1;
    return 0;
}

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

/* ---------- last search results (for "info 3" / "use 3") ---------- */

static char (*result_ids)[32] = NULL;
static size_t result_count = 0;

static void results_store(const cve_list_t *l, size_t n)
{
    size_t i;
    free(result_ids);
    result_ids = NULL;
    result_count = 0;
    if (!n)
        return;
    result_ids = malloc(n * sizeof *result_ids);
    if (!result_ids)
        return;
    for (i = 0; i < n; i++)
        snprintf(result_ids[i], sizeof result_ids[i], "%s", l->items[i].id);
    result_count = n;
}

int cmd_resolve_id(const char *arg, char *out, size_t len)
{
    size_t i;
    const char *a = arg[0] == '#' ? arg + 1 : arg;

    if (*a && strspn(a, "0123456789") == strlen(a)) {
        long n = strtol(a, NULL, 10);
        if (result_count == 0) {
            fprintf(stderr, "오류: 먼저 search 로 검색하세요 (번호 %s 에 해당하는 결과 없음)\n", a);
            return -1;
        }
        if (n < 1 || (size_t)n > result_count) {
            fprintf(stderr, "오류: 번호는 1~%zu 사이입니다 (마지막 검색 결과 기준)\n", result_count);
            return -1;
        }
        snprintf(out, len, "%s", result_ids[n - 1]);
        return 0;
    }
    snprintf(out, len, "%s", arg);
    for (i = 0; out[i]; i++)
        out[i] = (char)toupper((unsigned char)out[i]);
    if (!valid_cve_id(out)) {
        fprintf(stderr, "오류: CVE ID 형식이 아닙니다 (예: CVE-2021-44228, 또는 검색 결과 번호)\n");
        return -1;
    }
    return 0;
}

/* ---------- config ---------- */

static struct termios saved_tty;

static void on_sigint(int sig)
{
    (void)sig;
    g_interrupted = 1;
}

static void install_sigint(struct sigaction *old_int, struct sigaction *old_term)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigint;      /* no SA_RESTART: blocking reads return EINTR */
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, old_int);
    sigaction(SIGTERM, &sa, old_term);
}

static int read_hidden(const char *prompt, char *buf, size_t len)
{
    struct termios noecho;
    struct sigaction old_int, old_term;
    int tty = isatty(STDIN_FILENO), ok;
    size_t n;

    fputs(prompt, stderr);
    fflush(stderr);
    g_interrupted = 0;
    install_sigint(&old_int, &old_term);
    if (tty && tcgetattr(STDIN_FILENO, &saved_tty) == 0) {
        noecho = saved_tty;
        noecho.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho);
    } else {
        tty = 0;
    }
    ok = fgets(buf, (int)len, stdin) != NULL;
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_tty);  /* always restore echo */
        fputc('\n', stderr);
    }
    sigaction(SIGINT, &old_int, NULL);
    sigaction(SIGTERM, &old_term, NULL);
    if (!ok || g_interrupted) {
        clearerr(stdin);
        buf[0] = '\0';
        return -1;
    }
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
        buf[--n] = '\0';
    return n > 0 ? 0 : -1;
}

int cmd_config(int argc, char **argv)
{
    char key[256], path[1100];

    if (argc < 2) {
        fprintf(stderr, "사용법: config <set-key|show|remove>\n");
        return 1;
    }
    if (strcmp(argv[1], "set-key") == 0 || strcmp(argv[1], "set") == 0) {
        if (argc >= 3) {
            snprintf(key, sizeof key, "%s", argv[2]);
        } else if (read_hidden("NVD API 키를 입력하세요: ", key, sizeof key) != 0) {
            fprintf(stderr, "API 키가 입력되지 않았습니다.\n");
            return 1;
        }
        config_normalize_key(key);
        if (!config_valid_key(key)) {
            char why[200];
            config_explain_key(key, why, sizeof why);
            fprintf(stderr, "오류: 올바르지 않은 API 키 형식입니다 - %s\n"
                            "      메일로 받은 키만 복사했는지 확인하세요 (영문·숫자·'-' 로 된 문자열).\n", why);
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
            printf("저장된 API 키가 없습니다. 'config set-key' 로 등록하세요.\n");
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

/* ---------- table output ---------- */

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

static void print_score(const cve_t *c)
{
    if (c->score < 0) {
        printf("%s  %-12s%s", C_DIM, "N/A", C_RESET);
        return;
    }
    printf("%s %4.1f %-8.8s%s", sev_color(c->severity), c->score, c->severity, C_RESET);
}

static void epss_cell(const epss_t *e, char *buf, size_t len)
{
    if (!e || e->status == EPSS_FAILED)
        snprintf(buf, len, "?");
    else if (e->status == EPSS_MISSING)
        snprintf(buf, len, "-");
    else if (e->status == EPSS_INVALID)
        snprintf(buf, len, "!");
    else if (e->epss > 0 && e->epss < 0.0001)
        snprintf(buf, len, "<0.01%%");     /* never print a non-zero score as 0.00% */
    else
        snprintf(buf, len, "%.2f%%", e->epss * 100.0);
}

typedef struct {
    int with_index;     /* "#" column (search results) */
    int with_epss;      /* EPSS column */
    int has_guess;      /* a TYPE came from a description keyword */
} table_t;

static int fixed_cols(const table_t *t)
{
    return (t->with_index ? 5 : 0) + 17 + 16 + (t->with_epss ? 9 : 0) + 12 + 6 + 14;
}

static int desc_width(const table_t *t)
{
    int w = text_term_width() - fixed_cols(t);
    return w < 20 ? 20 : w;
}

static void print_header(const table_t *t)
{
    int i, total = fixed_cols(t) + desc_width(t);
    printf("%s", C_BOLD);
    if (t->with_index)
        printf("%4s ", "#");
    printf("%-16s %-15s ", "CVE ID", "SCORE/SEVERITY");
    if (t->with_epss)
        printf("%-8s ", "EPSS");
    printf("%-10s  ", "PUBLISHED");
    text_pad("경로", 4);
    printf("  %-12s  %s%s\n", "TYPE", "DESCRIPTION", C_RESET);
    for (i = 0; i < total && i < 400; i++)
        putchar('-');
    putchar('\n');
}

static void print_row(table_t *t, size_t idx, const cve_t *c, const epss_t *e)
{
    char buf[4096], tag[16], ecell[16];
    int guess = 0;
    const char *ty = analysis_type_tag(c, &guess);

    if (t->with_index)
        printf("%4zu ", idx);
    printf("%s%-16s%s ", C_CYAN, c->id, C_RESET);
    print_score(c);
    printf("  ");
    if (t->with_epss) {
        epss_cell(e, ecell, sizeof ecell);
        printf("%-8s ", ecell);
    }
    printf("%-10.10s  ", c->published);
    text_pad(analysis_vector_short(c), 4);
    snprintf(tag, sizeof tag, "%.10s%s", ty, guess ? "*" : "");
    t->has_guess |= guess;
    printf("  %-12s  ", tag);
    text_clip(c->description, buf, sizeof buf, desc_width(t));
    printf("%s\n", buf);
}

static void print_legend(const table_t *t)
{
    printf("%s경로 = CVSS 공격 경로 / TYPE = NVD CWE 기준%s", C_DIM,
           t->has_guess ? " (* = CWE 없음, 설명문 단어 일치)" : "");
    if (t->with_epss)
        printf("\nEPSS = 30일 내 악용 활동 확률 추정(FIRST), - = EPSS 데이터 없음, ? = 조회 실패, ! = 응답 값 오류");
    printf("%s\n", C_RESET);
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

/* ---------- search ---------- */

int cmd_search(int argc, char **argv)
{
    static const struct option opts[] = {
        { "keyword",   required_argument, NULL, 'k' },
        { "sort",      required_argument, NULL, 's' },
        { "level",     required_argument, NULL, 'l' },
        { "severity",  required_argument, NULL, 'l' },
        { "days",      required_argument, NULL, 'd' },
        { "limit",     required_argument, NULL, 'n' },
        { "max-fetch", required_argument, NULL, 'm' },
        { "no-epss",   no_argument,       NULL, 'E' },
        { "no-color",  no_argument,       NULL, 'C' },
        { "help",      no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    char keyword[512] = "", key[256], level[16] = "", period[32];
    int by_severity = 0, with_epss = 1, opt, has_key;
    long days = 30, limit = 20, max_fetch = 5000;
    nvd_query_t q;
    cve_list_t list;
    table_t t = { 1, 1, 0 };
    epss_t *ep = NULL;
    size_t i, shown;

    reset_getopt();
    while ((opt = getopt_long(argc, argv, "k:s:l:d:n:m:h", opts, NULL)) != -1) {
        switch (opt) {
        case 'k':
            snprintf(keyword, sizeof keyword, "%s", optarg);
            break;
        case 's':
            if (strcasecmp(optarg, "latest") == 0 || strcasecmp(optarg, "date") == 0 ||
                strcasecmp(optarg, "new") == 0 || strcmp(optarg, "최신") == 0 ||
                strcmp(optarg, "최신순") == 0)
                by_severity = 0;
            else if (strcasecmp(optarg, "severity") == 0 || strcasecmp(optarg, "score") == 0 ||
                     strcasecmp(optarg, "risk") == 0 || strcmp(optarg, "위험도") == 0 ||
                     strcmp(optarg, "위험도순") == 0)
                by_severity = 1;
            else {
                fprintf(stderr, "오류: 정렬 방식은 latest 또는 severity 입니다: %s\n", optarg);
                return 1;
            }
            break;
        case 'l': if (parse_level(optarg, level, sizeof level)) return 1; break;
        case 'd': if (parse_num(optarg, "--days", 0, 36500, &days)) return 1; break;
        case 'n': if (parse_num(optarg, "--limit", 1, 10000, &limit)) return 1; break;
        case 'm': if (parse_num(optarg, "--max-fetch", 1, 50000, &max_fetch)) return 1; break;
        case 'E': with_epss = 0; break;
        case 'C': use_color = 0; break;
        case 'h': print_help(0); return 0;
        default:
            fprintf(stderr, "'help' 로 사용법을 확인하세요.\n");
            return 1;
        }
    }
    join_args(keyword, sizeof keyword, argc, argv, optind);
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
        if (!g_interrupted)
            fprintf(stderr, "검색에 실패했습니다.\n");
        return 2;
    }
    if (list.count == 0) {
        printf("검색 결과가 없습니다.\n");
        results_store(&list, 0);
        cve_list_free(&list);
        return 0;
    }

    qsort(list.items, list.count, sizeof *list.items, by_severity ? cmp_severity : cmp_latest);
    shown = list.count < (size_t)limit ? list.count : (size_t)limit;
    results_store(&list, shown);

    if (with_epss) {
        ep = calloc(shown, sizeof *ep);
        if (ep) {
            for (i = 0; i < shown; i++)
                snprintf(ep[i].cve, sizeof ep[i].cve, "%s", list.items[i].id);
            if (epss_lookup(ep, shown, 1) != 0)
                fprintf(stderr, "경고: EPSS 조회에 실패한 항목은 '?' 로 표시합니다.\n");
        }
    }
    t.with_epss = with_epss;
    print_header(&t);
    for (i = 0; i < shown; i++)
        print_row(&t, i + 1, &list.items[i], ep ? &ep[i] : NULL);
    print_legend(&t);

    printf("\n%s총 %ld건 중 %zu건 수집, %zu건 표시 (%s) - 'info <번호>' 로 상세 보기%s\n", C_DIM,
           list.total, list.count, shown, by_severity ? "위험도순" : "최신순", C_RESET);
    if (list.total > (long)list.count)
        printf("%s※ 결과가 많아 최신 %zu건만 정렬했습니다. -d 로 기간을 줄이거나 -m 으로 수집량을 늘리세요.%s\n",
               C_DIM, list.count, C_RESET);
    free(ep);
    cve_list_free(&list);
    return 0;
}

/* ---------- info (single detail view) ---------- */

int cmd_fetch_one(const char *id, cve_list_t *list, epss_t *ep)
{
    char key[256];
    int has_key = load_key_or_warn(key, sizeof key);
    nvd_query_t q;

    memset(&q, 0, sizeof q);
    q.api_key = has_key ? key : NULL;
    q.cve_id = id;
    q.max_fetch = 1;
    if (nvd_fetch(&q, list) != 0)
        return 2;
    if (list->count == 0)
        return 1;
    memset(ep, 0, sizeof *ep);
    snprintf(ep->cve, sizeof ep->cve, "%s", id);
    epss_lookup(ep, 1, 1);
    return 0;
}

static void head_line(const char *label, const char *value)
{
    printf("  ");
    text_pad(label, 20);
    printf(": %s\n", value);
}

static void section(const char *title, const char *source)
{
    printf("\n%s[%s]%s", C_BOLD, title, C_RESET);
    if (source)
        printf("  %s%s%s", C_DIM, source, C_RESET);
    printf("\n");
}

void cmd_print_info(const cve_t *c, const epss_t *ep)
{
    char buf[700];

    printf("%s%s%s\n", C_BOLD, c->id, C_RESET);
    if (strcmp(c->status, "Rejected") == 0)
        printf("  %s※ 거부(Rejected)된 CVE입니다 - 유효한 취약점이 아닙니다.%s\n", C_BOLD, C_RESET);
    printf("  ");
    text_pad("위험도", 20);
    printf(": ");
    print_score(c);
    if (c->score_source[0])
        printf(" %s(CVSS v%s, %s)%s", C_DIM, c->cvss_version, c->score_source, C_RESET);
    printf("\n");
    if (c->vector[0])
        head_line("벡터", c->vector);
    snprintf(buf, sizeof buf, "%.19s", c->published);
    head_line("공개일", buf);
    snprintf(buf, sizeof buf, "%.19s", c->modified);
    head_line("최종 수정일", buf);

    section("설명", "NVD 원문");
    text_wrap(c->description, 2, text_term_width());

    section("악용 점수", "EPSS: FIRST / KEV·CVSS: NVD");
    analysis_print_exploit(c, ep, 2);

    section("공격 분석", "CVSS 정의에 따른 해석 + NVD CWE");
    analysis_print_attack(c, 2);

    section("대상 / 공격자", NULL);
    analysis_print_platform(c, 2);

    section("추가 정보", NULL);
    analysis_print_meta(c, 2);
}

int cmd_info(int argc, char **argv)
{
    char id[64] = "";
    cve_list_t list;
    epss_t ep;
    int a, rc;

    for (a = 1; a < argc; a++) {
        /* "-info"/"--info" were separate before; everything is one view now */
        if (strcmp(argv[a], "-info") == 0 || strcmp(argv[a], "--info") == 0 ||
            strcmp(argv[a], "--no-color") == 0)
            continue;
        if (id[0]) {
            fprintf(stderr, "알 수 없는 인자: %s\n", argv[a]);
            return 1;
        }
        if (cmd_resolve_id(argv[a], id, sizeof id) != 0)
            return 1;
    }
    if (!id[0]) {
        fprintf(stderr, "사용법: info <CVE-ID | 검색결과 번호>\n");
        return 1;
    }
    rc = cmd_fetch_one(id, &list, &ep);
    if (rc == 2) {
        if (!g_interrupted)
            fprintf(stderr, "조회에 실패했습니다.\n");
    } else if (rc == 1) {
        printf("%s 를 찾을 수 없습니다.\n", id);
    } else {
        cmd_print_info(&list.items[0], &ep);
    }
    cve_list_free(&list);
    return rc;
}
