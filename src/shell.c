#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "shell.h"
#include "commands.h"
#include "http.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#ifdef HAVE_READLINE
#include <readline/history.h>
#include <readline/readline.h>
#endif

#define MAX_ARGS 64
#define MAX_LINE 4096

/* selection made with `use` */
static int have_sel = 0;
static cve_list_t sel_list;
static epss_t sel_epss;

static void on_sigint(int sig)
{
    (void)sig;
    g_interrupted = 1;
}

/* Split a line into words; supports "double", 'single' quotes and \escapes.
 * Returns argc, or -1 on an unterminated quote. Words point into `buf`. */
static int tokenize(const char *line, char *buf, size_t buflen, char **argv, int max)
{
    const char *p = line;
    char *o = buf, *end = buf + buflen - 1;
    int argc = 0;

    while (*p) {
        char quote = 0;
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        if (argc >= max - 1)
            break;
        argv[argc++] = o;
        while (*p && o < end) {
            if (quote) {
                if (*p == quote) { quote = 0; p++; continue; }
                if (quote == '"' && *p == '\\' && p[1]) p++;
                *o++ = *p++;
            } else if (*p == '"' || *p == '\'') {
                quote = *p++;
            } else if (*p == '\\' && p[1]) {
                p++;
                *o++ = *p++;
            } else if (*p == ' ' || *p == '\t') {
                break;
            } else {
                *o++ = *p++;
            }
        }
        if (quote)
            return -1;
        if (o < end)
            *o++ = '\0';
        else
            *end = '\0';
    }
    argv[argc] = NULL;
    return argc;
}

static void clear_selection(void)
{
    if (have_sel)
        cve_list_free(&sel_list);
    have_sel = 0;
}

static void cmd_use(int argc, char **argv)
{
    char id[64];
    cve_list_t list;
    epss_t ep;
    int rc;

    if (argc < 2) {
        fprintf(stderr, "사용법: use <CVE-ID | 검색결과 번호>\n");
        return;
    }
    if (cmd_resolve_id(argv[1], id, sizeof id) != 0)
        return;
    rc = cmd_fetch_one(id, &list, &ep);
    if (rc != 0) {
        if (rc == 1)
            printf("%s 를 찾을 수 없습니다.\n", id);
        else if (!g_interrupted)
            fprintf(stderr, "조회에 실패했습니다.\n");
        cve_list_free(&list);
        return;
    }
    clear_selection();
    sel_list = list;
    sel_epss = ep;
    have_sel = 1;
    {
        const cve_t *c = &sel_list.items[0];
        printf("선택됨: %s", c->id);
        if (c->score >= 0)
            printf("  (CVSS v%s %.1f %s)", c->cvss_version, c->score, c->severity);
        printf("  - 'info' 로 정보 보기, 'back' 으로 해제\n");
    }
}

static void banner(void)
{
    printf("\n"
           "   ______     _______    _              _\n"
           "  / ___\\ \\   / / ____|  | |_ ___   ___ | |\n"
           " | |    \\ \\ / /|  _|    | __/ _ \\ / _ \\| |\n"
           " | |___  \\ V / | |___   | || (_) | (_) | |\n"
           "  \\____|  \\_/  |_____|   \\__\\___/ \\___/|_|   v" CVE_TOOL_VERSION "\n\n"
           "  데이터: NVD (CVE/CVSS/CPE/KEV) + FIRST (EPSS)\n"
           "  'help' 로 명령 보기, 'exit' 로 종료\n\n");
}

/* Run one command line. Returns 1 to leave the shell. */
static int run_line(char *line)
{
    char buf[MAX_LINE], *argv[MAX_ARGS];
    int argc = tokenize(line, buf, sizeof buf, argv, MAX_ARGS);
    const char *cmd;

    if (argc < 0) {
        fprintf(stderr, "오류: 따옴표가 닫히지 않았습니다.\n");
        return 0;
    }
    if (argc == 0)
        return 0;
    cmd = argv[0];
    g_interrupted = 0;

    if (strcmp(cmd, "exit") == 0 || strcmp(cmd, "quit") == 0)
        return 1;
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0)
        print_help(1);
    else if (strcmp(cmd, "search") == 0)
        cmd_search(argc, argv);
    else if (strcmp(cmd, "info") == 0 || strcmp(cmd, "show") == 0) {
        if (argc == 1 && have_sel)
            cmd_print_info(&sel_list.items[0], &sel_epss);
        else if (argc == 1)
            fprintf(stderr, "선택된 CVE가 없습니다. 'use <CVE-ID | 번호>' 또는 'info <CVE-ID | 번호>'\n");
        else
            cmd_info(argc, argv);
    } else if (strcmp(cmd, "use") == 0)
        cmd_use(argc, argv);
    else if (strcmp(cmd, "back") == 0)
        clear_selection();
    else if (strcmp(cmd, "watch") == 0)
        cmd_watch(argc, argv);
    else if (strcmp(cmd, "config") == 0)
        cmd_config(argc, argv);
    else if (strcmp(cmd, "version") == 0)
        printf("cve-tool " CVE_TOOL_VERSION "\n");
    else if (strcmp(cmd, "clear") == 0) {
        if (isatty(STDOUT_FILENO))
            fputs("\033[H\033[2J", stdout);
    } else if (strncasecmp(cmd, "CVE-", 4) == 0) {
        char *a[3] = { (char *)"info", argv[0], NULL };
        cmd_info(2, a);
    } else
        fprintf(stderr, "알 수 없는 명령: %s ('help' 참고)\n", cmd);
    fflush(stdout);
    return 0;
}

#ifdef HAVE_READLINE
/* readline input routine: when Ctrl+C interrupts read(), discard the line and
 * hand readline an Enter so the current readline() call ends right there
 * (the default routine would go back to read() and swallow the next keys). */
static int shell_getc(FILE *in)
{
    for (;;) {
        unsigned char ch;
        ssize_t r = read(fileno(in), &ch, 1);
        if (r == 1)
            return ch;
        if (r == 0)
            return EOF;
        if (errno != EINTR)
            return EOF;
        if (g_interrupted) {
            rl_replace_line("", 0);
            return '\n';
        }
    }
}

static const char *const COMMANDS[] = {
    "search", "info", "use", "back", "watch", "config", "help", "clear", "version", "exit", "quit", NULL
};

static char *cmd_generator(const char *text, int state)
{
    static size_t idx, len;
    const char *name;
    if (!state) {
        idx = 0;
        len = strlen(text);
    }
    while ((name = COMMANDS[idx]) != NULL) {
        idx++;
        if (strncmp(name, text, len) == 0)
            return strdup(name);
    }
    return NULL;
}

static char **complete(const char *text, int start, int end)
{
    (void)end;
    rl_attempted_completion_over = 1;
    if (start == 0)
        return rl_completion_matches(text, cmd_generator);
    return NULL;
}
#endif

int shell_run(void)
{
    struct sigaction sa;
    int interactive = isatty(STDIN_FILENO);
    char prompt[96];

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigint;          /* no SA_RESTART: reads return EINTR */
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);

    if (interactive)
        banner();
#ifdef HAVE_READLINE
    if (interactive) {
        rl_catch_signals = 0;
        rl_getc_function = shell_getc;
        rl_attempted_completion_function = complete;
    }
#endif

    for (;;) {
        char *line = NULL;
        char fbuf[MAX_LINE];

        if (have_sel)
            snprintf(prompt, sizeof prompt, "cve(%s) > ", sel_list.items[0].id);
        else
            snprintf(prompt, sizeof prompt, "cve > ");
        g_interrupted = 0;

#ifdef HAVE_READLINE
        if (interactive) {
            line = readline(prompt);
            if (g_interrupted) {           /* Ctrl+C at the prompt */
                free(line);
                printf("\n");
                continue;
            }
            if (!line)
                break;                     /* Ctrl+D */
            if (*line)
                add_history(line);
            if (run_line(line)) {
                free(line);
                break;
            }
            free(line);
            continue;
        }
#endif
        if (interactive) {
            fputs(prompt, stdout);
            fflush(stdout);
        }
        if (!fgets(fbuf, sizeof fbuf, stdin)) {
            if (errno == EINTR || g_interrupted) {
                clearerr(stdin);
                errno = 0;
                printf("\n");
                continue;
            }
            break;                         /* EOF */
        }
        fbuf[strcspn(fbuf, "\r\n")] = '\0';
        line = fbuf;
        if (!interactive && *line) {
            printf("%s%s\n", prompt, line); /* echo for scripts/logs */
            fflush(stdout);
        }
        if (run_line(line))
            break;
    }
    if (interactive)
        printf("\n종료합니다.\n");
    clear_selection();
    return 0;
}
