#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "commands.h"
#include "http.h"
#include "shell.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    int i, rc;
    const char *nc = getenv("NO_COLOR");

    use_color = isatty(STDOUT_FILENO) && !(nc && *nc);
    for (i = 1; i < argc; i++)
        if (strcmp(argv[i], "--no-color") == 0)
            use_color = 0;

    if (argc >= 2 && (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "-h") == 0 ||
                      strcmp(argv[1], "--help") == 0)) {
        print_help(0);
        return 0;
    }
    if (argc >= 2 && (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0)) {
        printf("cve-tool " CVE_TOOL_VERSION "\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "config") == 0)
        return cmd_config(argc - 1, argv + 1);

    if (http_global_init() != 0) {
        fprintf(stderr, "오류: 네트워크 라이브러리 초기화 실패\n");
        return 2;
    }
    if (argc < 2 || (argc == 2 && strcmp(argv[1], "--no-color") == 0))
        rc = shell_run();                                  /* `cve` alone: interactive */
    else if (strcmp(argv[1], "search") == 0)
        rc = cmd_search(argc - 1, argv + 1);
    else if (strcmp(argv[1], "info") == 0 || strcmp(argv[1], "show") == 0)
        rc = cmd_info(argc - 1, argv + 1);
    else if (strncasecmp(argv[1], "CVE-", 4) == 0)        /* cve CVE-2024-1234 */
        rc = cmd_info(argc, argv);
    else if (strcmp(argv[1], "watch") == 0)
        rc = cmd_watch(argc - 1, argv + 1);
    else {
        fprintf(stderr, "알 수 없는 명령: %s\n'cve help' 로 사용법을 확인하세요.\n", argv[1]);
        rc = 1;
    }
    http_global_cleanup();
    return rc;
}
