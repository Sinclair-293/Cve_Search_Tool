#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

int config_valid_key(const char *k)
{
    size_t n = strlen(k);
    if (n < 8 || n > 128)
        return 0;
    for (; *k; k++)
        if (!(isalnum((unsigned char)*k) || *k == '-' || *k == '_'))
            return 0;
    return 1;
}

static int config_dir(char *buf, size_t len)
{
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    int n;

    if (xdg && *xdg == '/')
        n = snprintf(buf, len, "%s/cve-tool", xdg);
    else if (home && *home == '/')
        n = snprintf(buf, len, "%s/.config/cve-tool", home);
    else
        return -1;
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

int config_path(char *buf, size_t len)
{
    char dir[1024];
    int n;

    if (config_dir(dir, sizeof dir) != 0)
        return -1;
    n = snprintf(buf, len, "%s/config", dir);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/* mkdir -p; the last component (our own directory) is forced to 0700 */
static int ensure_dir(const char *path)
{
    char tmp[1024];
    size_t i, n = strlen(path);
    struct stat st;

    if (n >= sizeof tmp)
        return -1;
    memcpy(tmp, path, n + 1);
    for (i = 1; i <= n; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char c = tmp[i];
            tmp[i] = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
                return -1;
            tmp[i] = c;
        }
    }
    /* must be a real directory owned by us, not a symlink */
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid())
        return -1;
    if ((st.st_mode & 077) != 0 && chmod(path, 0700) != 0)
        return -1;
    return 0;
}

int config_save_key(const char *key)
{
    char dir[1024], path[1100], tmp[1200];
    int fd, ok;
    FILE *fp;

    if (!config_valid_key(key)) {
        errno = EINVAL;
        return -1;
    }
    if (config_dir(dir, sizeof dir) != 0 || ensure_dir(dir) != 0)
        return -1;
    snprintf(path, sizeof path, "%s/config", dir);
    snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid());

    /* fresh temp file, never following a planted symlink; then atomic rename */
    unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    ok = fprintf(fp, "# cve-tool configuration\napi_key=%s\n", key) > 0;
    ok &= fflush(fp) == 0 && fsync(fileno(fp)) == 0;
    if (fclose(fp) != 0 || !ok) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static void trim(char *s)
{
    char *p = s, *e;
    while (*p == ' ' || *p == '\t')
        p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    e = s + strlen(s);
    while (e > s && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' ' || e[-1] == '\t'))
        *--e = '\0';
}

int config_load_key(char *buf, size_t len)
{
    char path[1100], line[512];
    const char *env = getenv("NVD_API_KEY");
    FILE *fp;
    int found = -1;

    if (env && *env) {
        if (!config_valid_key(env)) {
            fprintf(stderr, "경고: 환경변수 NVD_API_KEY 형식이 올바르지 않아 무시합니다.\n");
        } else {
            snprintf(buf, len, "%s", env);
            return 0;
        }
    }
    if (config_path(path, sizeof path) != 0)
        return -1;
    fp = fopen(path, "r");
    if (!fp)
        return -1;
    while (fgets(line, sizeof line, fp)) {
        trim(line);
        if (strncmp(line, "api_key=", 8) == 0) {
            char *v = line + 8;
            trim(v);
            if (config_valid_key(v)) {
                snprintf(buf, len, "%s", v);
                found = 0;
            }
        }
    }
    fclose(fp);
    return found;
}

int config_remove(void)
{
    char path[1100];
    if (config_path(path, sizeof path) != 0)
        return -1;
    return unlink(path);
}
