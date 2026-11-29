#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "http.h"
#include "text.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define HTTP_RETRIES  3
#define MAX_RESPONSE  (256u << 20)   /* refuse bodies larger than 256 MiB */

volatile sig_atomic_t g_interrupted = 0;

typedef struct {
    char *data;
    size_t len;
} buf_t;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *ud)
{
    buf_t *b = ud;
    size_t n = size * nmemb;
    char *p;

    if (n > MAX_RESPONSE || b->len > MAX_RESPONSE - n)
        return 0;
    p = realloc(b->data, b->len + n + 1);
    if (!p)
        return 0;
    b->data = p;
    memcpy(b->data + b->len, ptr, n);
    b->len += n;
    b->data[b->len] = '\0';
    return n;
}

/* Keep the server's "message:" response header (NVD explains errors there). */
static size_t header_cb(char *buf, size_t size, size_t nitems, void *ud)
{
    char *msg = ud;
    size_t n = size * nitems;
    if (n > 8 && strncasecmp(buf, "message:", 8) == 0) {
        size_t start = 8, len;
        while (start < n && (buf[start] == ' ' || buf[start] == '\t'))
            start++;
        len = n - start;
        while (len && (buf[start + len - 1] == '\r' || buf[start + len - 1] == '\n'))
            len--;
        if (len > 300)
            len = 300;
        memcpy(msg, buf + start, len);
        msg[len] = '\0';
        text_sanitize(msg);
    }
    return n;
}

static int progress_cb(void *ud, curl_off_t a, curl_off_t b, curl_off_t c, curl_off_t d)
{
    (void)ud; (void)a; (void)b; (void)c; (void)d;
    return g_interrupted ? 1 : 0;   /* non-zero aborts the transfer */
}

void http_sleep_ms(long ms)
{
    while (ms > 0 && !g_interrupted) {
        struct timespec ts;
        long step = ms > 200 ? 200 : ms;
        ts.tv_sec = 0;
        ts.tv_nsec = step * 1000000L;
        nanosleep(&ts, NULL);
        ms -= step;
    }
}

int http_global_init(void)
{
    return curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK ? 0 : -1;
}

void http_global_cleanup(void)
{
    curl_global_cleanup();
}

cJSON *http_get_json(CURL *curl, const char *url, const char *api_key,
                     const char *service, int quiet)
{
    struct curl_slist *hdrs = NULL;
    char hdr[300];
    int attempt;
    cJSON *json = NULL;

    hdrs = curl_slist_append(hdrs, "Accept: application/json");
    if (api_key && *api_key) {
        snprintf(hdr, sizeof hdr, "apiKey: %s", api_key);
        hdrs = curl_slist_append(hdrs, hdr);
    }

    for (attempt = 0; attempt < HTTP_RETRIES && !g_interrupted; attempt++) {
        buf_t b = { NULL, 0 };
        long code = 0;
        CURLcode rc;
        char srvmsg[320] = "";

        curl_easy_reset(curl);
        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &b);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "cve-tool/1.2");
        /* Never follow redirects: custom headers (apiKey) would go to the new host. */
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#if LIBCURL_VERSION_NUM >= 0x075500
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https,http");
#else
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTPS | CURLPROTO_HTTP));
#endif
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 120L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 20L);
        curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, progress_cb);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, srvmsg);

        rc = curl_easy_perform(curl);
        if (rc == CURLE_OK)
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);

        if (rc == CURLE_OK && code == 200) {
            json = cJSON_Parse(b.data ? b.data : "");
            free(b.data);
            if (!json)
                fprintf(stderr, "오류: %s 응답(JSON)을 해석할 수 없습니다.\n", service);
            break;
        }
        free(b.data);

        if (rc == CURLE_OK && srvmsg[0])
            fprintf(stderr, "  서버 응답 메시지: %s\n", srvmsg);
        if (rc == CURLE_ABORTED_BY_CALLBACK || g_interrupted) {
            fprintf(stderr, "중단했습니다.\n");
            break;
        } else if (rc == CURLE_WRITE_ERROR) {
            fprintf(stderr, "오류: %s 응답이 너무 커서 중단했습니다.\n", service);
            break;
        } else if (rc != CURLE_OK) {
            fprintf(stderr, "오류: %s 요청 실패 (%s)\n", service, curl_easy_strerror(rc));
        } else if (code >= 300 && code < 400) {
            fprintf(stderr, "오류: %s HTTP %ld 리다이렉트 응답 - 보안상 따라가지 않습니다.\n", service, code);
            break;
        } else if (code == 401 || code == 403) {
            fprintf(stderr, "오류: %s HTTP %ld - %s\n", service, code,
                    api_key ? "API 키가 잘못되었거나 요청 한도를 초과했습니다." : "요청 한도를 초과했거나 거부되었습니다.");
        } else if (code == 404) {
            fprintf(stderr, "오류: %s HTTP 404 - %s\n", service,
                    api_key ? "잘못된 검색 조건이거나 API 키가 유효하지 않습니다." : "잘못된 요청입니다.");
            break;
        } else {
            fprintf(stderr, "오류: %s HTTP %ld 응답\n", service, code);
        }

        if (attempt + 1 < HTTP_RETRIES) {
            int wait = (api_key && *api_key) ? 3 * (attempt + 1) : 10 * (attempt + 1);
            if (!quiet)
                fprintf(stderr, "  %d초 후 재시도합니다... (%d/%d)\n", wait, attempt + 2, HTTP_RETRIES);
            http_sleep_ms(wait * 1000L);
        }
    }
    curl_slist_free_all(hdrs);
    return json;
}
