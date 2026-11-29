#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "nvd.h"

#include <cjson/cJSON.h>
#include <curl/curl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NVD_DEFAULT_URL   "https://services.nvd.nist.gov/rest/json/cves/2.0"
#define NVD_PAGE_SIZE     2000
#define NVD_MAX_WINDOW    120               /* NVD limit: max days per date range */
#define NVD_RETRIES       3
#define MAX_RESPONSE      (256u << 20)      /* refuse bodies larger than 256 MiB */
#define MAX_METRICS       16
#define MAX_PRODUCTS      30
#define MAX_CPES          300

/* ---------- text safety ---------- */

/* Length of a valid UTF-8 sequence at p (1..4), 0 if invalid, -1 if truncated at NUL. */
static int utf8_len(const unsigned char *p)
{
    int n, i;
    unsigned cp;

    if (p[0] < 0x80)
        return 1;
    if (p[0] >= 0xC2 && p[0] <= 0xDF) { n = 2; cp = p[0] & 0x1F; }
    else if (p[0] >= 0xE0 && p[0] <= 0xEF) { n = 3; cp = p[0] & 0x0F; }
    else if (p[0] >= 0xF0 && p[0] <= 0xF4) { n = 4; cp = p[0] & 0x07; }
    else return 0;
    for (i = 1; i < n; i++) {
        if (p[i] == 0)
            return -1;
        if ((p[i] & 0xC0) != 0x80)
            return 0;
        cp = (cp << 6) | (p[i] & 0x3F);
    }
    if ((n == 3 && cp < 0x800) || (n == 4 && (cp < 0x10000 || cp > 0x10FFFF)) ||
        (cp >= 0xD800 && cp <= 0xDFFF))
        return 0; /* overlong, out of range or surrogate */
    return n;
}

void text_sanitize(char *s)
{
    unsigned char *r = (unsigned char *)s, *w = (unsigned char *)s;

    if (!s)
        return;
    while (*r) {
        int n = utf8_len(r);
        if (n == 1) {
            if (*r == '\t' || *r == '\n' || *r == '\r')
                *w++ = ' ';
            else if (*r >= 0x20 && *r != 0x7F)
                *w++ = *r;          /* other C0 controls and DEL are dropped */
            r++;
        } else if (n > 1) {
            /* drop C1 controls (U+0080..U+009F) and bidi overrides that can
             * reorder text on screen (U+202A..U+202E, U+2066..U+2069) */
            int drop = (n == 2 && r[0] == 0xC2 && r[1] < 0xA0) ||
                       (n == 3 && r[0] == 0xE2 && r[1] == 0x80 && r[2] >= 0xAA && r[2] <= 0xAE) ||
                       (n == 3 && r[0] == 0xE2 && r[1] == 0x81 && r[2] >= 0xA6 && r[2] <= 0xA9);
            if (!drop) {
                memmove(w, r, (size_t)n);
                w += n;
            }
            r += n;
        } else if (n < 0) {
            break;                  /* sequence cut off by truncation: drop it */
        } else {
            *w++ = '?';             /* invalid byte */
            r++;
        }
    }
    *w = '\0';
}

static char *dup_clean(const char *s)
{
    size_t n = strlen(s ? s : "") + 1;
    char *p = malloc(n);
    if (p) {
        memcpy(p, s ? s : "", n);
        text_sanitize(p);
    }
    return p;
}

static void copy_clean(char *dst, size_t len, const char *src)
{
    snprintf(dst, len, "%s", src ? src : "");
    text_sanitize(dst);
}

/* ---------- HTTP ---------- */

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
        return 0; /* abort transfer */
    p = realloc(b->data, b->len + n + 1);
    if (!p)
        return 0;
    b->data = p;
    memcpy(b->data + b->len, ptr, n);
    b->len += n;
    b->data[b->len] = '\0';
    return n;
}

static void sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

int nvd_global_init(void)
{
    return curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK ? 0 : -1;
}

void nvd_global_cleanup(void)
{
    curl_global_cleanup();
}

/* Perform one HTTP GET with retries. Returns parsed JSON or NULL. */
static cJSON *http_get_json(CURL *curl, const char *url, const char *api_key, int quiet)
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

    for (attempt = 0; attempt < NVD_RETRIES; attempt++) {
        buf_t b = { NULL, 0 };
        long code = 0;
        CURLcode rc;

        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &b);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "cve-tool/1.1");
        /* Never follow redirects: custom headers (our apiKey) would be sent to
         * whatever host the redirect points at. */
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

        rc = curl_easy_perform(curl);
        if (rc == CURLE_OK)
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);

        if (rc == CURLE_OK && code == 200) {
            json = cJSON_Parse(b.data ? b.data : "");
            free(b.data);
            if (!json)
                fprintf(stderr, "오류: API 응답(JSON)을 해석할 수 없습니다.\n");
            break;
        }
        free(b.data);

        if (rc == CURLE_WRITE_ERROR) {
            fprintf(stderr, "오류: 응답이 너무 커서 중단했습니다.\n");
            break;
        } else if (rc != CURLE_OK) {
            fprintf(stderr, "오류: 네트워크 요청 실패 (%s)\n", curl_easy_strerror(rc));
        } else if (code >= 300 && code < 400) {
            fprintf(stderr, "오류: HTTP %ld 리다이렉트 응답 - 보안상 따라가지 않습니다.\n", code);
            break;
        } else if (code == 403 || code == 401) {
            fprintf(stderr, "오류: HTTP %ld - API 키가 잘못되었거나 요청 한도를 초과했습니다.\n", code);
            if (code == 401 || (api_key && *api_key && attempt == NVD_RETRIES - 1))
                fprintf(stderr, "      'cve config set-key' 로 키를 다시 등록해 보세요.\n");
        } else if (code == 404) {
            fprintf(stderr, "오류: HTTP 404 - 잘못된 검색 조건이거나 API 키가 유효하지 않습니다.\n");
            break; /* not retryable */
        } else {
            fprintf(stderr, "오류: HTTP %ld 응답\n", code);
        }

        if (attempt + 1 < NVD_RETRIES) {
            int wait = (api_key && *api_key) ? 3 * (attempt + 1) : 10 * (attempt + 1);
            if (!quiet)
                fprintf(stderr, "  %d초 후 재시도합니다... (%d/%d)\n", wait, attempt + 2, NVD_RETRIES);
            sleep_ms(wait * 1000L);
        }
    }
    curl_slist_free_all(hdrs);
    return json;
}

/* ---------- parsing ---------- */

static void cve_free(cve_t *c)
{
    size_t i;
    free(c->description);
    for (i = 0; i < c->nrefs; i++) {
        free(c->refs[i].url);
        free(c->refs[i].tags);
    }
    free(c->refs);
    for (i = 0; i < c->ncwes; i++)
        free(c->cwes[i]);
    free(c->cwes);
    for (i = 0; i < c->nproducts; i++)
        free(c->products[i]);
    free(c->products);
    free(c->cpes);
    free(c->metrics);
    free(c->kev_name);
    free(c->kev_action);
    free(c->eval_comment);
    free(c->eval_impact);
    free(c->eval_solution);
}

void cve_list_free(cve_list_t *list)
{
    size_t i;
    for (i = 0; i < list->count; i++)
        cve_free(&list->items[i]);
    free(list->items);
    list->items = NULL;
    list->count = list->cap = 0;
}

static int list_push(cve_list_t *l, const cve_t *c)
{
    if (l->count == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 256;
        cve_t *p = realloc(l->items, nc * sizeof *p);
        if (!p)
            return -1;
        l->items = p;
        l->cap = nc;
    }
    l->items[l->count++] = *c;
    return 0;
}

static const char *jstr(const cJSON *obj, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsString(v) && v->valuestring ? v->valuestring : NULL;
}

static double jnum(const cJSON *obj, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsNumber(v) ? v->valuedouble : -1;
}

static void parse_metrics(const cJSON *metrics, cve_t *c)
{
    static const struct { const char *key; const char *ver; } order[] = {
        { "cvssMetricV40", "4.0" },
        { "cvssMetricV31", "3.1" },
        { "cvssMetricV30", "3.0" },
        { "cvssMetricV2",  "2.0" },
    };
    size_t i, k;
    long pick = -1;

    c->score = -1;
    copy_clean(c->severity, sizeof c->severity, "N/A");
    if (!metrics)
        return;

    for (i = 0; i < sizeof order / sizeof order[0]; i++) {
        const cJSON *arr = cJSON_GetObjectItemCaseSensitive(metrics, order[i].key);
        const cJSON *m;

        cJSON_ArrayForEach(m, arr) {
            const cJSON *data = cJSON_GetObjectItemCaseSensitive(m, "cvssData");
            const char *sev = jstr(data, "baseSeverity");
            cvss_t *e, *p;

            if (c->nmetrics >= MAX_METRICS || !data)
                continue;
            p = realloc(c->metrics, (c->nmetrics + 1) * sizeof *p);
            if (!p)
                continue;
            c->metrics = p;
            e = &p[c->nmetrics];
            memset(e, 0, sizeof *e);
            copy_clean(e->version, sizeof e->version, order[i].ver);
            copy_clean(e->source, sizeof e->source, jstr(m, "source"));
            copy_clean(e->type, sizeof e->type, jstr(m, "type"));
            copy_clean(e->vector, sizeof e->vector, jstr(data, "vectorString"));
            e->score = jnum(data, "baseScore");
            if (!sev)
                sev = jstr(m, "baseSeverity"); /* CVSS v2 keeps it here */
            copy_clean(e->severity, sizeof e->severity, sev ? sev : "N/A");
            e->exploitability = jnum(m, "exploitabilityScore");
            e->impact = jnum(m, "impactScore");

            c->nmetrics++;
        }
    }
    /* selected score: newest CVSS version; within it NVD's "Primary" entry,
     * otherwise the first entry of that version. Metrics are stored newest first. */
    for (k = 0; k < c->nmetrics; k++) {
        if (pick >= 0 && strcmp(c->metrics[k].version, c->metrics[pick].version) != 0)
            break;
        if (pick < 0 || (strcmp(c->metrics[k].type, "Primary") == 0 &&
                         strcmp(c->metrics[pick].type, "Primary") != 0))
            pick = (long)k;
    }
    if (pick >= 0) {
        const cvss_t *e = &c->metrics[pick];
        c->score = e->score;
        copy_clean(c->severity, sizeof c->severity, e->severity);
        copy_clean(c->vector, sizeof c->vector, e->vector);
        copy_clean(c->cvss_version, sizeof c->cvss_version, e->version);
        copy_clean(c->score_source, sizeof c->score_source, e->source);
    }
}

static void add_unique(char ***arr, size_t *n, const char *val)
{
    size_t k;
    char **p;
    for (k = 0; k < *n; k++)
        if (strcmp((*arr)[k], val) == 0)
            return;
    p = realloc(*arr, (*n + 1) * sizeof *p);
    if (!p)
        return;
    *arr = p;
    (*arr)[(*n)++] = dup_clean(val);
}

/* "cpe:2.3:a:apache:log4j:2.14.1:*:..." -> field idx (0-based after "cpe:2.3:"),
 * with CPE escapes ("\:") removed and '_' shown as ' '. */
static void cpe_field(const char *cpe, int idx, char *out, size_t len)
{
    const char *p = cpe;
    int f = 0;
    size_t o = 0;

    out[0] = '\0';
    if (strncmp(p, "cpe:2.3:", 8) != 0)
        return;
    p += 8;
    while (*p && f < idx) {
        if (*p == '\\' && p[1]) {
            p += 2;
            continue;
        }
        if (*p == ':')
            f++;
        p++;
    }
    while (*p && *p != ':' && o + 1 < len) {
        if (*p == '\\' && p[1])
            p++;
        out[o++] = (*p == '_') ? ' ' : *p;
        p++;
    }
    out[o] = '\0';
    text_sanitize(out);
}

static int cpe_any(const char *v)
{
    return v[0] == '\0' || strcmp(v, "*") == 0;
}

static void parse_products(const cJSON *configs, cve_t *c)
{
    const cJSON *cfg, *node, *m;

    cJSON_ArrayForEach(cfg, configs) {
        cJSON_ArrayForEach(node, cJSON_GetObjectItemCaseSensitive(cfg, "nodes")) {
            cJSON_ArrayForEach(m, cJSON_GetObjectItemCaseSensitive(node, "cpeMatch")) {
                const cJSON *vul = cJSON_GetObjectItemCaseSensitive(m, "vulnerable");
                const char *crit = jstr(m, "criteria");
                const char *si = jstr(m, "versionStartIncluding");
                const char *se = jstr(m, "versionStartExcluding");
                const char *ei = jstr(m, "versionEndIncluding");
                const char *ee = jstr(m, "versionEndExcluding");
                char vendor[64], product[96], ver[64], upd[48], tsw[48], range[256], line[512];
                size_t k;
                int dup = 0, is_vul = cJSON_IsTrue(vul);
                char part;

                if (!crit || strncmp(crit, "cpe:2.3:", 8) != 0 || !crit[8])
                    continue;
                c->ncpes_total++;
                part = crit[8];
                cpe_field(crit, 1, vendor, sizeof vendor);
                cpe_field(crit, 2, product, sizeof product);
                cpe_field(crit, 3, ver, sizeof ver);
                cpe_field(crit, 4, upd, sizeof upd);
                cpe_field(crit, 8, tsw, sizeof tsw); /* target_sw */
                if (cpe_any(tsw) || strcmp(tsw, "-") == 0)
                    tsw[0] = '\0';

                if (si || se || ei || ee) {
                    char a[100], b[100]; /* 99+7+3+99+7 = 215 < sizeof range */
                    copy_clean(a, sizeof a, si ? si : se);
                    copy_clean(b, sizeof b, ei ? ei : ee);
                    snprintf(range, sizeof range, "%s%s%s%s%s",
                             (si || se) ? a : "", si ? " 이상" : se ? " 초과" : "",
                             (si || se) && (ei || ee) ? " ~ " : "",
                             (ei || ee) ? b : "", ei ? " 이하" : ee ? " 미만" : "");
                } else if (cpe_any(ver)) {
                    snprintf(range, sizeof range, "모든 버전(*)");
                } else if (strcmp(ver, "-") == 0) {
                    snprintf(range, sizeof range, "버전 구분 없음(-)");
                } else if (!cpe_any(upd) && strcmp(upd, "-") != 0) {
                    snprintf(range, sizeof range, "%s %s", ver, upd);
                } else {
                    snprintf(range, sizeof range, "%s", ver);
                }

                for (k = 0; k < c->ncpes && !dup; k++) {
                    const cpe_t *e = &c->cpes[k];
                    dup = e->part == part && e->vulnerable == is_vul &&
                          strcmp(e->vendor, vendor) == 0 && strcmp(e->product, product) == 0 &&
                          strcmp(e->range, range) == 0 && strcmp(e->target_sw, tsw) == 0;
                }
                if (!dup && c->ncpes < MAX_CPES) {
                    cpe_t *p = realloc(c->cpes, (c->ncpes + 1) * sizeof *p);
                    if (p) {
                        cpe_t *e = &p[c->ncpes++];
                        c->cpes = p;
                        memset(e, 0, sizeof *e);
                        e->part = part;
                        e->vulnerable = is_vul;
                        copy_clean(e->vendor, sizeof e->vendor, vendor);
                        copy_clean(e->product, sizeof e->product, product);
                        copy_clean(e->range, sizeof e->range, range);
                        copy_clean(e->target_sw, sizeof e->target_sw, tsw);
                    }
                }

                if (!is_vul || c->nproducts >= MAX_PRODUCTS)
                    continue;
                snprintf(line, sizeof line, "%s %s (%s)", vendor, product, range);
                add_unique(&c->products, &c->nproducts, line);
            }
        }
    }
}

static char *join_strings(const cJSON *arr)
{
    const cJSON *t;
    size_t len = 1;
    char *out;

    cJSON_ArrayForEach(t, arr)
        if (cJSON_IsString(t) && t->valuestring)
            len += strlen(t->valuestring) + 2;
    out = malloc(len);
    if (!out)
        return NULL;
    out[0] = '\0';
    cJSON_ArrayForEach(t, arr) {
        if (!cJSON_IsString(t) || !t->valuestring)
            continue;
        if (out[0])
            strcat(out, ", ");
        strcat(out, t->valuestring);
    }
    text_sanitize(out);
    return out;
}

static int parse_cve(const cJSON *cvej, cve_t *c)
{
    const cJSON *descs, *d, *refs, *r, *weak, *w, *tags, *t;
    const char *desc = NULL, *s;

    memset(c, 0, sizeof *c);
    copy_clean(c->id, sizeof c->id, jstr(cvej, "id"));
    copy_clean(c->published, sizeof c->published, jstr(cvej, "published"));
    copy_clean(c->modified, sizeof c->modified, jstr(cvej, "lastModified"));
    copy_clean(c->status, sizeof c->status, jstr(cvej, "vulnStatus"));
    copy_clean(c->source_id, sizeof c->source_id, jstr(cvej, "sourceIdentifier"));
    if (!c->id[0])
        return -1;

    tags = cJSON_GetObjectItemCaseSensitive(cvej, "cveTags");
    cJSON_ArrayForEach(t, tags) {
        char *j = join_strings(cJSON_GetObjectItemCaseSensitive(t, "tags"));
        if (j && *j) {
            size_t n = strlen(c->cve_tags);
            snprintf(c->cve_tags + n, sizeof c->cve_tags - n, "%s%s", n ? ", " : "", j);
            text_sanitize(c->cve_tags);
        }
        free(j);
    }

    descs = cJSON_GetObjectItemCaseSensitive(cvej, "descriptions");
    cJSON_ArrayForEach(d, descs) {
        const char *lang = jstr(d, "lang");
        const char *val = jstr(d, "value");
        if (!val)
            continue;
        if (!desc)
            desc = val;
        if (lang && strcmp(lang, "en") == 0) {
            desc = val;
            break;
        }
    }
    c->description = dup_clean(desc ? desc : "(설명 없음)");

    parse_metrics(cJSON_GetObjectItemCaseSensitive(cvej, "metrics"), c);

    refs = cJSON_GetObjectItemCaseSensitive(cvej, "references");
    if (cJSON_IsArray(refs) && cJSON_GetArraySize(refs) > 0) {
        c->refs = calloc((size_t)cJSON_GetArraySize(refs), sizeof *c->refs);
        cJSON_ArrayForEach(r, refs) {
            const char *url = jstr(r, "url");
            if (url && c->refs) {
                c->refs[c->nrefs].url = dup_clean(url);
                c->refs[c->nrefs].tags = join_strings(cJSON_GetObjectItemCaseSensitive(r, "tags"));
                c->nrefs++;
            }
        }
    }

    parse_products(cJSON_GetObjectItemCaseSensitive(cvej, "configurations"), c);

    weak = cJSON_GetObjectItemCaseSensitive(cvej, "weaknesses");
    cJSON_ArrayForEach(w, weak) {
        const cJSON *x;
        cJSON_ArrayForEach(x, cJSON_GetObjectItemCaseSensitive(w, "description")) {
            const char *val = jstr(x, "value");
            if (val && (strncmp(val, "CWE-", 4) == 0 || strncmp(val, "NVD-CWE-", 8) == 0))
                add_unique(&c->cwes, &c->ncwes, val);
        }
    }

    if ((s = jstr(cvej, "cisaExploitAdd")) != NULL) {
        copy_clean(c->kev_added, sizeof c->kev_added, s);
        copy_clean(c->kev_due, sizeof c->kev_due, jstr(cvej, "cisaActionDue"));
        if ((s = jstr(cvej, "cisaVulnerabilityName")) != NULL)
            c->kev_name = dup_clean(s);
        if ((s = jstr(cvej, "cisaRequiredAction")) != NULL)
            c->kev_action = dup_clean(s);
    }
    if ((s = jstr(cvej, "evaluatorComment")) != NULL)
        c->eval_comment = dup_clean(s);
    if ((s = jstr(cvej, "evaluatorImpact")) != NULL)
        c->eval_impact = dup_clean(s);
    if ((s = jstr(cvej, "evaluatorSolution")) != NULL)
        c->eval_solution = dup_clean(s);
    return 0;
}

/* ---------- querying ---------- */

static void fmt_time(time_t t, char *buf, size_t len)
{
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%S.000", &tm);
}

/* Build URL for one page. start/end may be NULL (no date filter). */
static int build_url(CURL *curl, char *url, size_t len, const nvd_query_t *q,
                     const char *start, const char *end, long index, int per_page)
{
    const char *base = getenv("CVE_API_URL");
    char *ek = NULL, *ei = NULL;
    int n;

    if (!base || !*base)
        base = NVD_DEFAULT_URL;
    if (q->cve_id)
        ei = curl_easy_escape(curl, q->cve_id, 0);
    if (q->keyword && *q->keyword)
        ek = curl_easy_escape(curl, q->keyword, 0);
    n = snprintf(url, len, "%s?resultsPerPage=%d&startIndex=%ld%s%s%s%s%s%s%s%s%s%s",
                 base, per_page, index,
                 ei ? "&cveId=" : "", ei ? ei : "",
                 ek ? "&keywordSearch=" : "", ek ? ek : "",
                 q->severity ? "&cvssV3Severity=" : "", q->severity ? q->severity : "",
                 start ? "&pubStartDate=" : "", start ? start : "",
                 end ? "&pubEndDate=" : "", end ? end : "");
    curl_free(ei);
    curl_free(ek);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/* Fetch pages for one query window. Returns 0 on success. */
static int fetch_window(CURL *curl, const nvd_query_t *q, const char *start,
                        const char *end, cve_list_t *out, long budget, int *first_req)
{
    char url[4096];
    long index = 0, total = -1;
    long delay_ms = (q->api_key && *q->api_key) ? 700 : 6500; /* NVD rate limits */
    size_t base_count = out->count;
    long budget_left = budget - (long)out->count;

    for (;;) {
        cJSON *j, *vulns, *v;
        long got = 0;

        if ((long)out->count >= budget)
            break;
        if (!*first_req)
            sleep_ms(delay_ms);
        *first_req = 0;

        if (build_url(curl, url, sizeof url, q, start, end, index, NVD_PAGE_SIZE) != 0) {
            fprintf(stderr, "오류: 검색어가 너무 깁니다.\n");
            return -1;
        }
        if (!q->quiet && index > 0)
            fprintf(stderr, "  ... %ld 번째 결과부터 가져오는 중\n", index);
        j = http_get_json(curl, url, q->api_key, q->quiet);
        if (!j)
            return -1;

        if (total < 0) {
            double tr = jnum(j, "totalResults");
            total = tr > 0 ? (long)tr : 0;
            out->total += total;
        }

        vulns = cJSON_GetObjectItemCaseSensitive(j, "vulnerabilities");
        cJSON_ArrayForEach(v, vulns) {
            cve_t c;
            if (parse_cve(cJSON_GetObjectItemCaseSensitive(v, "cve"), &c) == 0) {
                if (list_push(out, &c) != 0) {
                    cve_free(&c);
                    cJSON_Delete(j);
                    return -1;
                }
            }
            got++;
        }
        cJSON_Delete(j);

        /* NVD lists oldest first. If this window holds more than we may keep,
         * drop the first page and jump to the newest tail of the window. */
        if (index == 0 && total > budget_left && budget_left > 0) {
            while (out->count > base_count)
                cve_free(&out->items[--out->count]);
            index = total - budget_left;
            continue;
        }

        index += got;
        if (got == 0 || index >= total)
            break;
    }
    return 0;
}

int nvd_fetch(const nvd_query_t *q, cve_list_t *out)
{
    CURL *curl;
    int rc = 0, first_req = 1;

    memset(out, 0, sizeof *out);
    curl = curl_easy_init();
    if (!curl)
        return -1;

    if (!q->cve_id && (q->days > 0 || q->since > 0)) {
        /* split into <=120 day windows, newest first */
        time_t now = time(NULL);
        time_t end_t = now;
        time_t limit = q->since > 0 ? q->since : now - (time_t)q->days * 86400;

        while (end_t > limit && (long)out->count < q->max_fetch) {
            char s[40], e[40];
            time_t start_t = end_t - (time_t)NVD_MAX_WINDOW * 86400;
            if (start_t < limit)
                start_t = limit;
            fmt_time(start_t, s, sizeof s);
            fmt_time(end_t, e, sizeof e);
            if (fetch_window(curl, q, s, e, out, q->max_fetch, &first_req) != 0) {
                rc = -1;
                break;
            }
            end_t = start_t;
        }
    } else {
        rc = fetch_window(curl, q, NULL, NULL, out, q->max_fetch, &first_req);
    }

    curl_easy_cleanup(curl);
    return rc;
}
