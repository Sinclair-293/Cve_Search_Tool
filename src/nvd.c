#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "nvd.h"

#include <cjson/cJSON.h>
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NVD_DEFAULT_URL   "https://services.nvd.nist.gov/rest/json/cves/2.0"
#define NVD_PAGE_SIZE     2000
#define NVD_MAX_WINDOW    120     /* NVD limit: max days per date range */
#define NVD_RETRIES       3

typedef struct {
    char *data;
    size_t len;
} buf_t;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *ud)
{
    buf_t *b = ud;
    size_t n = size * nmemb;
    char *p = realloc(b->data, b->len + n + 1);
    if (!p)
        return 0;
    b->data = p;
    memcpy(b->data + b->len, ptr, n);
    b->len += n;
    b->data[b->len] = '\0';
    return n;
}

static char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

static void cve_free(cve_t *c)
{
    size_t i;
    free(c->description);
    for (i = 0; i < c->nrefs; i++)
        free(c->refs[i]);
    free(c->refs);
    for (i = 0; i < c->ncwes; i++)
        free(c->cwes[i]);
    free(c->cwes);
    for (i = 0; i < c->nproducts; i++)
        free(c->products[i]);
    free(c->products);
    free(c->cpes);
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

static void copy_str(char *dst, size_t len, const char *src)
{
    snprintf(dst, len, "%s", src ? src : "");
}

/* Pick the best CVSS metric: newest version first, "Primary" source preferred. */
static void parse_metrics(const cJSON *metrics, cve_t *c)
{
    static const struct { const char *key; const char *ver; } order[] = {
        { "cvssMetricV40", "4.0" },
        { "cvssMetricV31", "3.1" },
        { "cvssMetricV30", "3.0" },
        { "cvssMetricV2",  "2.0" },
    };
    size_t i;

    c->score = -1;
    copy_str(c->severity, sizeof c->severity, "N/A");
    if (!metrics)
        return;

    for (i = 0; i < sizeof order / sizeof order[0]; i++) {
        const cJSON *arr = cJSON_GetObjectItemCaseSensitive(metrics, order[i].key);
        const cJSON *m, *pick = NULL;
        if (!cJSON_IsArray(arr) || cJSON_GetArraySize(arr) == 0)
            continue;
        cJSON_ArrayForEach(m, arr) {
            const char *type = jstr(m, "type");
            if (!pick)
                pick = m;
            if (type && strcmp(type, "Primary") == 0) {
                pick = m;
                break;
            }
        }
        if (pick) {
            const cJSON *data = cJSON_GetObjectItemCaseSensitive(pick, "cvssData");
            const cJSON *score = cJSON_GetObjectItemCaseSensitive(data, "baseScore");
            const char *sev = jstr(data, "baseSeverity");
            if (!sev)
                sev = jstr(pick, "baseSeverity"); /* CVSS v2 keeps it here */
            if (cJSON_IsNumber(score))
                c->score = score->valuedouble;
            if (sev)
                copy_str(c->severity, sizeof c->severity, sev);
            copy_str(c->vector, sizeof c->vector, jstr(data, "vectorString"));
            copy_str(c->cvss_version, sizeof c->cvss_version, order[i].ver);
            return;
        }
    }
}

#define MAX_PRODUCTS 30
#define MAX_CPES     300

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
    (*arr)[(*n)++] = xstrdup(val);
}

/* "cpe:2.3:a:apache:log4j:2.14.1:*:..." -> field idx (0-based after "cpe:2.3:") */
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
                char vendor[64], product[96], ver[64], range[200], line[400];

                char tsw[48];
                size_t k;
                int dup = 0, is_vul = cJSON_IsTrue(vul);

                char part;

                if (!crit || strncmp(crit, "cpe:2.3:", 8) != 0 || !crit[8])
                    continue;
                part = crit[8];
                cpe_field(crit, 1, vendor, sizeof vendor);
                cpe_field(crit, 2, product, sizeof product);
                cpe_field(crit, 3, ver, sizeof ver);
                cpe_field(crit, 8, tsw, sizeof tsw); /* target_sw */
                if (strcmp(tsw, "*") == 0 || strcmp(tsw, "-") == 0)
                    tsw[0] = '\0';
                range[0] = '\0';
                if (si || se || ei || ee) {
                    snprintf(range, sizeof range, "%s%s%s%s%s",
                             si ? si : se ? se : "", si ? " 이상" : se ? " 초과" : "",
                             (si || se) && (ei || ee) ? " ~ " : "",
                             ei ? ei : ee ? ee : "", ei ? " 이하" : ee ? " 미만" : "");
                } else if (ver[0] && strcmp(ver, "*") != 0 && strcmp(ver, "-") != 0) {
                    snprintf(range, sizeof range, "%s", ver);
                } else {
                    snprintf(range, sizeof range, "전체 버전");
                }

                /* structured entry (deduplicated) */
                for (k = 0; k < c->ncpes; k++) {
                    const cpe_t *e = &c->cpes[k];
                    if (e->part == part && e->vulnerable == is_vul &&
                        strcmp(e->vendor, vendor) == 0 && strcmp(e->product, product) == 0 &&
                        strcmp(e->range, range) == 0 && strcmp(e->target_sw, tsw) == 0)
                        dup = 1;
                }
                if (!dup && c->ncpes < MAX_CPES) {
                    cpe_t *p = realloc(c->cpes, (c->ncpes + 1) * sizeof *p);
                    if (p) {
                        cpe_t *e = &p[c->ncpes++];
                        c->cpes = p;
                        memset(e, 0, sizeof *e);
                        e->part = part;
                        e->vulnerable = is_vul;
                        copy_str(e->vendor, sizeof e->vendor, vendor);
                        copy_str(e->product, sizeof e->product, product);
                        copy_str(e->range, sizeof e->range, range);
                        copy_str(e->target_sw, sizeof e->target_sw, tsw);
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

static int parse_cve(const cJSON *cvej, cve_t *c)
{
    const cJSON *descs, *d, *refs, *r, *weak, *w;
    const char *desc = NULL;

    memset(c, 0, sizeof *c);
    copy_str(c->id, sizeof c->id, jstr(cvej, "id"));
    copy_str(c->published, sizeof c->published, jstr(cvej, "published"));
    copy_str(c->modified, sizeof c->modified, jstr(cvej, "lastModified"));
    if (!c->id[0])
        return -1;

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
    c->description = xstrdup(desc ? desc : "(설명 없음)");

    parse_metrics(cJSON_GetObjectItemCaseSensitive(cvej, "metrics"), c);

    refs = cJSON_GetObjectItemCaseSensitive(cvej, "references");
    if (cJSON_IsArray(refs) && cJSON_GetArraySize(refs) > 0) {
        c->refs = calloc((size_t)cJSON_GetArraySize(refs), sizeof(char *));
        cJSON_ArrayForEach(r, refs) {
            const char *url = jstr(r, "url");
            if (url && c->refs)
                c->refs[c->nrefs++] = xstrdup(url);
        }
    }

    parse_products(cJSON_GetObjectItemCaseSensitive(cvej, "configurations"), c);

    weak = cJSON_GetObjectItemCaseSensitive(cvej, "weaknesses");
    cJSON_ArrayForEach(w, weak) {
        const cJSON *wd, *x;
        wd = cJSON_GetObjectItemCaseSensitive(w, "description");
        cJSON_ArrayForEach(x, wd) {
            const char *val = jstr(x, "value");
            size_t k;
            int dup = 0;
            char **p;
            if (!val || strncmp(val, "CWE-", 4) != 0)
                continue;
            for (k = 0; k < c->ncwes; k++)
                if (strcmp(c->cwes[k], val) == 0)
                    dup = 1;
            if (dup)
                continue;
            p = realloc(c->cwes, (c->ncwes + 1) * sizeof *p);
            if (!p)
                continue;
            c->cwes = p;
            c->cwes[c->ncwes++] = xstrdup(val);
        }
    }
    return 0;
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
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "cve-tool/1.0");
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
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

        if (rc != CURLE_OK) {
            fprintf(stderr, "오류: 네트워크 요청 실패 (%s)\n", curl_easy_strerror(rc));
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
            int wait = (api_key && *api_key) ? 2 * (attempt + 1) : 6 * (attempt + 1);
            if (!quiet)
                fprintf(stderr, "  %d초 후 재시도합니다... (%d/%d)\n", wait, attempt + 2, NVD_RETRIES);
            sleep((unsigned)wait);
        }
    }
    curl_slist_free_all(hdrs);
    return json;
}

static void fmt_time(time_t t, char *buf, size_t len)
{
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%S.000", &tm);
}

/* Build URL for one page. start/end may be NULL (no date filter). */
static void build_url(CURL *curl, char *url, size_t len, const nvd_query_t *q,
                      const char *start, const char *end, long index, int per_page)
{
    const char *base = getenv("CVE_API_URL");
    size_t n;

    if (!base || !*base)
        base = NVD_DEFAULT_URL;
    n = (size_t)snprintf(url, len, "%s?resultsPerPage=%d&startIndex=%ld", base, per_page, index);

    if (q->cve_id && n < len) {
        char *e = curl_easy_escape(curl, q->cve_id, 0);
        n += (size_t)snprintf(url + n, len - n, "&cveId=%s", e ? e : "");
        curl_free(e);
    }
    if (q->keyword && *q->keyword && n < len) {
        char *e = curl_easy_escape(curl, q->keyword, 0);
        n += (size_t)snprintf(url + n, len - n, "&keywordSearch=%s", e ? e : "");
        curl_free(e);
    }
    if (q->severity && *q->severity && n < len)
        n += (size_t)snprintf(url + n, len - n, "&cvssV3Severity=%s", q->severity);
    if (start && end && n < len)
        snprintf(url + n, len - n, "&pubStartDate=%s&pubEndDate=%s", start, end);
}

/* Fetch pages for one query window. Returns 0 on success. */
static int fetch_window(CURL *curl, const nvd_query_t *q, const char *start,
                        const char *end, cve_list_t *out, long budget, int *first_req)
{
    char url[2048];
    long index = 0, total = -1;
    int delay_ms = (q->api_key && *q->api_key) ? 700 : 6500; /* NVD rate limits */

    size_t base_count = out->count;
    long budget_left = budget - (long)out->count;

    for (;;) {
        cJSON *j, *vulns, *v;
        const cJSON *tr;
        int page = NVD_PAGE_SIZE;
        int got = 0;

        if ((long)out->count >= budget)
            break;
        if (!*first_req)
            usleep((useconds_t)delay_ms * 1000);
        *first_req = 0;

        build_url(curl, url, sizeof url, q, start, end, index, page);
        if (!q->quiet && index > 0)
            fprintf(stderr, "  ... %ld 번째 결과부터 가져오는 중\n", index);
        j = http_get_json(curl, url, q->api_key, q->quiet);
        if (!j)
            return -1;

        tr = cJSON_GetObjectItemCaseSensitive(j, "totalResults");
        if (total < 0) {
            total = cJSON_IsNumber(tr) ? (long)tr->valuedouble : 0;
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
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0)
        return -1;
    curl = curl_easy_init();
    if (!curl) {
        curl_global_cleanup();
        return -1;
    }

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
    curl_global_cleanup();
    return rc;
}
