#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "epss.h"
#include "http.h"
#include "text.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EPSS_DEFAULT_URL "https://api.first.org/data/v1/epss"
#define EPSS_CHUNK       30      /* CVE ids per request (keeps URLs short) */

/* Accept a JSON string or number holding a probability in [0, 1]. */
static int prob_value(const cJSON *v, double *out)
{
    char *end;
    double d;

    if (cJSON_IsNumber(v)) {
        d = v->valuedouble;
    } else if (cJSON_IsString(v) && v->valuestring && *v->valuestring) {
        d = strtod(v->valuestring, &end);
        if (*end != '\0')
            return -1;
    } else {
        return -1;
    }
    if (!(d >= 0.0 && d <= 1.0))   /* also rejects NaN */
        return -1;
    *out = d;
    return 0;
}

static int valid_date(const char *s)
{
    int i;
    if (strlen(s) != 10)
        return 0;
    for (i = 0; i < 10; i++) {
        if (i == 4 || i == 7) {
            if (s[i] != '-')
                return 0;
        } else if (!isdigit((unsigned char)s[i])) {
            return 0;
        }
    }
    return 1;
}

static int valid_id(const char *id)
{
    size_t i, n = strlen(id);
    if (n < 13 || n > 28 || strncmp(id, "CVE-", 4) != 0 || id[8] != '-')
        return 0;
    for (i = 4; i < n; i++)
        if (i != 8 && !isdigit((unsigned char)id[i]))
            return 0;
    return 1;
}

static int lookup_chunk(CURL *curl, epss_t *items, size_t n, int quiet)
{
    const char *base = getenv("CVE_EPSS_URL");
    char url[2048];
    size_t i;
    cJSON *j, *data, *d;
    const cJSON *status;

    if (!base || !*base)
        base = EPSS_DEFAULT_URL;
    snprintf(url, sizeof url, "%s?cve=", base);
    for (i = 0; i < n; i++)
        text_append(url, sizeof url, "%s%s", i ? "," : "", items[i].cve);

    j = http_get_json(curl, url, NULL, "EPSS(FIRST)", quiet);
    if (!j)
        return -1;
    status = cJSON_GetObjectItemCaseSensitive(j, "status");
    data = cJSON_GetObjectItemCaseSensitive(j, "data");
    if ((cJSON_IsString(status) && strcmp(status->valuestring, "OK") != 0) || !cJSON_IsArray(data)) {
        if (!quiet)
            fprintf(stderr, "오류: EPSS 응답 형식이 예상과 다릅니다.\n");
        cJSON_Delete(j);
        return -1;
    }

    /* request succeeded: anything not returned is "not in EPSS data" */
    for (i = 0; i < n; i++)
        items[i].status = EPSS_MISSING;

    cJSON_ArrayForEach(d, data) {
        const cJSON *cve = cJSON_GetObjectItemCaseSensitive(d, "cve");
        const cJSON *date = cJSON_GetObjectItemCaseSensitive(d, "date");
        double e, p;
        int ok;
        if (!cJSON_IsString(cve) || !cve->valuestring)
            continue;
        ok = prob_value(cJSON_GetObjectItemCaseSensitive(d, "epss"), &e) == 0 &&
             prob_value(cJSON_GetObjectItemCaseSensitive(d, "percentile"), &p) == 0;
        for (i = 0; i < n; i++) {
            if (strcmp(items[i].cve, cve->valuestring) != 0)
                continue;
            if (!ok) {              /* malformed values are never shown or guessed */
                items[i].status = EPSS_INVALID;
                continue;
            }
            items[i].status = EPSS_FOUND;
            items[i].epss = e;
            items[i].percentile = p;
            items[i].date[0] = '\0';
            if (cJSON_IsString(date) && date->valuestring && valid_date(date->valuestring))
                snprintf(items[i].date, sizeof items[i].date, "%s", date->valuestring);
        }
    }
    cJSON_Delete(j);
    return 0;
}

int epss_lookup(epss_t *items, size_t n, int quiet)
{
    CURL *curl;
    size_t i, start;
    int rc = 0;
    epss_t *batch[EPSS_CHUNK];

    for (i = 0; i < n; i++)
        items[i].status = EPSS_FAILED;
    if (n == 0)
        return 0;
    curl = curl_easy_init();
    if (!curl)
        return -1;

    /* only well-formed ids go into the URL */
    for (start = 0; start < n && !g_interrupted;) {
        epss_t tmp[EPSS_CHUNK];
        size_t k = 0;
        while (start < n && k < EPSS_CHUNK) {
            if (valid_id(items[start].cve)) {
                tmp[k] = items[start];
                batch[k] = &items[start];
                k++;
            }
            start++;
        }
        if (!k)
            break;
        if (lookup_chunk(curl, tmp, k, quiet) != 0)
            rc = -1;
        for (i = 0; i < k; i++)
            *batch[i] = tmp[i];
    }
    curl_easy_cleanup(curl);
    return rc;
}
