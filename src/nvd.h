#ifndef CVE_NVD_H
#define CVE_NVD_H

#include <stddef.h>
#include <time.h>

/* One CPE match from the NVD "configurations" block. */
typedef struct {
    char part;              /* 'a' application, 'o' operating system, 'h' hardware */
    char vendor[64];
    char product[96];
    char range[200];        /* "2.0 이상 ~ 2.6.0 미만", "1.5", "전체 버전" */
    char target_sw[48];     /* platform an application runs on (e.g. "android"), or "" */
    int vulnerable;         /* 1 = this product is vulnerable, 0 = running-on platform */
} cpe_t;

typedef struct {
    char id[32];
    char published[32];     /* "2026-11-28T15:15:07.123" */
    char modified[32];
    double score;           /* CVSS base score, -1 if not scored */
    char severity[16];      /* CRITICAL/HIGH/MEDIUM/LOW/NONE or "N/A" */
    char cvss_version[8];   /* "4.0", "3.1", "3.0", "2.0" or "" */
    char vector[160];
    char *description;      /* heap-allocated, English description */
    char **refs;            /* heap-allocated reference URLs */
    size_t nrefs;
    char **cwes;            /* heap-allocated CWE ids */
    size_t ncwes;
    char **products;        /* affected products: "vendor product (version range)" */
    size_t nproducts;
    cpe_t *cpes;            /* all CPE matches (vulnerable + platform) */
    size_t ncpes;
} cve_t;

typedef struct {
    cve_t *items;
    size_t count;
    size_t cap;
    long total;             /* totalResults reported by the API */
} cve_list_t;

typedef struct {
    const char *api_key;    /* may be NULL */
    const char *keyword;    /* may be NULL */
    const char *cve_id;     /* exact CVE lookup, may be NULL */
    const char *severity;   /* CRITICAL/HIGH/MEDIUM/LOW, may be NULL */
    int days;               /* published within last N days (0 = no date filter) */
    time_t since;           /* if > 0: published since this time (overrides days) */
    long max_fetch;         /* upper bound of records to download */
    int quiet;              /* suppress progress output */
} nvd_query_t;

/* Fetch CVEs from the NVD API 2.0. Returns 0 on success. */
int nvd_fetch(const nvd_query_t *q, cve_list_t *out);

void cve_list_free(cve_list_t *list);

#endif
