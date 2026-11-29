#ifndef CVE_NVD_H
#define CVE_NVD_H

#include <stddef.h>
#include <time.h>

/* One CPE match from the NVD "configurations" block. */
typedef struct {
    char part;              /* 'a' application, 'o' operating system, 'h' hardware */
    char vendor[64];
    char product[96];
    char range[256];        /* "2.0 이상 ~ 2.6.0 미만", "1.5", "모든 버전(*)" ... */
    char target_sw[48];     /* CPE target_sw field (e.g. "android"), or "" */
    int vulnerable;         /* 1 = vulnerable, 0 = required platform ("running on/with") */
} cpe_t;

/* One CVSS score entry (NVD keeps several: per version and per source). */
typedef struct {
    char version[8];        /* "4.0", "3.1", "3.0", "2.0" */
    char source[96];        /* "nvd@nist.gov", CNA address, ... */
    char type[16];          /* "Primary" (NVD) or "Secondary" (CNA/ADP) */
    double score;
    char severity[16];
    char vector[512];
    double exploitability;  /* -1 if absent */
    double impact;          /* -1 if absent */
} cvss_t;

typedef struct {
    char *url;
    char *tags;             /* "Exploit, Third Party Advisory" or "" */
} ref_t;

typedef struct {
    char id[32];
    char published[32];     /* "2026-11-28T15:15:07.123" */
    char modified[32];
    char status[40];        /* vulnStatus: Analyzed, Awaiting Analysis, Rejected ... */
    char source_id[96];     /* sourceIdentifier (who assigned the CVE) */
    char cve_tags[128];     /* "disputed, unsupported-when-assigned" or "" */

    /* selected score (newest CVSS version, NVD Primary preferred) */
    double score;           /* -1 if not scored */
    char severity[16];      /* CRITICAL/HIGH/MEDIUM/LOW/NONE or "N/A" */
    char cvss_version[8];
    char vector[512];
    char score_source[96];
    cvss_t *metrics;        /* every CVSS entry NVD returned */
    size_t nmetrics;

    char *description;      /* English description (sanitized) */
    ref_t *refs;
    size_t nrefs;
    char **cwes;            /* "CWE-787", "NVD-CWE-noinfo" ... */
    size_t ncwes;
    char **products;        /* vulnerable products: "vendor product (version range)" */
    size_t nproducts;
    cpe_t *cpes;            /* all CPE matches (vulnerable + platform) */
    size_t ncpes;
    size_t ncpes_total;     /* matches seen, including ones beyond the storage cap */

    /* CISA Known Exploited Vulnerabilities (only set if listed) */
    char kev_added[16];
    char kev_due[16];
    char *kev_name;
    char *kev_action;

    /* NVD analyst notes (rare) */
    char *eval_comment;
    char *eval_impact;
    char *eval_solution;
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

/* Call once at program start / end. */
int nvd_global_init(void);
void nvd_global_cleanup(void);

/* Fetch CVEs from the NVD API 2.0. Returns 0 on success. */
int nvd_fetch(const nvd_query_t *q, cve_list_t *out);

void cve_list_free(cve_list_t *list);

/* Make untrusted text safe for a terminal: drop control characters
 * (C0, DEL, C1) and replace invalid UTF-8 with '?'. In place. */
void text_sanitize(char *s);

#endif
