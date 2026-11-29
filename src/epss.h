#ifndef CVE_EPSS_H
#define CVE_EPSS_H

#include <stddef.h>

/* FIRST EPSS (Exploit Prediction Scoring System) lookup. */

typedef enum {
    EPSS_FAILED = 0,   /* lookup not done or failed: score is UNKNOWN (not zero) */
    EPSS_FOUND,        /* score present */
    EPSS_MISSING,      /* lookup succeeded but FIRST has no score for this CVE */
    EPSS_INVALID       /* FIRST returned an entry, but its values were malformed */
} epss_status_t;

typedef struct {
    char cve[32];
    epss_status_t status;
    double epss;           /* 0..1 */
    double percentile;     /* 0..1 */
    char date[16];         /* score date, YYYY-MM-DD */
} epss_t;

/* Fill items[i] (by items[i].cve). Returns 0 if every request succeeded. */
int epss_lookup(epss_t *items, size_t n, int quiet);

#endif
