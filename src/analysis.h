#ifndef CVE_ANALYSIS_H
#define CVE_ANALYSIS_H

#include "epss.h"
#include "nvd.h"

/* Short attack-vector label from CVSS AV: "원격", "인접", "로컬", "물리" or "-" */
const char *analysis_vector_short(const cve_t *c);

/* Short weakness tag ("UAF", "OOB-Write", "SQLi" ...). Taken from the NVD CWE
 * when possible; otherwise from an explicit phrase in the description, in which
 * case *from_keyword is set to 1. Returns "-" when nothing matches. */
const char *analysis_type_tag(const cve_t *c, int *from_keyword);

/* Korean rendering of the MITRE title for a CWE id, or NULL if unknown */
const char *analysis_cwe_name(const char *cwe);

/* One-line summary built only from the CVSS vector. */
void analysis_summary(const cve_t *c, char *buf, size_t len);

/* Attack analysis: CVSS-based summary and breakdown, CWE, description phrases. */
void analysis_print_attack(const cve_t *c, int indent);

/* Exploitation: EPSS, CISA KEV, CVSS exploitability sub-scores, v3/v4 E and AU. */
void analysis_print_exploit(const cve_t *c, const epss_t *ep, int indent);

/* Victim OS/software/hardware (NVD CPE) and attacker-side conditions (CVSS). */
void analysis_print_platform(const cve_t *c, int indent);

/* Status, CNA, CVE tags, all CVSS scores, analyst notes, tagged references, links. */
void analysis_print_meta(const cve_t *c, int indent);

/* Human-readable product name for a CPE entry ("Microsoft Windows 10 22H2"). */
void analysis_cpe_name(const cpe_t *e, char *buf, size_t len);

/* Classify a reference URL by host ("Exploit-DB", "GitHub", ...), NULL if
 * unknown. *poc (nullable) is set when the host typically carries exploit code. */
const char *analysis_url_source(const char *url, int *poc);

#endif
