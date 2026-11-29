#ifndef CVE_ANALYSIS_H
#define CVE_ANALYSIS_H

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

/* CVSS breakdown, CWE, description phrases, vulnerable products. */
void analysis_print(const cve_t *c, int indent, size_t max_products);

/* -info: victim OS/software/hardware (NVD CPE) and attacker-side conditions (CVSS). */
void analysis_print_platform(const cve_t *c, int indent);

/* -info: status, CISA KEV, all CVSS scores, tagged references, research links. */
void analysis_print_info(const cve_t *c, int indent);

/* Human-readable product name for a CPE entry ("Microsoft Windows 10 22H2"). */
void analysis_cpe_name(const cpe_t *e, char *buf, size_t len);

/* Display width of UTF-8 text (Hangul = 2 columns). */
int analysis_display_width(const char *s);

/* Print s, padded with spaces to `cols` display columns. */
void analysis_print_pad(const char *s, int cols);

#endif
