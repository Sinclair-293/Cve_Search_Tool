#ifndef CVE_ANALYSIS_H
#define CVE_ANALYSIS_H

#include "nvd.h"

/* Short attack-vector label: "원격", "인접", "로컬", "물리" or "-" */
const char *analysis_vector_short(const cve_t *c);

/* Short attack-type tag such as "RCE", "SQLi", "XSS", "DoS" or "-" */
const char *analysis_type_tag(const cve_t *c);

/* Korean name of a CWE id (e.g. "CWE-787"), or NULL if unknown */
const char *analysis_cwe_name(const char *cwe);

/* One-sentence Korean summary of how the vulnerability is exploited.
 * Writes into buf. */
void analysis_summary(const cve_t *c, char *buf, size_t len);

/* Print the full attack-path breakdown (vector metrics, types, CWE, products).
 * `indent` spaces before each line; `max_products` caps the product list. */
void analysis_print(const cve_t *c, int indent, size_t max_products);

/* Display width of UTF-8 text (Hangul = 2 columns). */
int analysis_display_width(const char *s);

/* Print s, padded with spaces to `cols` display columns. */
void analysis_print_pad(const char *s, int cols);

/* Human-readable product name for a CPE entry ("Microsoft Windows 10 22h2"). */
void analysis_cpe_name(const cpe_t *e, char *buf, size_t len);

/* Print victim OS/software/hardware and inferred attacker environment. */
void analysis_print_platform(const cve_t *c, int indent);

#endif
