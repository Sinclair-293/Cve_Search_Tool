#ifndef CVE_COMMANDS_H
#define CVE_COMMANDS_H

#include <stddef.h>

#include "epss.h"
#include "nvd.h"

#define CVE_TOOL_VERSION "1.2.0"

extern int use_color;

/* Commands shared by the command line and the interactive shell.
 * argv[0] is the command name. Return 0 on success. */
int cmd_config(int argc, char **argv);
int cmd_search(int argc, char **argv);
int cmd_info(int argc, char **argv);
int cmd_watch(int argc, char **argv);

void print_help(int shell);

/* "CVE-2021-44228" / "cve-2021-44228" / "3" (row of the last search) ->
 * normalized CVE id. Returns 0 on success, prints an error otherwise. */
int cmd_resolve_id(const char *arg, char *out, size_t len);

/* Fetch one CVE (and its EPSS score). Returns 0 found, 1 not found, 2 error. */
int cmd_fetch_one(const char *id, cve_list_t *list, epss_t *ep);

/* Full report for one CVE (the single `info` view). */
void cmd_print_info(const cve_t *c, const epss_t *ep);

#endif
