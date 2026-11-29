#ifndef CVE_CONFIG_H
#define CVE_CONFIG_H

#include <stddef.h>

/* Path of the config file (~/.config/cve-tool/config or $XDG_CONFIG_HOME). */
int config_path(char *buf, size_t len);

/* Save API key to config file (mode 0600). Returns 0 on success. */
int config_save_key(const char *key);

/* Load API key. Env var NVD_API_KEY takes priority over the file.
 * Returns 0 if a key was found and copied into buf. */
int config_load_key(char *buf, size_t len);

/* Delete the config file. Returns 0 on success. */
int config_remove(void);

#endif
