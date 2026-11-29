#ifndef CVE_HTTP_H
#define CVE_HTTP_H

#include <cjson/cJSON.h>
#include <curl/curl.h>
#include <signal.h>

/* Set by a SIGINT handler (interactive shell / watch): aborts transfers and waits. */
extern volatile sig_atomic_t g_interrupted;

int http_global_init(void);
void http_global_cleanup(void);

/* Sleep, returning early if g_interrupted is set. */
void http_sleep_ms(long ms);

/* GET `url` and parse JSON, with retries. `api_key` (may be NULL) is sent as
 * the NVD "apiKey" header. `service` names the API in error messages.
 * Redirects are never followed. Returns NULL on failure. */
cJSON *http_get_json(CURL *curl, const char *url, const char *api_key,
                     const char *service, int quiet);

#endif
