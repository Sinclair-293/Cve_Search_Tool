#ifndef CVE_TEXT_H
#define CVE_TEXT_H

#include <stddef.h>

/* Make untrusted text safe for a terminal, in place: drops C0/DEL/C1 control
 * characters and bidi overrides, turns tab/newline into spaces and replaces
 * invalid UTF-8 with '?'. */
void text_sanitize(char *s);

/* Display width of UTF-8 text (Hangul = 2 columns). */
int text_width(const char *s);

/* Print s padded with spaces to `cols` display columns. */
void text_pad(const char *s, int cols);

/* printf-append into buf; never writes past len, even when buf is already full. */
void text_append(char *buf, size_t len, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 3, 4)))
#endif
    ;

/* Copy at most `max` display columns, collapsing spaces; "..." marks truncation
 * and a multi-byte character is never split. */
void text_clip(const char *src, char *dst, size_t dstlen, int max);

/* Print text word-wrapped to `width` columns, each line indented. */
void text_wrap(const char *text, int indent, int width);

/* Terminal width (COLUMNS, then the tty), clamped to 21..1000; 120 if unknown. */
int text_term_width(void);

#endif
