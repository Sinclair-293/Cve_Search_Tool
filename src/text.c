#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "text.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* Length of a valid UTF-8 sequence at p (1..4), 0 if invalid, -1 if cut off by NUL. */
static int utf8_len(const unsigned char *p)
{
    int n, i;
    unsigned cp;

    if (p[0] < 0x80)
        return 1;
    if (p[0] >= 0xC2 && p[0] <= 0xDF) { n = 2; cp = p[0] & 0x1F; }
    else if (p[0] >= 0xE0 && p[0] <= 0xEF) { n = 3; cp = p[0] & 0x0F; }
    else if (p[0] >= 0xF0 && p[0] <= 0xF4) { n = 4; cp = p[0] & 0x07; }
    else return 0;
    for (i = 1; i < n; i++) {
        if (p[i] == 0)
            return -1;
        if ((p[i] & 0xC0) != 0x80)
            return 0;
        cp = (cp << 6) | (p[i] & 0x3F);
    }
    if ((n == 3 && cp < 0x800) || (n == 4 && (cp < 0x10000 || cp > 0x10FFFF)) ||
        (cp >= 0xD800 && cp <= 0xDFFF))
        return 0; /* overlong, out of range or surrogate */
    return n;
}

void text_sanitize(char *s)
{
    unsigned char *r = (unsigned char *)s, *w = (unsigned char *)s;

    if (!s)
        return;
    while (*r) {
        int n = utf8_len(r);
        if (n == 1) {
            if (*r == '\t' || *r == '\n' || *r == '\r')
                *w++ = ' ';
            else if (*r >= 0x20 && *r != 0x7F)
                *w++ = *r;
            r++;
        } else if (n > 1) {
            /* C1 controls U+0080..U+009F; bidi overrides U+202A..202E, U+2066..2069 */
            int drop = (n == 2 && r[0] == 0xC2 && r[1] < 0xA0) ||
                       (n == 3 && r[0] == 0xE2 && r[1] == 0x80 && r[2] >= 0xAA && r[2] <= 0xAE) ||
                       (n == 3 && r[0] == 0xE2 && r[1] == 0x81 && r[2] >= 0xA6 && r[2] <= 0xA9);
            if (!drop) {
                memmove(w, r, (size_t)n);
                w += n;
            }
            r += n;
        } else if (n < 0) {
            break;
        } else {
            *w++ = '?';
            r++;
        }
    }
    *w = '\0';
}

int text_width(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    int w = 0;
    while (*p) {
        if (*p < 0x80) { w += 1; p += 1; }
        else if (*p >= 0xF0) { w += 2; p += (p[1] && p[2] && p[3]) ? 4 : 1; }
        else if (*p >= 0xE0) { w += (p[0] == 0xE2) ? 1 : 2; p += (p[1] && p[2]) ? 3 : 1; }
        else if (*p >= 0xC0) { w += 1; p += p[1] ? 2 : 1; }
        else { w += 1; p += 1; }
    }
    return w;
}

void text_pad(const char *s, int cols)
{
    int w = text_width(s);
    fputs(s, stdout);
    while (w++ < cols)
        putchar(' ');
}

void text_append(char *buf, size_t len, const char *fmt, ...)
{
    size_t used = strnlen(buf, len);
    va_list ap;

    if (used + 1 >= len)
        return;
    va_start(ap, fmt);
    vsnprintf(buf + used, len - used, fmt, ap);
    va_end(ap);
}

void text_clip(const char *src, char *dst, size_t dstlen, int max)
{
    const unsigned char *s = (const unsigned char *)src;
    size_t o = 0, cut = 0;
    int cols = 0, space = 0;

    if (dstlen < 8 || max < 4) {
        if (dstlen)
            dst[0] = '\0';
        return;
    }
    while (*s) {
        size_t clen = 1, k;
        int w = 1;
        if (*s == ' ') {
            space = 1;
            s++;
            continue;
        }
        if (*s >= 0xF0) clen = 4, w = 2;
        else if (*s >= 0xE0) clen = 3, w = (*s == 0xE2) ? 1 : 2;
        else if (*s >= 0xC0) clen = 2;
        for (k = 1; k < clen; k++)
            if (!s[k]) { clen = k; break; }
        if (space && o > 0)
            w += 1;
        if (cols + w > max || o + clen + 2 >= dstlen) {
            o = cut;
            if (o + 4 <= dstlen) {
                memcpy(dst + o, "...", 3);
                o += 3;
            }
            break;
        }
        if (space && o > 0)
            dst[o++] = ' ';
        space = 0;
        memcpy(dst + o, s, clen);
        o += clen;
        s += clen;
        cols += w;
        if (cols <= max - 3)
            cut = o;
    }
    dst[o] = '\0';
}

void text_wrap(const char *text, int indent, int width)
{
    int col = indent, avail = width - indent;
    const char *p = text;

    if (avail < 20)
        avail = 20;
    printf("%*s", indent, "");
    while (*p) {
        const char *w;
        int wl, ww;
        while (*p == ' ')
            p++;
        if (!*p)
            break;
        w = p;
        while (*p && *p != ' ')
            p++;
        wl = (int)(p - w);
        {
            char tmp[1024];
            size_t n = (size_t)wl < sizeof tmp - 1 ? (size_t)wl : sizeof tmp - 1;
            memcpy(tmp, w, n);
            tmp[n] = '\0';
            ww = text_width(tmp);
        }
        if (col > indent && col + 1 + ww > indent + avail) {
            printf("\n%*s", indent, "");
            col = indent;
        } else if (col > indent) {
            putchar(' ');
            col++;
        }
        fwrite(w, 1, (size_t)wl, stdout);
        col += ww;
    }
    putchar('\n');
}

int text_term_width(void)
{
    struct winsize ws;
    const char *cols = getenv("COLUMNS");
    if (cols && *cols) {
        char *end;
        long v = strtol(cols, &end, 10);
        if (*end == '\0' && v > 20)
            return v > 1000 ? 1000 : (int)v;
    }
    if (isatty(STDOUT_FILENO) && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 20)
        return ws.ws_col > 1000 ? 1000 : ws.ws_col;
    return 120;
}
