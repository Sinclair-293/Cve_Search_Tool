#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "analysis.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* ---------- attack-type knowledge base ---------- */

typedef struct {
    const char *tag;   /* short tag for tables */
    const char *name;  /* Korean name */
} attack_type_t;

static const attack_type_t T_RCE   = { "RCE",       "원격 코드 실행" };
static const attack_type_t T_CMDI  = { "CMDi",      "OS 명령어 삽입" };
static const attack_type_t T_CODEI = { "CodeInj",   "코드 삽입" };
static const attack_type_t T_SQLI  = { "SQLi",      "SQL 인젝션" };
static const attack_type_t T_XSS   = { "XSS",       "크로스 사이트 스크립팅" };
static const attack_type_t T_CSRF  = { "CSRF",      "사이트 간 요청 위조" };
static const attack_type_t T_SSRF  = { "SSRF",      "서버 측 요청 위조" };
static const attack_type_t T_PATH  = { "Traversal", "경로 조작(디렉터리 탐색)" };
static const attack_type_t T_BOF   = { "Overflow",  "버퍼 오버플로(메모리 손상)" };
static const attack_type_t T_OOBR  = { "OOB-Read",  "범위 밖 메모리 읽기" };
static const attack_type_t T_UAF   = { "UAF",       "해제된 메모리 사용(Use-After-Free)" };
static const attack_type_t T_INT   = { "IntOvf",    "정수 오버플로" };
static const attack_type_t T_NULL  = { "NullDeref", "널 포인터 역참조" };
static const attack_type_t T_TYPE  = { "TypeConf",  "타입 혼동" };
static const attack_type_t T_DESER = { "Deserial",  "안전하지 않은 역직렬화" };
static const attack_type_t T_AUTH  = { "AuthBypass","인증 우회" };
static const attack_type_t T_AUTHZ = { "AccessCtl", "권한 검증 누락(접근 제어 우회)" };
static const attack_type_t T_PRIV  = { "PrivEsc",   "권한 상승" };
static const attack_type_t T_INFO  = { "InfoLeak",  "정보 노출" };
static const attack_type_t T_DOS   = { "DoS",       "서비스 거부" };
static const attack_type_t T_XXE   = { "XXE",       "XML 외부 엔티티 주입" };
static const attack_type_t T_UPLD  = { "Upload",    "위험한 파일 업로드" };
static const attack_type_t T_CRED  = { "HardCred",  "하드코딩된 인증 정보" };
static const attack_type_t T_CRYPT = { "Crypto",    "취약한 암호화" };
static const attack_type_t T_REDIR = { "Redirect",  "오픈 리다이렉트" };
static const attack_type_t T_RACE  = { "Race",      "경쟁 조건" };
static const attack_type_t T_INPUT = { "Input",     "입력값 검증 미흡" };
static const attack_type_t T_TMPL  = { "SSTI",      "템플릿 인젝션" };
static const attack_type_t T_LDAP  = { "Injection", "인젝션" };

static const struct { const char *cwe; const attack_type_t *t; const char *name; } CWES[] = {
    { "CWE-20",   &T_INPUT, "부적절한 입력값 검증" },
    { "CWE-22",   &T_PATH,  "경로 조작(Path Traversal)" },
    { "CWE-23",   &T_PATH,  "상대 경로 조작" },
    { "CWE-59",   &T_PATH,  "심볼릭 링크 따라가기" },
    { "CWE-74",   &T_LDAP,  "인젝션(출력 중화 미흡)" },
    { "CWE-77",   &T_CMDI,  "명령어 삽입" },
    { "CWE-78",   &T_CMDI,  "OS 명령어 삽입" },
    { "CWE-79",   &T_XSS,   "크로스 사이트 스크립팅(XSS)" },
    { "CWE-89",   &T_SQLI,  "SQL 인젝션" },
    { "CWE-90",   &T_LDAP,  "LDAP 인젝션" },
    { "CWE-91",   &T_LDAP,  "XML 인젝션" },
    { "CWE-94",   &T_CODEI, "코드 삽입" },
    { "CWE-95",   &T_CODEI, "eval 인젝션" },
    { "CWE-119",  &T_BOF,   "메모리 버퍼 경계 위반" },
    { "CWE-120",  &T_BOF,   "고전적 버퍼 오버플로" },
    { "CWE-121",  &T_BOF,   "스택 버퍼 오버플로" },
    { "CWE-122",  &T_BOF,   "힙 버퍼 오버플로" },
    { "CWE-125",  &T_OOBR,  "범위 밖 읽기(Out-of-bounds Read)" },
    { "CWE-134",  &T_BOF,   "포맷 스트링 취약점" },
    { "CWE-190",  &T_INT,   "정수 오버플로/랩어라운드" },
    { "CWE-191",  &T_INT,   "정수 언더플로" },
    { "CWE-200",  &T_INFO,  "민감 정보 노출" },
    { "CWE-209",  &T_INFO,  "오류 메시지를 통한 정보 노출" },
    { "CWE-269",  &T_PRIV,  "부적절한 권한 관리" },
    { "CWE-276",  &T_PRIV,  "잘못된 기본 권한" },
    { "CWE-284",  &T_AUTHZ, "부적절한 접근 제어" },
    { "CWE-285",  &T_AUTHZ, "부적절한 권한 검증" },
    { "CWE-287",  &T_AUTH,  "부적절한 인증" },
    { "CWE-288",  &T_AUTH,  "대체 경로를 통한 인증 우회" },
    { "CWE-290",  &T_AUTH,  "스푸핑을 통한 인증 우회" },
    { "CWE-294",  &T_AUTH,  "재전송 공격을 통한 인증 우회" },
    { "CWE-295",  &T_CRYPT, "부적절한 인증서 검증" },
    { "CWE-306",  &T_AUTH,  "중요 기능에 대한 인증 누락" },
    { "CWE-307",  &T_AUTH,  "인증 시도 횟수 제한 없음" },
    { "CWE-311",  &T_CRYPT, "중요 데이터 암호화 누락" },
    { "CWE-319",  &T_CRYPT, "평문 전송" },
    { "CWE-326",  &T_CRYPT, "불충분한 암호 강도" },
    { "CWE-327",  &T_CRYPT, "취약한 암호 알고리즘 사용" },
    { "CWE-330",  &T_CRYPT, "불충분한 난수 사용" },
    { "CWE-345",  &T_AUTH,  "데이터 진위 검증 미흡" },
    { "CWE-352",  &T_CSRF,  "사이트 간 요청 위조(CSRF)" },
    { "CWE-362",  &T_RACE,  "경쟁 조건(Race Condition)" },
    { "CWE-367",  &T_RACE,  "TOCTOU 경쟁 조건" },
    { "CWE-400",  &T_DOS,   "리소스 고갈(통제되지 않은 자원 소비)" },
    { "CWE-401",  &T_DOS,   "메모리 누수" },
    { "CWE-416",  &T_UAF,   "해제된 메모리 사용(Use-After-Free)" },
    { "CWE-415",  &T_UAF,   "이중 해제(Double Free)" },
    { "CWE-427",  &T_CODEI, "제어되지 않은 검색 경로(DLL 하이재킹 등)" },
    { "CWE-434",  &T_UPLD,  "위험한 형식의 파일 업로드" },
    { "CWE-476",  &T_NULL,  "널 포인터 역참조" },
    { "CWE-502",  &T_DESER, "신뢰할 수 없는 데이터 역직렬화" },
    { "CWE-521",  &T_AUTH,  "취약한 비밀번호 정책" },
    { "CWE-522",  &T_CRED,  "인증 정보 보호 미흡" },
    { "CWE-532",  &T_INFO,  "로그를 통한 민감 정보 노출" },
    { "CWE-601",  &T_REDIR, "오픈 리다이렉트" },
    { "CWE-611",  &T_XXE,   "XML 외부 엔티티(XXE)" },
    { "CWE-639",  &T_AUTHZ, "사용자 키 조작을 통한 권한 우회(IDOR)" },
    { "CWE-668",  &T_INFO,  "잘못된 영역에 자원 노출" },
    { "CWE-670",  &T_INPUT, "잘못된 제어 흐름 구현" },
    { "CWE-674",  &T_DOS,   "무제한 재귀" },
    { "CWE-693",  &T_AUTHZ, "보호 메커니즘 실패" },
    { "CWE-732",  &T_PRIV,  "중요 자원에 대한 잘못된 권한 설정" },
    { "CWE-754",  &T_DOS,   "예외 상황 처리 미흡" },
    { "CWE-770",  &T_DOS,   "제한 없는 자원 할당" },
    { "CWE-787",  &T_BOF,   "범위 밖 쓰기(Out-of-bounds Write)" },
    { "CWE-798",  &T_CRED,  "하드코딩된 인증 정보" },
    { "CWE-822",  &T_BOF,   "신뢰할 수 없는 포인터 역참조" },
    { "CWE-829",  &T_CODEI, "신뢰할 수 없는 영역의 기능 포함" },
    { "CWE-835",  &T_DOS,   "무한 루프" },
    { "CWE-843",  &T_TYPE,  "타입 혼동(Type Confusion)" },
    { "CWE-862",  &T_AUTHZ, "권한 검증 누락" },
    { "CWE-863",  &T_AUTHZ, "잘못된 권한 검증" },
    { "CWE-908",  &T_OOBR,  "초기화되지 않은 자원 사용" },
    { "CWE-913",  &T_CODEI, "동적 코드 자원 제어 미흡" },
    { "CWE-918",  &T_SSRF,  "서버 측 요청 위조(SSRF)" },
    { "CWE-920",  &T_DOS,   "전력 소비 제한 미흡" },
    { "CWE-1021", &T_INPUT, "클릭재킹(UI 레이어 제한 미흡)" },
    { "CWE-1236", &T_LDAP,  "CSV 수식 인젝션" },
    { "CWE-1321", &T_CODEI, "프로토타입 오염" },
    { "CWE-1336", &T_TMPL,  "템플릿 엔진 인젝션" },
};

/* description keywords -> type, checked in order (most specific first) */
static const struct { const char *kw; const attack_type_t *t; } KEYWORDS[] = {
    { "remote code execution",      &T_RCE },
    { "execute arbitrary code",     &T_RCE },
    { "arbitrary code execution",   &T_RCE },
    { "execution of arbitrary code",&T_RCE },
    { "command injection",          &T_CMDI },
    { "execute arbitrary command",  &T_CMDI },
    { "sql injection",              &T_SQLI },
    { "cross-site scripting",       &T_XSS },
    { "cross site scripting",       &T_XSS },
    { "xss",                        &T_XSS },
    { "cross-site request forgery", &T_CSRF },
    { "csrf",                       &T_CSRF },
    { "server-side request forgery",&T_SSRF },
    { "ssrf",                       &T_SSRF },
    { "template injection",         &T_TMPL },
    { "deserializ",                 &T_DESER },
    { "xml external entit",         &T_XXE },
    { "path traversal",             &T_PATH },
    { "directory traversal",        &T_PATH },
    { "use-after-free",             &T_UAF },
    { "use after free",             &T_UAF },
    { "double free",                &T_UAF },
    { "type confusion",             &T_TYPE },
    { "buffer overflow",            &T_BOF },
    { "heap overflow",              &T_BOF },
    { "stack overflow",             &T_BOF },
    { "out-of-bounds write",        &T_BOF },
    { "out-of-bounds read",         &T_OOBR },
    { "integer overflow",           &T_INT },
    { "null pointer",               &T_NULL },
    { "authentication bypass",      &T_AUTH },
    { "bypass authentication",      &T_AUTH },
    { "missing authentication",     &T_AUTH },
    { "privilege escalation",       &T_PRIV },
    { "escalate privileges",        &T_PRIV },
    { "elevation of privilege",     &T_PRIV },
    { "elevated privileges",        &T_PRIV },
    { "unrestricted upload",        &T_UPLD },
    { "file upload",                &T_UPLD },
    { "hard-coded",                 &T_CRED },
    { "hardcoded",                  &T_CRED },
    { "open redirect",              &T_REDIR },
    { "race condition",             &T_RACE },
    { "information disclosure",     &T_INFO },
    { "sensitive information",      &T_INFO },
    { "denial of service",          &T_DOS },
    { "denial-of-service",          &T_DOS },
    { "missing authorization",      &T_AUTHZ },
    { "improper access control",    &T_AUTHZ },
    { "insecure direct object",     &T_AUTHZ },
};

const char *analysis_cwe_name(const char *cwe)
{
    size_t i;
    for (i = 0; i < sizeof CWES / sizeof CWES[0]; i++)
        if (strcmp(CWES[i].cwe, cwe) == 0)
            return CWES[i].name;
    return NULL;
}

static const attack_type_t *cwe_type(const char *cwe)
{
    size_t i;
    for (i = 0; i < sizeof CWES / sizeof CWES[0]; i++)
        if (strcmp(CWES[i].cwe, cwe) == 0)
            return CWES[i].t;
    return NULL;
}

static int contains_ci(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    for (; *hay; hay++)
        if (strncasecmp(hay, needle, n) == 0)
            return 1;
    return 0;
}

/* Collect distinct attack types: description keywords first (they describe the
 * outcome, e.g. RCE), then CWE-derived types. Returns count. */
static size_t collect_types(const cve_t *c, const attack_type_t **out, size_t max)
{
    size_t n = 0, i, k;

    for (i = 0; i < sizeof KEYWORDS / sizeof KEYWORDS[0] && n < max; i++) {
        if (!contains_ci(c->description, KEYWORDS[i].kw))
            continue;
        for (k = 0; k < n && out[k] != KEYWORDS[i].t; k++)
            ;
        if (k == n)
            out[n++] = KEYWORDS[i].t;
    }
    for (i = 0; i < c->ncwes && n < max; i++) {
        const attack_type_t *t = cwe_type(c->cwes[i]);
        if (!t)
            continue;
        for (k = 0; k < n && out[k] != t; k++)
            ;
        if (k == n)
            out[n++] = t;
    }
    return n;
}

const char *analysis_type_tag(const cve_t *c)
{
    const attack_type_t *t[1];
    return collect_types(c, t, 1) ? t[0]->tag : "-";
}

/* ---------- CVSS vector parsing ---------- */

/* Value of metric `key` in a CVSS vector ("AV" -> "N"), or NULL. */
static const char *metric(const char *vec, const char *key, char *buf, size_t len)
{
    size_t kl = strlen(key);
    const char *p = vec;

    while (p && *p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == ':') {
            size_t o = 0;
            p += kl + 1;
            while (*p && *p != '/' && o + 1 < len)
                buf[o++] = *p++;
            buf[o] = '\0';
            return buf;
        }
        p = strchr(p, '/');
        if (p)
            p++;
    }
    return NULL;
}

static int is_v2(const cve_t *c)
{
    return strcmp(c->cvss_version, "2.0") == 0;
}

const char *analysis_vector_short(const cve_t *c)
{
    char v[8];
    if (!c->vector[0] || !metric(c->vector, "AV", v, sizeof v))
        return "-";
    switch (v[0]) {
    case 'N': return "원격";
    case 'A': return "인접";
    case 'L': return "로컬";
    case 'P': return "물리";
    }
    return "-";
}

static const char *av_long(char v)
{
    switch (v) {
    case 'N': return "네트워크 (인터넷 등 원격에서 공격 가능)";
    case 'A': return "인접 네트워크 (같은 LAN/Wi-Fi/블루투스 범위에서 공격)";
    case 'L': return "로컬 (시스템에 접속하거나 악성 파일을 실행시켜야 함)";
    case 'P': return "물리적 접근 (장비를 직접 만져야 함)";
    }
    return "알 수 없음";
}

static const char *impact_word(const cve_t *c, char v)
{
    if (is_v2(c)) {
        if (v == 'C') return "높음";
        if (v == 'P') return "부분적";
        return "없음";
    }
    if (v == 'H') return "높음";
    if (v == 'L') return "낮음";
    return "없음";
}

void analysis_summary(const cve_t *c, char *buf, size_t len)
{
    char av[8] = "", ac[8] = "", pr[8] = "", ui[8] = "", at[8] = "";
    char cc[8] = "", ii[8] = "", aa[8] = "";
    const attack_type_t *types[2];
    size_t nt = collect_types(c, types, 2), i, o = 0;
    const char *who = "공격자가", *auth = "", *user = "", *cond = "";
    char what[160] = "", result[200] = "";
    int v2 = is_v2(c), high_c, high_i, high_a;

    if (c->vector[0]) {
        metric(c->vector, "AV", av, sizeof av);
        metric(c->vector, "AC", ac, sizeof ac);
        metric(c->vector, "AT", at, sizeof at);
        metric(c->vector, v2 ? "Au" : "PR", pr, sizeof pr);
        metric(c->vector, "UI", ui, sizeof ui);
        if (!metric(c->vector, "VC", cc, sizeof cc))
            metric(c->vector, "C", cc, sizeof cc);
        if (!metric(c->vector, "VI", ii, sizeof ii))
            metric(c->vector, "I", ii, sizeof ii);
        if (!metric(c->vector, "VA", aa, sizeof aa))
            metric(c->vector, "A", aa, sizeof aa);
    }

    switch (av[0]) {
    case 'N': who = "원격의 공격자가"; break;
    case 'A': who = "같은 네트워크에 있는 공격자가"; break;
    case 'L': who = "로컬 접근 권한이 있는 공격자가"; break;
    case 'P': who = "물리적으로 접근한 공격자가"; break;
    }
    if (v2)
        auth = pr[0] == 'N' ? " 인증 없이" : pr[0] ? " 인증 후" : "";
    else
        auth = pr[0] == 'N' ? " 인증 없이" : pr[0] == 'L' ? " 일반 사용자 권한으로"
             : pr[0] == 'H' ? " 관리자 권한으로" : "";
    if (ui[0] == 'N')
        user = ", 사용자 개입 없이";
    else if (ui[0])
        user = ", 피해자가 링크 클릭·파일 열기 등을 하면";
    if (ac[0] == 'H' || at[0] == 'P')
        cond = " 특정 조건이 맞을 때";

    for (i = 0; i < nt; i++)
        o += (size_t)snprintf(what + o, sizeof what - o, "%s%s", i ? "/" : "", types[i]->name);

    high_c = cc[0] == 'H' || (v2 && cc[0] == 'C');
    high_i = ii[0] == 'H' || (v2 && ii[0] == 'C');
    high_a = aa[0] == 'H' || (v2 && aa[0] == 'C');
    if (high_c && high_i && high_a)
        snprintf(result, sizeof result, "시스템을 완전히 장악할 수 있음 (정보 유출·변조·서비스 중단)");
    else if (high_c || high_i || high_a)
        snprintf(result, sizeof result, "%s%s%s%s%s 가능",
                 high_c ? "정보 유출" : "", high_c && (high_i || high_a) ? "·" : "",
                 high_i ? "데이터 변조" : "", high_i && high_a ? "·" : "",
                 high_a ? "서비스 중단" : "");
    else if (cc[0] || ii[0] || aa[0])
        snprintf(result, sizeof result, "제한적인 피해 발생 가능");

    if (!c->vector[0] && !nt) {
        snprintf(buf, len, "아직 NVD 분석(CVSS)이 완료되지 않았습니다.");
        return;
    }
    snprintf(buf, len, "%s%s%s%s %s%s%s%s",
             who, cond, auth, user,
             what[0] ? what : "이 취약점", what[0] ? " 취약점을 악용해" : "을 악용해",
             result[0] ? " " : "", result[0] ? result : "공격할 수 있음");
}

/* ---------- full breakdown ---------- */

int analysis_display_width(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    int w = 0;
    while (*p) {
        if (*p < 0x80) { w += 1; p += 1; }
        else if (*p >= 0xF0) { w += 2; p += 4; }
        else if (*p >= 0xE0) { w += (p[0] == 0xE2) ? 1 : 2; p += 3; } /* U+2xxx symbols are narrow */
        else { w += 1; p += 2; }
    }
    return w;
}

void analysis_print_pad(const char *s, int cols)
{
    int w = analysis_display_width(s);
    fputs(s, stdout);
    while (w++ < cols)
        putchar(' ');
}

static void line(int indent, const char *label, const char *value)
{
    printf("%*s", indent, "");
    analysis_print_pad(label, 16);
    printf(": %s\n", value);
}

void analysis_print(const cve_t *c, int indent, size_t max_products)
{
    char buf[600], v[8];
    const attack_type_t *types[5];
    size_t nt = collect_types(c, types, 5), i, o;
    int v2 = is_v2(c);

    analysis_summary(c, buf, sizeof buf);
    printf("%*s▶ %s\n", indent, "", buf);

    if (c->vector[0]) {
        if (metric(c->vector, "AV", v, sizeof v))
            line(indent, "공격 경로", av_long(v[0]));
        if (metric(c->vector, "AC", v, sizeof v))
            line(indent, "공격 복잡도",
                 v[0] == 'L' ? "낮음 (쉽게 재현 가능)"
                 : v[0] == 'M' ? "보통" : "높음 (특정 설정·타이밍 필요)");
        if (metric(c->vector, "AT", v, sizeof v) && v[0] == 'P')
            line(indent, "공격 전제조건", "있음 (특정 배포 환경/설정 필요)");
        if (v2) {
            if (metric(c->vector, "Au", v, sizeof v))
                line(indent, "필요 인증",
                     v[0] == 'N' ? "없음" : v[0] == 'S' ? "1회 인증 필요" : "여러 번 인증 필요");
        } else if (metric(c->vector, "PR", v, sizeof v)) {
            line(indent, "필요 권한",
                 v[0] == 'N' ? "없음 (로그인 불필요)"
                 : v[0] == 'L' ? "일반 사용자 권한" : "관리자 권한");
        }
        if (metric(c->vector, "UI", v, sizeof v))
            line(indent, "사용자 상호작용",
                 v[0] == 'N' ? "불필요 (자동으로 공격 가능)"
                 : v[0] == 'A' ? "필요 (사용자의 적극적인 행동)"
                 : "필요 (링크 클릭, 파일 열기 등)");
        if (metric(c->vector, "S", v, sizeof v))
            line(indent, "영향 범위",
                 v[0] == 'C' ? "변경됨 (취약 컴포넌트 밖의 시스템까지 영향)" : "취약 컴포넌트 내부");
        {
            char cc[8] = "", ii[8] = "", aa[8] = "";
            if (!metric(c->vector, "VC", cc, sizeof cc))
                metric(c->vector, "C", cc, sizeof cc);
            if (!metric(c->vector, "VI", ii, sizeof ii))
                metric(c->vector, "I", ii, sizeof ii);
            if (!metric(c->vector, "VA", aa, sizeof aa))
                metric(c->vector, "A", aa, sizeof aa);
            snprintf(buf, sizeof buf, "기밀성 %s / 무결성 %s / 가용성 %s",
                     impact_word(c, cc[0]), impact_word(c, ii[0]), impact_word(c, aa[0]));
            line(indent, "피해 영향", buf);
        }
    } else {
        line(indent, "공격 경로", "CVSS 미분석 (NVD 분석 대기 중)");
    }

    if (nt) {
        o = 0;
        for (i = 0; i < nt; i++)
            o += (size_t)snprintf(buf + o, sizeof buf - o, "%s%s", i ? ", " : "", types[i]->name);
        line(indent, "공격 유형", buf);
    }
    for (i = 0; i < c->ncwes; i++) {
        const char *name = analysis_cwe_name(c->cwes[i]);
        snprintf(buf, sizeof buf, "%s%s%s", c->cwes[i], name ? " " : "", name ? name : "");
        line(indent, i == 0 ? "발생 원인(CWE)" : "", buf);
    }
    if (c->nproducts && max_products) {
        for (i = 0; i < c->nproducts && i < max_products; i++)
            line(indent, i == 0 ? "영향 제품" : "", c->products[i]);
        if (c->nproducts > max_products) {
            snprintf(buf, sizeof buf, "... 외 %zu개", c->nproducts - max_products);
            line(indent, "", buf);
        }
    }
}
