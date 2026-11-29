#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "analysis.h"
#include "text.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/*
 * Accuracy policy
 *  - NVD fields are shown as-is (sanitized), labelled with their source.
 *  - CVSS metrics are translated using the definitions in the CVSS v2, v3.1
 *    and v4.0 specifications, per version (the same letter can mean different
 *    things in different versions, e.g. "S" is Scope in v3 but Safety in v4).
 *  - CWE names follow the MITRE CWE titles.
 *  - Anything not stated by NVD (keyword matches in the description, OS names
 *    mentioned in the description) is shown verbatim with a "check the source"
 *    note, never presented as fact.
 */

/* ---------- small helpers ---------- */

#define LABEL_W 20

static void line(int indent, const char *label, const char *value)
{
    printf("%*s", indent, "");
    text_pad(label, LABEL_W);
    printf(": %s\n", value);
}

static int word_match(const char *hay, const char *pos, size_t n)
{
    unsigned char before = pos > hay ? (unsigned char)pos[-1] : ' ';
    unsigned char after = (unsigned char)pos[n];
    return !isalnum(before) && !isalnum(after);
}

/* Find `kw` as a whole word (case-insensitive). Returns pointer into hay or NULL. */
static const char *find_word(const char *hay, const char *kw)
{
    size_t n = strlen(kw);
    const char *p;
    for (p = hay; *p; p++)
        if (strncasecmp(p, kw, n) == 0 && word_match(hay, p, n))
            return p;
    return NULL;
}

/* ---------- CWE knowledge (MITRE titles) ---------- */

typedef struct {
    const char *id;
    const char *name;   /* Korean rendering of the MITRE title */
    const char *tag;    /* common short name */
    int mem;            /* memory-safety weakness */
    const char *concept;/* one-line definition (from the CWE description) */
} cwe_info_t;

static const cwe_info_t CWES[] = {
    { "CWE-20",   "부적절한 입력값 검증 (Improper Input Validation)", "InputVal", 0, NULL },
    { "CWE-22",   "경로 조작 (Path Traversal)", "Traversal", 0,
      "입력으로 받은 경로가 제한된 디렉터리 밖을 가리키는 것을 막지 못함" },
    { "CWE-23",   "상대 경로 조작 (Relative Path Traversal)", "Traversal", 0, NULL },
    { "CWE-59",   "파일 접근 전 부적절한 링크 해석 (Link Following)", "Symlink", 0, NULL },
    { "CWE-74",   "인젝션 - 하위 컴포넌트로 가는 특수 요소 미처리 (Injection)", "Injection", 0, NULL },
    { "CWE-77",   "명령어 인젝션 (Command Injection)", "CMDi", 0, NULL },
    { "CWE-78",   "OS 명령어 인젝션 (OS Command Injection)", "CMDi", 0,
      "외부 입력이 OS 명령어 문자열에 섞여 임의 명령이 실행될 수 있음" },
    { "CWE-79",   "크로스 사이트 스크립팅 (XSS)", "XSS", 0, NULL },
    { "CWE-88",   "인자 인젝션 (Argument Injection)", "ArgInj", 0, NULL },
    { "CWE-89",   "SQL 인젝션 (SQL Injection)", "SQLi", 0, NULL },
    { "CWE-90",   "LDAP 인젝션 (LDAP Injection)", "LDAPi", 0, NULL },
    { "CWE-91",   "XML 인젝션 (XML Injection)", "XMLi", 0, NULL },
    { "CWE-94",   "코드 인젝션 (Code Injection)", "CodeInj", 0, NULL },
    { "CWE-95",   "eval 인젝션 (Eval Injection)", "CodeInj", 0, NULL },
    { "CWE-98",   "PHP 파일 포함 (PHP Remote File Inclusion)", "FileIncl", 0, NULL },
    { "CWE-116",  "부적절한 출력 인코딩/이스케이프 (Improper Encoding or Escaping of Output)", "Encoding", 0, NULL },
    { "CWE-119",  "메모리 버퍼 경계 밖 연산 (Improper Restriction of Operations within the Bounds of a Memory Buffer)", "MemCorrupt", 1,
      "버퍼의 경계 밖 메모리를 읽거나 쓸 수 있음" },
    { "CWE-120",  "입력 크기 확인 없는 버퍼 복사 (Classic Buffer Overflow)", "BOF", 1,
      "입력 크기를 확인하지 않고 더 작은 버퍼로 복사함" },
    { "CWE-121",  "스택 기반 버퍼 오버플로 (Stack-based Buffer Overflow)", "Stack-BOF", 1,
      "스택에 할당된 버퍼를 넘어서 덮어씀" },
    { "CWE-122",  "힙 기반 버퍼 오버플로 (Heap-based Buffer Overflow)", "Heap-BOF", 1,
      "힙에 할당된 버퍼를 넘어서 덮어씀" },
    { "CWE-123",  "임의 주소 쓰기 조건 (Write-what-where Condition)", "WWW", 1,
      "공격자가 임의의 주소에 임의의 값을 쓸 수 있는 조건" },
    { "CWE-124",  "버퍼 언더라이트 (Buffer Underwrite)", "Underwrite", 1,
      "버퍼 시작 위치보다 앞쪽 메모리에 씀" },
    { "CWE-125",  "범위 밖 읽기 (Out-of-bounds Read)", "OOB-Read", 1,
      "버퍼 끝 이후 또는 시작 이전의 데이터를 읽음" },
    { "CWE-126",  "버퍼 오버리드 (Buffer Over-read)", "OverRead", 1,
      "버퍼 끝 이후의 메모리를 읽음" },
    { "CWE-127",  "버퍼 언더리드 (Buffer Under-read)", "UnderRead", 1,
      "버퍼 시작 이전의 메모리를 읽음" },
    { "CWE-129",  "배열 인덱스 검증 미흡 (Improper Validation of Array Index)", "Index", 1,
      "신뢰할 수 없는 값을 배열 인덱스로 쓰면서 범위를 검증하지 않음" },
    { "CWE-131",  "잘못된 버퍼 크기 계산 (Incorrect Calculation of Buffer Size)", "SizeCalc", 1, NULL },
    { "CWE-134",  "외부 제어 포맷 스트링 (Use of Externally-Controlled Format String)", "FSB", 0,
      "외부에서 제어 가능한 문자열을 printf 계열의 포맷 문자열로 사용함" },
    { "CWE-190",  "정수 오버플로/랩어라운드 (Integer Overflow or Wraparound)", "IntOverflow", 0,
      "정수 연산 결과가 표현 범위를 넘어 작은 값(또는 음수)으로 바뀜" },
    { "CWE-191",  "정수 언더플로 (Integer Underflow)", "IntUnderflow", 0,
      "뺄셈 결과가 최솟값보다 작아져 큰 값으로 바뀜" },
    { "CWE-193",  "오프 바이 원 (Off-by-one Error)", "Off-by-one", 0,
      "최댓값/최솟값을 올바른 값보다 1 크거나 작게 계산함" },
    { "CWE-200",  "민감 정보 노출 (Exposure of Sensitive Information to an Unauthorized Actor)", "InfoLeak", 0, NULL },
    { "CWE-209",  "민감 정보가 포함된 오류 메시지 (Error Message Containing Sensitive Information)", "InfoLeak", 0, NULL },
    { "CWE-252",  "반환값 미검사 (Unchecked Return Value)", "Unchecked", 0, NULL },
    { "CWE-269",  "부적절한 권한 관리 (Improper Privilege Management)", "PrivMgmt", 0, NULL },
    { "CWE-276",  "잘못된 기본 권한 (Incorrect Default Permissions)", "Perm", 0, NULL },
    { "CWE-284",  "부적절한 접근 제어 (Improper Access Control)", "AccessCtl", 0, NULL },
    { "CWE-285",  "부적절한 인가 (Improper Authorization)", "AuthZ", 0, NULL },
    { "CWE-287",  "부적절한 인증 (Improper Authentication)", "AuthN", 0, NULL },
    { "CWE-288",  "대체 경로/채널을 통한 인증 우회 (Authentication Bypass Using an Alternate Path or Channel)", "AuthBypass", 0, NULL },
    { "CWE-290",  "스푸핑을 통한 인증 우회 (Authentication Bypass by Spoofing)", "AuthBypass", 0, NULL },
    { "CWE-294",  "재전송을 통한 인증 우회 (Authentication Bypass by Capture-replay)", "Replay", 0, NULL },
    { "CWE-295",  "부적절한 인증서 검증 (Improper Certificate Validation)", "CertVal", 0, NULL },
    { "CWE-306",  "중요 기능의 인증 누락 (Missing Authentication for Critical Function)", "NoAuth", 0, NULL },
    { "CWE-307",  "과도한 인증 시도 제한 미흡 (Improper Restriction of Excessive Authentication Attempts)", "BruteForce", 0, NULL },
    { "CWE-311",  "민감 데이터 암호화 누락 (Missing Encryption of Sensitive Data)", "NoEncrypt", 0, NULL },
    { "CWE-319",  "민감 정보 평문 전송 (Cleartext Transmission of Sensitive Information)", "Cleartext", 0, NULL },
    { "CWE-326",  "불충분한 암호화 강도 (Inadequate Encryption Strength)", "WeakCrypto", 0, NULL },
    { "CWE-327",  "취약하거나 위험한 암호 알고리즘 사용 (Use of a Broken or Risky Cryptographic Algorithm)", "WeakCrypto", 0, NULL },
    { "CWE-330",  "불충분한 난수 사용 (Use of Insufficiently Random Values)", "WeakRandom", 0, NULL },
    { "CWE-345",  "데이터 진위 검증 미흡 (Insufficient Verification of Data Authenticity)", "Integrity", 0, NULL },
    { "CWE-346",  "출처 검증 오류 (Origin Validation Error)", "Origin", 0, NULL },
    { "CWE-347",  "암호 서명 검증 미흡 (Improper Verification of Cryptographic Signature)", "SigVerify", 0, NULL },
    { "CWE-352",  "사이트 간 요청 위조 (CSRF)", "CSRF", 0, NULL },
    { "CWE-362",  "경쟁 조건 (Race Condition)", "Race", 0,
      "공유 자원을 동기화 없이 동시에 사용하여 실행 순서에 따라 결과가 달라짐" },
    { "CWE-367",  "검사 시점과 사용 시점 경쟁 조건 (TOCTOU)", "TOCTOU", 0,
      "자원 상태를 검사한 뒤 사용하기 전에 상태가 바뀔 수 있음" },
    { "CWE-369",  "0으로 나누기 (Divide By Zero)", "DivZero", 0, NULL },
    { "CWE-400",  "통제되지 않은 자원 소비 (Uncontrolled Resource Consumption)", "DoS", 0, NULL },
    { "CWE-401",  "메모리 해제 누락 (Missing Release of Memory after Effective Lifetime)", "MemLeak", 0, NULL },
    { "CWE-415",  "이중 해제 (Double Free)", "DoubleFree", 1,
      "같은 메모리 주소에 대해 free()를 두 번 호출함" },
    { "CWE-416",  "해제 후 사용 (Use After Free)", "UAF", 1,
      "해제된 메모리를 다시 참조(사용)함" },
    { "CWE-426",  "신뢰할 수 없는 검색 경로 (Untrusted Search Path)", "SearchPath", 0, NULL },
    { "CWE-427",  "통제되지 않은 검색 경로 요소 (Uncontrolled Search Path Element)", "SearchPath", 0, NULL },
    { "CWE-434",  "위험한 형식의 파일 업로드 무제한 허용 (Unrestricted Upload of File with Dangerous Type)", "FileUpload", 0, NULL },
    { "CWE-444",  "HTTP 요청/응답 스머글링 (HTTP Request/Response Smuggling)", "Smuggling", 0, NULL },
    { "CWE-457",  "초기화되지 않은 변수 사용 (Use of Uninitialized Variable)", "Uninit", 1,
      "초기화하지 않은 변수를 사용함" },
    { "CWE-476",  "NULL 포인터 역참조 (NULL Pointer Dereference)", "NullDeref", 1,
      "NULL인 포인터를 역참조함" },
    { "CWE-502",  "신뢰할 수 없는 데이터의 역직렬화 (Deserialization of Untrusted Data)", "Deserial", 0, NULL },
    { "CWE-521",  "취약한 비밀번호 요구사항 (Weak Password Requirements)", "WeakPass", 0, NULL },
    { "CWE-522",  "불충분하게 보호된 인증 정보 (Insufficiently Protected Credentials)", "Creds", 0, NULL },
    { "CWE-532",  "로그 파일에 민감 정보 기록 (Insertion of Sensitive Information into Log File)", "InfoLeak", 0, NULL },
    { "CWE-552",  "외부에서 접근 가능한 파일/디렉터리 (Files or Directories Accessible to External Parties)", "FileExpose", 0, NULL },
    { "CWE-601",  "오픈 리다이렉트 (Open Redirect)", "Redirect", 0, NULL },
    { "CWE-611",  "XML 외부 엔티티 참조 제한 미흡 (XXE)", "XXE", 0, NULL },
    { "CWE-617",  "도달 가능한 assert (Reachable Assertion)", "Assert", 0, NULL },
    { "CWE-639",  "사용자 제어 키를 통한 인가 우회 (Authorization Bypass Through User-Controlled Key, IDOR)", "IDOR", 0, NULL },
    { "CWE-668",  "잘못된 영역에 자원 노출 (Exposure of Resource to Wrong Sphere)", "Exposure", 0, NULL },
    { "CWE-670",  "항상 잘못된 제어 흐름 구현 (Always-Incorrect Control Flow Implementation)", "CtrlFlow", 0, NULL },
    { "CWE-674",  "통제되지 않은 재귀 (Uncontrolled Recursion)", "Recursion", 0, NULL },
    { "CWE-680",  "정수 오버플로로 인한 버퍼 오버플로 (Integer Overflow to Buffer Overflow)", "Int2BOF", 1,
      "정수 오버플로로 필요한 크기보다 작은 버퍼가 할당되어 버퍼 오버플로로 이어짐" },
    { "CWE-681",  "숫자 타입 간 잘못된 변환 (Incorrect Conversion between Numeric Types)", "NumConv", 0, NULL },
    { "CWE-693",  "보호 메커니즘 실패 (Protection Mechanism Failure)", "Protection", 0, NULL },
    { "CWE-704",  "잘못된 타입 변환/캐스트 (Incorrect Type Conversion or Cast)", "TypeConv", 0, NULL },
    { "CWE-732",  "중요 자원에 대한 잘못된 권한 부여 (Incorrect Permission Assignment for Critical Resource)", "Perm", 0, NULL },
    { "CWE-754",  "비정상/예외 조건 검사 미흡 (Improper Check for Unusual or Exceptional Conditions)", "Check", 0, NULL },
    { "CWE-755",  "예외 조건 처리 미흡 (Improper Handling of Exceptional Conditions)", "Check", 0, NULL },
    { "CWE-770",  "제한 없는 자원 할당 (Allocation of Resources Without Limits or Throttling)", "DoS", 0, NULL },
    { "CWE-772",  "자원 해제 누락 (Missing Release of Resource after Effective Lifetime)", "Leak", 0, NULL },
    { "CWE-787",  "범위 밖 쓰기 (Out-of-bounds Write)", "OOB-Write", 1,
      "버퍼 끝 이후 또는 시작 이전 위치에 데이터를 씀" },
    { "CWE-798",  "하드코딩된 인증 정보 (Use of Hard-coded Credentials)", "HardCred", 0, NULL },
    { "CWE-822",  "신뢰할 수 없는 포인터 역참조 (Untrusted Pointer Dereference)", "PtrDeref", 1,
      "신뢰할 수 없는 값을 포인터로 사용하여 역참조함" },
    { "CWE-824",  "초기화되지 않은 포인터 접근 (Access of Uninitialized Pointer)", "UninitPtr", 1,
      "초기화하지 않은 포인터로 메모리에 접근함" },
    { "CWE-825",  "만료된 포인터 역참조 (Expired Pointer Dereference)", "DanglingPtr", 1,
      "이전에는 유효했지만 더 이상 유효하지 않은 메모리를 가리키는 포인터를 역참조함" },
    { "CWE-829",  "신뢰할 수 없는 영역의 기능 포함 (Inclusion of Functionality from Untrusted Control Sphere)", "Inclusion", 0, NULL },
    { "CWE-834",  "과도한 반복 (Excessive Iteration)", "DoS", 0, NULL },
    { "CWE-835",  "탈출 조건에 도달할 수 없는 루프 (Infinite Loop)", "InfLoop", 0, NULL },
    { "CWE-843",  "타입 혼동 (Type Confusion)", "TypeConf", 1,
      "할당된 타입과 호환되지 않는 타입으로 자원에 접근함" },
    { "CWE-862",  "인가 누락 (Missing Authorization)", "NoAuthZ", 0, NULL },
    { "CWE-863",  "잘못된 인가 (Incorrect Authorization)", "AuthZ", 0, NULL },
    { "CWE-908",  "초기화되지 않은 자원 사용 (Use of Uninitialized Resource)", "Uninit", 0, NULL },
    { "CWE-913",  "동적 관리 코드 자원 제어 미흡 (Improper Control of Dynamically-Managed Code Resources)", "DynCode", 0, NULL },
    { "CWE-917",  "표현 언어 인젝션 (Expression Language Injection)", "ELi", 0, NULL },
    { "CWE-918",  "서버 측 요청 위조 (SSRF)", "SSRF", 0, NULL },
    { "CWE-920",  "전력 소비 제한 미흡 (Improper Restriction of Power Consumption)", "Power", 0, NULL },
    { "CWE-922",  "민감 정보의 안전하지 않은 저장 (Insecure Storage of Sensitive Information)", "Storage", 0, NULL },
    { "CWE-1021", "렌더링된 UI 레이어/프레임 제한 미흡 (Clickjacking)", "Clickjack", 0, NULL },
    { "CWE-1236", "CSV 파일의 수식 요소 미처리 (CSV Injection)", "CSVi", 0, NULL },
    { "CWE-1321", "프로토타입 오염 (Prototype Pollution)", "ProtoPoll", 0, NULL },
    { "CWE-1333", "비효율적인 정규식 복잡도 (ReDoS)", "ReDoS", 0, NULL },
    { "CWE-1336", "템플릿 엔진 특수 요소 미처리 (Template Injection)", "SSTI", 0, NULL },
    { "NVD-CWE-noinfo", "정보 부족 - NVD가 CWE를 지정할 정보가 부족함", NULL, 0, NULL },
    { "NVD-CWE-Other",  "기타 - NVD가 사용하는 CWE 목록으로 분류되지 않음", NULL, 0, NULL },
};

static const cwe_info_t *cwe_lookup(const char *id)
{
    size_t i;
    for (i = 0; i < sizeof CWES / sizeof CWES[0]; i++)
        if (strcmp(CWES[i].id, id) == 0)
            return &CWES[i];
    return NULL;
}

const char *analysis_cwe_name(const char *cwe)
{
    const cwe_info_t *c = cwe_lookup(cwe);
    return c ? c->name : NULL;
}

/* Explicit phrases only; shown with the matched text, never as a verdict. */
static const struct { const char *kw; const char *tag; const char *name; } KEYWORDS[] = {
    { "remote code execution",       "RCE",       "원격 코드 실행" },
    { "arbitrary code execution",    "RCE",       "임의 코드 실행" },
    { "execute arbitrary code",      "RCE",       "임의 코드 실행" },
    { "command injection",           "CMDi",      "명령어 인젝션" },
    { "sql injection",               "SQLi",      "SQL 인젝션" },
    { "cross-site scripting",        "XSS",       "크로스 사이트 스크립팅" },
    { "cross-site request forgery",  "CSRF",      "사이트 간 요청 위조" },
    { "server-side request forgery", "SSRF",      "서버 측 요청 위조" },
    { "template injection",          "SSTI",      "템플릿 인젝션" },
    { "deserialization",             "Deserial",  "역직렬화" },
    { "xml external entity",         "XXE",       "XML 외부 엔티티" },
    { "path traversal",              "Traversal", "경로 조작" },
    { "directory traversal",         "Traversal", "경로 조작" },
    { "use-after-free",              "UAF",       "해제 후 사용" },
    { "use after free",              "UAF",       "해제 후 사용" },
    { "double free",                 "DoubleFree","이중 해제" },
    { "type confusion",              "TypeConf",  "타입 혼동" },
    { "format string",               "FSB",       "포맷 스트링" },
    { "stack-based buffer overflow", "Stack-BOF", "스택 버퍼 오버플로" },
    { "heap-based buffer overflow",  "Heap-BOF",  "힙 버퍼 오버플로" },
    { "buffer overflow",             "BOF",       "버퍼 오버플로" },
    { "out-of-bounds write",         "OOB-Write", "범위 밖 쓰기" },
    { "out-of-bounds read",          "OOB-Read",  "범위 밖 읽기" },
    { "integer overflow",            "IntOverflow","정수 오버플로" },
    { "off-by-one",                  "Off-by-one","오프 바이 원" },
    { "null pointer dereference",    "NullDeref", "NULL 포인터 역참조" },
    { "race condition",              "Race",      "경쟁 조건" },
    { "authentication bypass",       "AuthBypass","인증 우회" },
    { "privilege escalation",        "PrivEsc",   "권한 상승" },
    { "elevation of privilege",      "PrivEsc",   "권한 상승" },
    { "information disclosure",      "InfoLeak",  "정보 노출" },
    { "denial of service",           "DoS",       "서비스 거부" },
    { "open redirect",               "Redirect",  "오픈 리다이렉트" },
    { "hard-coded credentials",      "HardCred",  "하드코딩된 인증 정보" },
    { "arbitrary file upload",       "FileUpload","임의 파일 업로드" },
    { "sandbox escape",              "SandboxEsc","샌드박스 탈출" },
};

const char *analysis_type_tag(const cve_t *c, int *from_keyword)
{
    size_t i;
    if (from_keyword)
        *from_keyword = 0;
    for (i = 0; i < c->ncwes; i++) {
        const cwe_info_t *w = cwe_lookup(c->cwes[i]);
        if (w && w->tag)
            return w->tag;
    }
    for (i = 0; i < sizeof KEYWORDS / sizeof KEYWORDS[0]; i++)
        if (find_word(c->description, KEYWORDS[i].kw)) {
            if (from_keyword)
                *from_keyword = 1;
            return KEYWORDS[i].tag;
        }
    return "-";
}

/* ---------- CVSS ---------- */

typedef enum { CV_NONE, CV_2, CV_3, CV_4 } cvss_ver_t;

static cvss_ver_t vec_version(const char *version)
{
    if (strcmp(version, "2.0") == 0) return CV_2;
    if (strcmp(version, "3.0") == 0 || strcmp(version, "3.1") == 0) return CV_3;
    if (strcmp(version, "4.0") == 0) return CV_4;
    return CV_NONE;
}

/* Value of metric `key` in a CVSS vector ("AV" -> 'N'), or 0.
 * Keys are matched exactly at token starts (so "AV" never matches "MAV"). */
static char metric(const char *vec, const char *key)
{
    size_t kl = strlen(key);
    const char *p = vec;

    while (p && *p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == ':')
            return p[kl + 1];
        p = strchr(p, '/');
        if (p)
            p++;
    }
    return 0;
}

const char *analysis_vector_short(const cve_t *c)
{
    switch (c->vector[0] ? metric(c->vector, "AV") : 0) {
    case 'N': return "원격";
    case 'A': return "인접";
    case 'L': return "로컬";
    case 'P': return "물리";
    }
    return "-";
}

static const char *av_text(cvss_ver_t v, char av)
{
    if (v == CV_2) {
        switch (av) {
        case 'L': return "로컬 (물리적 접근 또는 로컬(셸) 계정 필요)";
        case 'A': return "인접 네트워크 (같은 브로드캐스트/충돌 도메인에서 접근)";
        case 'N': return "네트워크 (원격에서 접근 가능)";
        }
        return NULL;
    }
    switch (av) {
    case 'N': return "네트워크 (원격 - 인터넷을 포함한 여러 네트워크 홉 너머에서 공격 가능)";
    case 'A': return "인접 네트워크 (같은 물리/논리 네트워크로 제한: 같은 서브넷, 블루투스, Wi-Fi, VPN 등)";
    case 'L': return "로컬 (대상 시스템에 로컬/원격 로그인(SSH 등)하거나, 사용자가 악성 파일을 열도록 유도해야 함)";
    case 'P': return "물리 (대상 장비를 직접 만지거나 조작해야 함)";
    }
    return NULL;
}

static const char *ac_text(cvss_ver_t v, char ac)
{
    if (v == CV_2) {
        switch (ac) {
        case 'L': return "낮음 (특별한 접근 조건 없음)";
        case 'M': return "보통 (어느 정도 특수한 접근 조건 필요)";
        case 'H': return "높음 (매우 특수한 접근 조건 필요)";
        }
        return NULL;
    }
    if (v == CV_4) {
        switch (ac) {
        case 'L': return "낮음 (대상별 보안 강화 기법을 우회할 필요 없음)";
        case 'H': return "높음 (ASLR·DEP 같은 보안 강화 기법 우회, 또는 대상별 비밀값 확보가 필요)";
        }
        return NULL;
    }
    switch (ac) {
    case 'L': return "낮음 (특별한 조건 없이 반복해서 성공 가능)";
    case 'H': return "높음 (공격자가 통제할 수 없는 조건 필요: 대상 환경 정보 수집, 경쟁 조건 승리나 "
                     "익스플로잇 완화 기법 극복을 위한 반복 시도, 중간자 위치 확보 등)";
    }
    return NULL;
}

static const char *pr_text(char pr)
{
    switch (pr) {
    case 'N': return "없음 (인증 불필요)";
    case 'L': return "낮음 (일반 사용자 수준의 권한 필요)";
    case 'H': return "높음 (관리자 수준의 권한 필요)";
    }
    return NULL;
}

static const char *au_text(char au)
{
    switch (au) {
    case 'N': return "인증 불필요";
    case 'S': return "1회 인증 필요";
    case 'M': return "2회 이상 인증 필요";
    }
    return NULL;
}

static const char *ui_text(cvss_ver_t v, char ui)
{
    if (v == CV_4) {
        switch (ui) {
        case 'N': return "불필요 (사용자 개입 없이 공격 가능)";
        case 'P': return "수동적 상호작용 필요 (사용자가 의도치 않게 관여: 조작된 웹페이지 열람 등)";
        case 'A': return "능동적 상호작용 필요 (사용자가 의도적으로 행동: 파일 가져오기·실행, 보안 경고 수락 등)";
        }
        return NULL;
    }
    switch (ui) {
    case 'N': return "불필요 (사용자 개입 없이 공격 가능)";
    case 'R': return "필요 (공격 성공에 사용자의 어떤 행동이 필요)";
    }
    return NULL;
}

static const char *impact_text(cvss_ver_t v, char x)
{
    if (v == CV_2) {
        switch (x) {
        case 'C': return "완전(Complete)";
        case 'P': return "부분(Partial)";
        case 'N': return "없음";
        }
        return "?";
    }
    switch (x) {
    case 'H': return "높음(완전한 손실)";
    case 'L': return "낮음(일부 손실)";
    case 'N': return "없음";
    }
    return "?";
}

static int impact_high(cvss_ver_t v, char x)
{
    return v == CV_2 ? x == 'C' : x == 'H';
}

void analysis_summary(const cve_t *c, char *buf, size_t len)
{
    cvss_ver_t v = vec_version(c->cvss_version);
    char av, pr, ui, ac, at, ci, ii, ai;

    buf[0] = '\0';
    if (!c->vector[0] || v == CV_NONE) {
        snprintf(buf, len, "CVSS 미분석 - 공격 조건을 아직 알 수 없음");
        return;
    }
    av = metric(c->vector, "AV");
    ac = metric(c->vector, "AC");
    at = v == CV_4 ? metric(c->vector, "AT") : 0;
    pr = metric(c->vector, v == CV_2 ? "Au" : "PR");
    ui = v == CV_2 ? 0 : metric(c->vector, "UI");
    ci = metric(c->vector, v == CV_4 ? "VC" : "C");
    ii = metric(c->vector, v == CV_4 ? "VI" : "I");
    ai = metric(c->vector, v == CV_4 ? "VA" : "A");

    text_append(buf, len, "%s",
            av == 'N' ? "원격(네트워크)에서" : av == 'A' ? "인접 네트워크에서" :
            av == 'L' ? "로컬 접근으로" : av == 'P' ? "물리적 접근으로" : "공격 경로 미상,");
    if (v == CV_2)
        text_append(buf, len, ", %s", pr == 'N' ? "인증 없이" : pr ? "인증 후" : "인증 조건 미상");
    else
        text_append(buf, len, ", %s", pr == 'N' ? "권한 없이" : pr == 'L' ? "일반 사용자 권한으로" :
                                  pr == 'H' ? "관리자 권한으로" : "권한 조건 미상");
    if (ui)
        text_append(buf, len, ", %s", ui == 'N' ? "사용자 개입 없이" : "사용자 행동이 있으면");
    if ((v == CV_4 && (ac == 'H' || at == 'P')) || (v != CV_4 && ac == 'H'))
        text_append(buf, len, ", 특정 조건에서");
    if (v == CV_2 && ac == 'M')
        text_append(buf, len, ", 일부 조건에서");
    text_append(buf, len, " 공격 가능");

    text_append(buf, len, " | %s: ", v == CV_4 ? "취약 시스템 영향" : "영향");
    if (impact_high(v, ci) && impact_high(v, ii) && impact_high(v, ai))
        text_append(buf, len, "기밀성·무결성·가용성 모두 %s", v == CV_2 ? "완전" : "높음");
    else
        text_append(buf, len, "기밀성 %s, 무결성 %s, 가용성 %s",
                impact_text(v, ci), impact_text(v, ii), impact_text(v, ai));
    text_append(buf, len, " (CVSS v%s)", c->cvss_version);
}

static void print_cvss_breakdown(const cve_t *c, int indent)
{
    cvss_ver_t v = vec_version(c->cvss_version);
    const char *t;
    char buf[400];

    if (!c->vector[0] || v == CV_NONE) {
        line(indent, "공격 조건", "CVSS 미분석 (NVD 분석 대기 중)");
        return;
    }
    if ((t = av_text(v, metric(c->vector, "AV"))) != NULL)
        line(indent, "공격 경로 (AV)", t);
    if ((t = ac_text(v, metric(c->vector, "AC"))) != NULL)
        line(indent, "공격 복잡도 (AC)", t);
    if (v == CV_4) {
        char at = metric(c->vector, "AT");
        if (at == 'N')
            line(indent, "공격 전제조건 (AT)", "없음 (특정 배포·실행 조건 불필요)");
        else if (at == 'P')
            line(indent, "공격 전제조건 (AT)",
                 "있음 (취약 시스템의 특정 배포·실행 조건 필요: 경쟁 조건 승리, 중간자 위치 등)");
    }
    if (v == CV_2) {
        if ((t = au_text(metric(c->vector, "Au"))) != NULL)
            line(indent, "인증 (Au)", t);
    } else if ((t = pr_text(metric(c->vector, "PR"))) != NULL) {
        line(indent, "필요 권한 (PR)", t);
    }
    if (v != CV_2 && (t = ui_text(v, metric(c->vector, "UI"))) != NULL)
        line(indent, "사용자 상호작용 (UI)", t);
    if (v == CV_3) {
        char s = metric(c->vector, "S");
        if (s == 'U')
            line(indent, "범위 (S)", "변경 없음 (영향이 취약 컴포넌트와 같은 보안 범위 안)");
        else if (s == 'C')
            line(indent, "범위 (S)", "변경됨 (취약 컴포넌트의 보안 범위 밖 자원까지 영향)");
    }
    if (v == CV_4) {
        snprintf(buf, sizeof buf, "기밀성 %s / 무결성 %s / 가용성 %s",
                 impact_text(v, metric(c->vector, "VC")), impact_text(v, metric(c->vector, "VI")),
                 impact_text(v, metric(c->vector, "VA")));
        line(indent, "취약 시스템 영향", buf);
        snprintf(buf, sizeof buf, "기밀성 %s / 무결성 %s / 가용성 %s",
                 impact_text(v, metric(c->vector, "SC")), impact_text(v, metric(c->vector, "SI")),
                 impact_text(v, metric(c->vector, "SA")));
        line(indent, "후속 시스템 영향", buf);
    } else {
        snprintf(buf, sizeof buf, "기밀성 %s / 무결성 %s / 가용성 %s",
                 impact_text(v, metric(c->vector, "C")), impact_text(v, metric(c->vector, "I")),
                 impact_text(v, metric(c->vector, "A")));
        line(indent, "피해 영향", buf);
    }

}

/* ---------- weakness & keyword sections ---------- */

static void print_weakness(const cve_t *c, int indent)
{
    char buf[600];
    size_t i, k;
    int any_kw = 0, mem = 0;

    for (i = 0; i < c->ncwes; i++) {
        const cwe_info_t *w = cwe_lookup(c->cwes[i]);
        buf[0] = '\0';
        if (w)
            text_append(buf, sizeof buf, "%s %s", c->cwes[i], w->name);
        else
            text_append(buf, sizeof buf, "%s (이름은 cwe.mitre.org 에서 확인)", c->cwes[i]);
        line(indent, i == 0 ? "원인 CWE (NVD)" : "", buf);
        if (w && w->concept) {
            snprintf(buf, sizeof buf, "└ %s", w->concept);
            line(indent, "", buf);
        }
        if (w && w->mem)
            mem = 1;
    }
    if (!c->ncwes)
        line(indent, "원인 CWE (NVD)", "지정되지 않음");
    if (mem)
        line(indent, "분류", "메모리 안전성(memory-safety) 계열 취약점");

    for (k = 0; k < sizeof KEYWORDS / sizeof KEYWORDS[0]; k++) {
        const char *p = find_word(c->description, KEYWORDS[k].kw);
        size_t n = strlen(KEYWORDS[k].kw), j;
        int dup = 0;
        if (!p)
            continue;
        for (j = 0; j < sizeof KEYWORDS / sizeof KEYWORDS[0] && !dup; j++) {
            const char *q;
            size_t m = strlen(KEYWORDS[j].kw);
            if (j == k)
                continue;
            q = find_word(c->description, KEYWORDS[j].kw);
            if (!q)
                continue;
            /* same meaning already listed, or this match sits inside a longer one */
            if (j < k && strcmp(KEYWORDS[j].name, KEYWORDS[k].name) == 0)
                dup = 1;
            else if (m > n && p >= q && p + n <= q + m)
                dup = 1;
        }
        if (dup)
            continue;
        snprintf(buf, sizeof buf, "\"%.*s\" → %s", (int)n, p, KEYWORDS[k].name);
        line(indent, any_kw ? "" : "설명문 표현", buf);
        any_kw = 1;
    }
    if (any_kw)
        line(indent, "", "※ 설명문 단어 일치 결과입니다 (부정문일 수 있으니 원문 확인)");
}

/* ---------- CPE naming ---------- */

typedef struct { const char *raw, *pretty; } name_map_t;

static const name_map_t VENDOR_NAMES[] = {
    { "microsoft", "Microsoft" }, { "apple", "Apple" }, { "google", "Google" },
    { "linux", "Linux" }, { "redhat", "Red Hat" }, { "canonical", "Canonical" },
    { "debian", "Debian" }, { "fedoraproject", "Fedora Project" }, { "suse", "SUSE" },
    { "opensuse", "openSUSE" }, { "oracle", "Oracle" }, { "ibm", "IBM" },
    { "cisco", "Cisco" }, { "fortinet", "Fortinet" }, { "paloaltonetworks", "Palo Alto Networks" },
    { "juniper", "Juniper" }, { "freebsd", "FreeBSD" }, { "netbsd", "NetBSD" },
    { "openbsd", "OpenBSD" }, { "vmware", "VMware" }, { "huawei", "Huawei" },
    { "samsung", "Samsung" }, { "qualcomm", "Qualcomm" }, { "apache", "Apache" },
    { "hp", "HP" }, { "hpe", "HPE" }, { "dell", "Dell" }, { "netgear", "NETGEAR" },
    { "tp-link", "TP-Link" }, { "dlink", "D-Link" }, { "zyxel", "Zyxel" },
    { "sonicwall", "SonicWall" }, { "ivanti", "Ivanti" }, { "citrix", "Citrix" },
    { "f5", "F5" }, { "mozilla", "Mozilla" }, { "wordpress", "WordPress" },
    { "openssl", "OpenSSL" }, { "mikrotik", "MikroTik" }, { "synology", "Synology" },
    { "qnap", "QNAP" }, { "siemens", "Siemens" }, { "intel", "Intel" }, { "amd", "AMD" },
    { "nvidia", "NVIDIA" }, { "arm", "Arm" }, { "mediatek", "MediaTek" },
    { "gnu", "GNU" }, { "sudo project", "Sudo Project" },
};

static const name_map_t PRODUCT_NAMES[] = {
    { "iphone os", "iPhone OS(iOS)" }, { "ipados", "iPadOS" }, { "macos", "macOS" },
    { "mac os x", "Mac OS X" }, { "watchos", "watchOS" }, { "tvos", "tvOS" },
    { "visionos", "visionOS" }, { "linux kernel", "Linux Kernel" }, { "android", "Android" },
    { "chrome os", "Chrome OS" }, { "fortios", "FortiOS" }, { "pan-os", "PAN-OS" },
    { "junos", "Junos" }, { "ios", "IOS" }, { "ios xe", "IOS XE" }, { "ios xr", "IOS XR" },
    { "nx-os", "NX-OS" }, { "esxi", "ESXi" }, { "routeros", "RouterOS" },
    { "glibc", "glibc" },
};

static const char *map_lookup(const name_map_t *m, size_t n, const char *raw)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcasecmp(m[i].raw, raw) == 0)
            return m[i].pretty;
    return NULL;
}
#define MAP(m, raw) map_lookup((m), sizeof(m) / sizeof((m)[0]), (raw))

void analysis_cpe_name(const cpe_t *e, char *buf, size_t len)
{
    char v[96], p[128];   /* vendor <= 63, product <= 95 chars: never truncated */
    const char *pv = MAP(VENDOR_NAMES, e->vendor);
    const char *pp = MAP(PRODUCT_NAMES, e->product);
    size_t vl;

    /* Only known names are prettified; anything else is shown exactly as the
     * CPE spells it (e.g. "rt-100", "openssh"), so no name is ever altered. */
    snprintf(v, sizeof v, "%s", pv ? pv : e->vendor);
    snprintf(p, sizeof p, "%s", pp ? pp : e->product);
    vl = strlen(v);
    if (strncasecmp(p, v, vl) == 0 && (p[vl] == '\0' || p[vl] == ' '))
        snprintf(buf, len, "%s", p);            /* "Linux Kernel", not "Linux Linux Kernel" */
    else
        snprintf(buf, len, "%s %s", v, p);
}

/* ---------- reference URL classification ---------- */

/* host "a.b.github.com" matches base "github.com" */
static int host_match(const char *host, const char *base)
{
    size_t h = strlen(host), b = strlen(base);
    if (h == b)
        return strcmp(host, base) == 0;
    if (h > b)
        return host[h - b - 1] == '.' && strcmp(host + h - b, base) == 0;
    return 0;
}

/* Classify a reference URL by its host. Returns a source label, or NULL if the
 * host is unknown. Sets *poc to 1 for hosts that typically carry exploit code
 * or proof-of-concept repositories. Pure URL parsing - no network, no guessing
 * about the content, only where the link points. */
const char *analysis_url_source(const char *url, int *poc)
{
    static const struct { const char *host, *label; int poc; } SRC[] = {
        { "exploit-db.com",          "Exploit-DB",        1 },
        { "github.com",              "GitHub",            1 },
        { "gist.github.com",         "GitHub Gist",       1 },
        { "raw.githubusercontent.com","GitHub(raw)",      1 },
        { "gitlab.com",              "GitLab",            1 },
        { "bitbucket.org",           "Bitbucket",         1 },
        { "packetstormsecurity.com", "Packet Storm",      1 },
        { "packetstorm.news",        "Packet Storm",      1 },
        { "metasploit.com",          "Metasploit",        1 },
        { "rapid7.com",              "Rapid7/Metasploit", 1 },
        { "seclists.org",            "Seclists(메일링)",  1 },
        { "openwall.com",            "Openwall(oss-sec)", 1 },
        { "huntr.dev",               "huntr",             1 },
        { "huntr.com",               "huntr",             1 },
        { "code.google.com",         "Google Code",       1 },
        { "zerodayinitiative.com",   "ZDI(권고문)",       0 },
        { "talosintelligence.com",   "Cisco Talos",       0 },
        { "googleprojectzero.blogspot.com", "Project Zero", 0 },
        { "bugzilla.redhat.com",     "Red Hat Bugzilla",  0 },
        { "bugzilla.mozilla.org",    "Mozilla Bugzilla",  0 },
        { "nvd.nist.gov",            "NVD",               0 },
        { "cve.org",                 "CVE.org",           0 },
        { "cisa.gov",                "CISA",              0 },
        { "youtube.com",             "YouTube(영상)",     0 },
        { "youtu.be",                "YouTube(영상)",     0 },
        { "medium.com",              "Medium(블로그)",    0 },
        { "vuldb.com",               "VulDB",             0 },
        { "tenable.com",             "Tenable",           0 },
    };
    char host[200];
    const char *p = strstr(url, "://");
    const char *end, *q, *astart;
    size_t o = 0, i;

    if (poc)
        *poc = 0;
    p = p ? p + 3 : url;
    end = p;
    while (*end && *end != '/' && *end != '?' && *end != '#')
        end++;
    astart = p;                                  /* skip any userinfo@ */
    for (q = p; q < end; q++)
        if (*q == '@')
            astart = q + 1;
    for (q = astart; q < end && *q != ':' && o < sizeof host - 1; q++)
        host[o++] = (char)tolower((unsigned char)*q);
    host[o] = '\0';
    if (strncmp(host, "www.", 4) == 0)
        memmove(host, host + 4, strlen(host + 4) + 1);

    for (i = 0; i < sizeof SRC / sizeof SRC[0]; i++)
        if (host_match(host, SRC[i].host)) {
            if (poc)
                *poc = SRC[i].poc;
            return SRC[i].label;
        }
    return NULL;
}

/* ---------- attack analysis ---------- */

void analysis_print_attack(const cve_t *c, int indent)
{
    char buf[600];

    analysis_summary(c, buf, sizeof buf);
    printf("%*s▶ %s\n", indent, "", buf);
    print_cvss_breakdown(c, indent);
    print_weakness(c, indent);
}

/* ---------- exploitation ---------- */

void analysis_print_exploit(const cve_t *c, const epss_t *ep, int indent)
{
    char buf[400];
    size_t i;
    int any_sub = 0;

    /* EPSS (FIRST) */
    if (!ep || ep->status == EPSS_FAILED) {
        line(indent, "EPSS", "조회 실패 - 점수를 알 수 없음 (0점이라는 뜻이 아님)");
    } else if (ep->status == EPSS_MISSING) {
        line(indent, "EPSS", "FIRST EPSS 데이터에 없음 (최근 공개된 CVE 등)");
    } else if (ep->status == EPSS_INVALID) {
        line(indent, "EPSS", "FIRST 응답의 값이 올바르지 않아 표시하지 않음");
    } else {
        snprintf(buf, sizeof buf, "%.9g (= %.4f%%)  - 향후 30일 안에 실제 악용 활동이 관측될 확률 추정치",
                 ep->epss, ep->epss * 100.0);
        line(indent, "EPSS 점수", buf);
        snprintf(buf, sizeof buf, "%.9g (= %.4f%%)  - EPSS 점수가 이 CVE와 같거나 낮은 CVE의 비율",
                 ep->percentile, ep->percentile * 100.0);
        line(indent, "EPSS 백분위", buf);
        snprintf(buf, sizeof buf, "%s  (출처: FIRST EPSS, api.first.org)", ep->date[0] ? ep->date : "날짜 정보 없음");
        line(indent, "EPSS 기준일", buf);
        line(indent, "", "※ EPSS는 악용 가능성 예측이며 심각도(CVSS)와는 다른 지표");
    }

    /* CISA KEV (NVD fields) */
    if (c->kev_added[0]) {
        line(indent, "CISA KEV", "등재됨 - 실제 공격에 악용된 것으로 CISA가 확인 (출처: NVD)");
        if (c->kev_name)
            line(indent, "  KEV 이름", c->kev_name);
        line(indent, "  등재일", c->kev_added);
        if (c->kev_due[0])
            line(indent, "  조치 기한", c->kev_due);
        if (c->kev_action)
            line(indent, "  필요 조치", c->kev_action);
    } else {
        line(indent, "CISA KEV", "미등재 (출처: NVD) - 미등재가 '악용되지 않음'을 뜻하지는 않음");
    }

    /* CVSS exploitability sub-scores (v2 / v3.x only; v4 has none) */
    for (i = 0; i < c->nmetrics; i++) {
        const cvss_t *m = &c->metrics[i];
        char label[40];
        if (m->exploitability < 0)
            continue;
        snprintf(label, sizeof label, "CVSS v%s 악용성", m->version);
        snprintf(buf, sizeof buf, "%.1f (최대 %s)  %s%s%s", m->exploitability,
                 strcmp(m->version, "2.0") == 0 ? "10.0" : "3.9",
                 m->type[0] ? m->type : "", m->source[0] ? ", " : "", m->source);
        line(indent, label, buf);
        any_sub = 1;
    }
    if (any_sub)
        line(indent, "", "※ CVSS 악용성 하위 점수: 공격 조건(AV/AC/PR/UI 등)으로 계산한 값, 실제 악용 여부와 무관");

    /* CVSS v4 threat / supplemental metrics */
    if (strcmp(c->cvss_version, "4.0") == 0) {
        char e = metric(c->vector, "E"), au = metric(c->vector, "AU");
        if (e == 'A') line(indent, "v4 익스플로잇 성숙도", "Attacked - 실제 공격 또는 공격 도구가 보고됨");
        if (e == 'P') line(indent, "v4 익스플로잇 성숙도", "POC - 개념 증명 코드가 공개됨");
        if (e == 'U') line(indent, "v4 익스플로잇 성숙도", "Unreported - 공격/PoC 보고 없음");
        if (au == 'Y') line(indent, "v4 자동화 가능성", "Yes - 공격 전 단계를 자동화할 수 있음");
        if (au == 'N') line(indent, "v4 자동화 가능성", "No");
    } else if (c->vector[0]) {
        char e = metric(c->vector, "E");
        if (e == 'U') line(indent, "v3 익스플로잇 성숙도", "Unproven - 익스플로잇 코드 없음 또는 이론적");
        if (e == 'P') line(indent, "v3 익스플로잇 성숙도", "Proof-of-Concept 코드 존재");
        if (e == 'F') line(indent, "v3 익스플로잇 성숙도", "Functional - 작동하는 익스플로잇 존재");
        if (e == 'H') line(indent, "v3 익스플로잇 성숙도", "High - 자동화된 익스플로잇 존재 또는 불필요");
    }

    /* PoC / exploit links: NVD references on code-hosting / exploit sites, or
     * references NVD itself tagged "Exploit". Classification is by URL host
     * only; whether a link is a working PoC must be confirmed at the source. */
    {
        int shown = 0, poc_host;
        const char *src;
        char label[48];
        for (i = 0; i < c->nrefs; i++) {
            const char *tags = c->refs[i].tags ? c->refs[i].tags : "";
            int tagged = strstr(tags, "Exploit") != NULL;
            src = analysis_url_source(c->refs[i].url, &poc_host);
            if (!tagged && !poc_host)
                continue;
            snprintf(label, sizeof label, "%s%s", src ? src : "링크",
                     tagged ? " [NVD:Exploit]" : "");
            line(indent, shown == 0 ? "PoC/익스플로잇" : "", c->refs[i].url);
            line(indent, "", label);
            shown++;
        }
        if (!shown)
            line(indent, "PoC/익스플로잇", "NVD 참고 링크 중 PoC/익스플로잇 사이트로 보이는 것 없음");

        snprintf(buf, sizeof buf, "https://www.exploit-db.com/search?cve=%s", c->id + 4);
        line(indent, "  검색 Exploit-DB", buf);
        snprintf(buf, sizeof buf, "https://github.com/search?q=%s&type=repositories", c->id);
        line(indent, "  검색 GitHub", buf);
        snprintf(buf, sizeof buf, "https://www.rapid7.com/db/?q=%s&type=metasploit", c->id);
        line(indent, "  검색 Metasploit", buf);
        snprintf(buf, sizeof buf, "https://github.com/projectdiscovery/nuclei-templates/search?q=%s", c->id);
        line(indent, "  검색 Nuclei", buf);
        line(indent, "", "※ 링크·검색 결과가 실제 작동하는 PoC라는 보장은 아닙니다. 코드는 반드시 출처에서 직접 확인하세요.");
    }
}

/* ---------- -info: platforms, attacker side, extra NVD data ---------- */

typedef struct {
    char (*items)[700];
    size_t n, cap;
} strlist_t;

static void sl_add(strlist_t *s, const char *v)
{
    size_t i;
    for (i = 0; i < s->n; i++)
        if (strcmp(s->items[i], v) == 0)
            return;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 16;
        void *p = realloc(s->items, nc * sizeof *s->items);
        if (!p)
            return;
        s->items = p;
        s->cap = nc;
    }
    snprintf(s->items[s->n++], sizeof s->items[0], "%s", v);
}

static void sl_print(int indent, const char *label, const strlist_t *s, size_t max)
{
    size_t i;
    char buf[64];
    for (i = 0; i < s->n && i < max; i++)
        line(indent, i == 0 ? label : "", s->items[i]);
    if (s->n > max) {
        snprintf(buf, sizeof buf, "... 외 %zu개", s->n - max);
        line(indent, "", buf);
    }
}

static const char *const DESC_OS_WORDS[] = {
    "Windows", "Linux", "macOS", "Mac OS X", "OS X", "iOS", "iPadOS", "watchOS", "tvOS",
    "Android", "ChromeOS", "Chrome OS", "FreeBSD", "OpenBSD", "NetBSD", "Solaris", "AIX",
    "HP-UX", "Ubuntu", "Debian", "RHEL", "Red Hat Enterprise Linux", "CentOS", "Fedora",
    "SUSE", "FortiOS", "PAN-OS", "Junos", "ESXi", "RouterOS", "HarmonyOS", "Tizen",
};

void analysis_print_platform(const cve_t *c, int indent)
{
    strlist_t vos = {0}, sw = {0}, hw = {0}, cond = {0}, os_names = {0}, mention = {0};
    char name[260], entry[640], buf[700];
    cvss_ver_t v = vec_version(c->cvss_version);
    size_t i;

    for (i = 0; i < c->ncpes; i++) {
        const cpe_t *e = &c->cpes[i];
        analysis_cpe_name(e, name, sizeof name);
        snprintf(entry, sizeof entry, "%s (%s)", name, e->range);
        if (e->target_sw[0]) {
            text_append(entry, sizeof entry, " [대상 환경: %s]", e->target_sw);
        }
        if (!e->vulnerable) {
            char tmp[700];
            snprintf(tmp, sizeof tmp, "[%s] %s",
                     e->part == 'o' ? "OS" : e->part == 'h' ? "하드웨어" : "소프트웨어", entry);
            sl_add(&cond, tmp);
            if (e->part == 'o')
                sl_add(&os_names, name);
        } else if (e->part == 'o') {
            sl_add(&vos, entry);
            sl_add(&os_names, name);
        } else if (e->part == 'h') {
            sl_add(&hw, entry);
        } else {
            sl_add(&sw, entry);
        }
    }
    for (i = 0; i < sizeof DESC_OS_WORDS / sizeof DESC_OS_WORDS[0]; i++) {
        const char *p = find_word(c->description, DESC_OS_WORDS[i]);
        if (p) {
            /* exact spelling from the description, case included */
            snprintf(entry, sizeof entry, "%.*s", (int)strlen(DESC_OS_WORDS[i]), p);
            sl_add(&mention, entry);
        }
    }

    printf("%*s[피해(대상) 시스템]  출처: NVD CPE 구성\n", indent, "");
    if (!c->ncpes) {
        line(indent, "CPE 정보", "없음 (NVD 분석 전이거나 제품이 지정되지 않음)");
    } else {
        if (vos.n)
            sl_print(indent, "취약한 OS", &vos, 40);
        else
            line(indent, "취약한 OS", "없음 (OS 자체가 취약 제품으로 지정되지 않음)");
        if (sw.n)
            sl_print(indent, "취약한 소프트웨어", &sw, 40);
        if (hw.n)
            sl_print(indent, "취약한 하드웨어", &hw, 20);
        if (cond.n) {
            sl_print(indent, "함께 있어야 하는 조건", &cond, 30);
            line(indent, "", "※ NVD가 '취약하지 않음'으로 표시한 플랫폼: 취약 제품이 이 위에서/함께 동작할 때 해당");
        }
        if (c->ncpes_total > c->ncpes) {
            snprintf(buf, sizeof buf, "NVD 항목 %zu개 중 중복 제외 %zu개만 표시", c->ncpes_total, c->ncpes);
            line(indent, "", buf);
        }
    }
    if (mention.n) {
        buf[0] = '\0';
        for (i = 0; i < mention.n; i++)
            text_append(buf, sizeof buf, "%s%s", i ? ", " : "", mention.items[i]);
        line(indent, "설명문에 언급된 OS", buf);
        line(indent, "", "※ 단어 언급일 뿐이며 영향 여부는 원문 확인");
    }

    printf("\n%*s[가해(공격자) 측 조건]  출처: CVSS %s 정의에 따른 해석\n", indent, "",
           c->vector[0] ? c->cvss_version : "-");
    if (!c->vector[0] || v == CV_NONE) {
        line(indent, "공격 조건", "CVSS 미분석 - 아직 판단할 수 없음");
    } else {
        char av = metric(c->vector, "AV");
        char pr = metric(c->vector, v == CV_2 ? "Au" : "PR");
        char ui = v == CV_2 ? 0 : metric(c->vector, "UI");
        char oslist[400] = "";

        for (i = 0; i < os_names.n && i < 3; i++)
            text_append(oslist, sizeof oslist, "%s%s", i ? ", " : "", os_names.items[i]);
        if (os_names.n > 3)
            text_append(oslist, sizeof oslist, " 등");

        switch (av) {
        case 'N':
            line(indent, "공격자 위치", "대상에 네트워크로 접근할 수 있는 곳 (원격)");
            line(indent, "공격자 OS", "조건 없음 - CVSS는 공격자 기기의 OS를 평가하지 않음");
            break;
        case 'A':
            line(indent, "공격자 위치", "대상과 같은 물리/논리 네트워크 구간");
            line(indent, "공격자 OS", "조건 없음 - CVSS는 공격자 기기의 OS를 평가하지 않음");
            break;
        case 'L':
            line(indent, "공격자 위치", "대상 시스템 내부 (로컬/원격 로그인, 또는 사용자가 실행)");
            snprintf(buf, sizeof buf, "공격 코드는 대상 시스템에서 실행됨%s%s",
                     oslist[0] ? " → 대상 OS: " : "", oslist);
            line(indent, "공격 코드 실행 위치", buf);
            break;
        case 'P':
            line(indent, "공격자 위치", "대상 장비 앞 (물리적 접근)");
            line(indent, "공격자 OS", "조건 없음 - CVSS는 공격자 기기의 OS를 평가하지 않음");
            break;
        }
        if (v == CV_2)
            line(indent, "필요 계정", au_text(pr) ? au_text(pr) : "알 수 없음");
        else
            line(indent, "필요 계정", pr == 'N' ? "없음" : pr == 'L' ? "대상 시스템의 일반 사용자 수준 권한"
                                    : pr == 'H' ? "대상 시스템의 관리자 수준 권한" : "알 수 없음");
        if (ui && ui != 'N')
            line(indent, "피해자 행동", ui_text(v, ui));
    }
    printf("%*s※ CVE/NVD 데이터에는 '공격자 OS' 항목이 없습니다.\n", indent, "");

    free(vos.items); free(sw.items); free(hw.items);
    free(cond.items); free(os_names.items); free(mention.items);
}

static const char *status_text(const char *s)
{
    static const name_map_t ST[] = {
        { "Received", "접수됨 (NVD에 막 등록됨)" },
        { "Awaiting Analysis", "분석 대기 중" },
        { "Undergoing Analysis", "분석 진행 중" },
        { "Analyzed", "분석 완료" },
        { "Modified", "분석 후 원본 정보가 수정됨" },
        { "Deferred", "분석 보류" },
        { "Rejected", "거부됨 - 유효하지 않은 CVE" },
    };
    return MAP(ST, s);
}

static const char *cve_tag_text(const char *t)
{
    static const name_map_t TG[] = {
        { "disputed", "disputed - 취약점 여부에 이의가 제기됨" },
        { "unsupported-when-assigned", "unsupported-when-assigned - CVE 할당 시점에 지원이 끝난 제품" },
        { "exclusively-hosted-service", "exclusively-hosted-service - 호스팅 서비스에만 해당" },
    };
    return MAP(TG, t);
}

void analysis_print_meta(const cve_t *c, int indent)
{
    char buf[800];
    size_t i, k;
    const char *t;
    static const struct { const char *tag; const char *label; } GROUPS[] = {
        { "Patch",                "패치" },
        { "Mitigation",           "완화 방법" },
        { "Vendor Advisory",      "제조사 권고문" },
        { "Third Party Advisory", "제3자 권고문" },
        { "Issue Tracking",       "이슈 트래커" },
        { "Release Notes",        "릴리스 노트" },
    };
    int *used;

    printf("%*s[상태]  출처: NVD\n", indent, "");
    if (c->status[0]) {
        t = status_text(c->status);
        snprintf(buf, sizeof buf, "%s%s%s", c->status, t ? " - " : "", t ? t : "");
        line(indent, "분석 상태", buf);
    }
    if (c->source_id[0])
        line(indent, "CVE 등록 기관", c->source_id);
    if (c->cve_tags[0]) {
        char tmp[128], *tok, *save = NULL;
        snprintf(tmp, sizeof tmp, "%s", c->cve_tags);
        for (tok = strtok_r(tmp, ", ", &save), k = 0; tok; tok = strtok_r(NULL, ", ", &save), k++) {
            t = cve_tag_text(tok);
            line(indent, k == 0 ? "CVE 태그" : "", t ? t : tok);
        }
    }
    printf("\n%*s[CVSS 점수 전체]  출처: NVD (Primary = NVD 평가, Secondary = CNA 등 제공)\n", indent, "");
    if (!c->nmetrics)
        line(indent, "CVSS", "없음");
    for (i = 0; i < c->nmetrics; i++) {
        const cvss_t *m = &c->metrics[i];
        char label[40];
        snprintf(label, sizeof label, "v%s %s", m->version, m->type[0] ? m->type : "");
        buf[0] = '\0';
        if (m->score >= 0)
            text_append(buf, sizeof buf, "%.1f %s", m->score, m->severity);
        else
            text_append(buf, sizeof buf, "점수 없음");
        if (m->source[0])
            text_append(buf, sizeof buf, "  (%s)", m->source);
        line(indent, label, buf);
        if (m->vector[0]) {
            snprintf(buf, sizeof buf, "└ %s", m->vector);
            line(indent, "", buf);
        }
    }
    if (c->nmetrics > 1)
        line(indent, "", "※ 위 표의 대표 점수는 가장 최신 CVSS 버전, 그중 NVD(Primary) 우선");

    if (c->eval_comment || c->eval_impact || c->eval_solution) {
        printf("\n%*s[NVD 분석가 의견]\n", indent, "");
        if (c->eval_comment)  line(indent, "의견", c->eval_comment);
        if (c->eval_impact)   line(indent, "영향", c->eval_impact);
        if (c->eval_solution) line(indent, "해결책", c->eval_solution);
    }

    printf("\n%*s[참고 링크]  출처: NVD (분류 태그 + 사이트 자동 분류, PoC/익스플로잇은 위 [악용 점수] 참고)\n", indent, "");
    used = calloc(c->nrefs ? c->nrefs : 1, sizeof *used);
    /* refs already shown in the [악용 점수] PoC block are not repeated here */
    for (i = 0; i < c->nrefs && used; i++) {
        const char *tags = c->refs[i].tags ? c->refs[i].tags : "";
        int poc_host;
        analysis_url_source(c->refs[i].url, &poc_host);
        if (strstr(tags, "Exploit") || poc_host)
            used[i] = 1;
    }
    for (k = 0; k < sizeof GROUPS / sizeof GROUPS[0]; k++) {
        size_t shown = 0;
        for (i = 0; i < c->nrefs; i++) {
            const char *tags = c->refs[i].tags ? c->refs[i].tags : "";
            const char *src;
            if (!strstr(tags, GROUPS[k].tag) || (used && used[i]))
                continue;
            if (used)
                used[i] = 1;
            line(indent, shown == 0 ? GROUPS[k].label : "", c->refs[i].url);
            src = analysis_url_source(c->refs[i].url, NULL);
            if (src) {
                snprintf(buf, sizeof buf, "└ %s", src);
                line(indent, "", buf);
            }
            shown++;
        }
    }
    {
        size_t shown = 0;
        for (i = 0; i < c->nrefs; i++) {
            const char *src;
            if (used && used[i])
                continue;
            if (shown < 15) {
                line(indent, shown == 0 ? "기타" : "", c->refs[i].url);
                src = analysis_url_source(c->refs[i].url, NULL);
                if (src) {
                    snprintf(buf, sizeof buf, "└ %s", src);
                    line(indent, "", buf);
                }
            }
            shown++;
        }
        if (shown > 15) {
            snprintf(buf, sizeof buf, "... 외 %zu개", shown - 15);
            line(indent, "", buf);
        }
    }
    if (!c->nrefs)
        line(indent, "링크", "없음");
    free(used);

    printf("\n%*s[직접 조사용 링크]  (검색 결과는 직접 확인)\n", indent, "");
    snprintf(buf, sizeof buf, "https://nvd.nist.gov/vuln/detail/%s", c->id);
    line(indent, "NVD", buf);
    snprintf(buf, sizeof buf, "https://www.cve.org/CVERecord?id=%s", c->id);
    line(indent, "CVE.org", buf);
    for (i = 0; i < c->ncwes; i++) {
        if (strncmp(c->cwes[i], "CWE-", 4) != 0)
            continue;
        snprintf(buf, sizeof buf, "https://cwe.mitre.org/data/definitions/%s.html", c->cwes[i] + 4);
        line(indent, c->cwes[i], buf);
    }
}
