#!/usr/bin/env python3
"""Minimal mock of the NVD CVE API 2.0 for offline testing.

Usage: python3 mock_nvd.py <port>
Requests with header "apiKey: bad-key-0000" get HTTP 404 (like NVD for invalid keys).
"""
import json, os, sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
SEV = [(9.8, "CRITICAL"), (7.5, "HIGH"), (5.3, "MEDIUM"), (3.1, "LOW")]
VECTORS = ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
           "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
           "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
           "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
           "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"]
CWES = ["CWE-120", "CWE-94", "CWE-416", "CWE-89", "CWE-843"]
VENDORS = [("openssl", "openssl"), ("apache", "http_server"), ("linux", "linux_kernel"),
           ("wordpress", "wordpress"), ("google", "chrome")]
WORDS = ["openssl buffer overflow", "apache remote code execution", "linux kernel use-after-free",
         "wordpress plugin sql injection", "chrome v8 type confusion"]

def make(i):
    pub = NOW - timedelta(hours=i * 7)
    score, sev = SEV[(i * 3) % 4]
    cve = {
        "id": f"CVE-2026-{10000 + i}",
        "published": pub.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModified": pub.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "descriptions": [{"lang": "en", "value": f"Mock {WORDS[i % 5]} vulnerability number {i}. "
                          "An attacker could exploit this issue to gain elevated privileges."}],
        "metrics": {}, "references": [{"url": f"https://example.com/advisory/{i}"}],
        "weaknesses": [{"description": [{"lang": "en", "value": CWES[i % 5]}]}],
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "criteria": f"cpe:2.3:{'o' if i % 5 == 2 else 'a'}:{VENDORS[i % 5][0]}:{VENDORS[i % 5][1]}:*:*:*:*:*:{'android' if i % 5 == 4 else '*'}:*:*",
             "versionStartIncluding": "2.0", "versionEndExcluding": f"2.{i % 9 + 1}.0"},
            {"vulnerable": True, "criteria": f"cpe:2.3:a:{VENDORS[i % 5][0]}:{VENDORS[i % 5][1]}:1.{i % 7}:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}],
    }
    if i % 11 != 10:  # some CVEs are not yet scored
        cve["metrics"]["cvssMetricV31"] = [{"type": "Primary", "cvssData": {
            "version": "3.1", "baseScore": score, "baseSeverity": sev,
            "vectorString": VECTORS[i % 5]}}]
    return cve

def special():
    old = (NOW - timedelta(days=300)).strftime("%Y-%m-%dT%H:%M:%S.000")
    win = {"id": "CVE-2025-20001", "published": old, "lastModified": old,
           "descriptions": [{"lang": "en", "value": "Windows Kernel Elevation of Privilege Vulnerability"}],
           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1",
               "baseScore": 7.8, "baseSeverity": "HIGH",
               "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}]},
           "weaknesses": [{"description": [{"lang": "en", "value": "CWE-416"}]}],
           "references": [],
           "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
               {"vulnerable": True, "criteria": "cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x64:*",
                "versionEndExcluding": "10.0.19045.5131"},
               {"vulnerable": True, "criteria": "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:arm64:*",
                "versionEndExcluding": "10.0.22631.4460"},
               {"vulnerable": True, "criteria": "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "10.0.20348.2849"}]}]}]}
    desc = {"id": "CVE-2025-20002", "published": old, "lastModified": old,
            "descriptions": [{"lang": "en", "value": "A crafted document opened in the desktop client on Windows and macOS allows remote code execution. BIOS is not affected."}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1",
                "baseScore": 8.8, "baseSeverity": "HIGH",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}}]},
            "weaknesses": [], "references": []}
    long_os = {"id": "CVE-2025-20003", "published": old, "lastModified": old,
               "descriptions": [{"lang": "en", "value": "Local issue.\x1b]0;PWNED\x07\x1b[2J\x1b[31mfake\u009b31m text"}],
               "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1",
                   "baseScore": 7.8, "baseSeverity": "HIGH",
                   "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}]},
               "weaknesses": [], "references": [],
               "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                   {"vulnerable": True, "criteria": f"cpe:2.3:o:{'v' * 63}:{'p' * 94 + str(n)}:*:*:*:*:*:*:*:*"}
                   for n in range(6)]}]}]}
    v4 = {"id": "CVE-2025-20004", "published": old, "lastModified": old,
          "sourceIdentifier": "psirt@example.com", "vulnStatus": "Analyzed",
          "cveTags": [{"sourceIdentifier": "cve@mitre.org", "tags": ["disputed"]}],
          "cisaExploitAdd": "2025-02-10", "cisaActionDue": "2025-03-03",
          "cisaRequiredAction": "Apply mitigations per vendor instructions.",
          "cisaVulnerabilityName": "Example Router Heap Overflow",
          "evaluatorComment": "Only affects builds with the debug interface enabled.",
          "descriptions": [{"lang": "en", "value": "A heap-based buffer overflow in the web daemon allows remote code execution."}],
          "metrics": {
              "cvssMetricV40": [{"source": "psirt@example.com", "type": "Secondary", "cvssData": {
                  "version": "4.0", "baseScore": 9.3, "baseSeverity": "CRITICAL",
                  "vectorString": "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:L/SI:N/SA:N/E:A/S:X/AU:Y/R:X/V:X/RE:X/U:X"}}],
              "cvssMetricV31": [
                  {"source": "psirt@example.com", "type": "Secondary", "exploitabilityScore": 3.9, "impactScore": 5.9,
                   "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
                  {"source": "nvd@nist.gov", "type": "Primary", "exploitabilityScore": 2.2, "impactScore": 5.9,
                   "cvssData": {"version": "3.1", "baseScore": 8.1, "baseSeverity": "HIGH",
                                "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
              "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "HIGH",
                                "exploitabilityScore": 10.0, "impactScore": 6.4,
                                "cvssData": {"version": "2.0", "baseScore": 7.5,
                                             "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}]},
          "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary",
                          "description": [{"lang": "en", "value": "CWE-122"}, {"lang": "en", "value": "NVD-CWE-noinfo"}]}],
          "references": [
              {"url": "https://example.com/poc", "tags": ["Exploit", "Third Party Advisory"]},
              {"url": "https://example.com/patch", "tags": ["Patch", "Vendor Advisory"]},
              {"url": "https://example.com/blog"}],
          "configurations": [{"operator": "AND", "nodes": [
              {"operator": "OR", "cpeMatch": [{"vulnerable": True,
                  "criteria": "cpe:2.3:o:examplecorp:router_firmware:1.2:sp1:*:*:*:*:*:*"}]},
              {"operator": "OR", "cpeMatch": [{"vulnerable": False,
                  "criteria": "cpe:2.3:h:examplecorp:rt-100:-:*:*:*:*:*:*:*"}]}]}]}
    v2only = {"id": "CVE-2010-0001", "published": old, "lastModified": old, "vulnStatus": "Modified",
              "descriptions": [{"lang": "en", "value": "Old local bug."}],
              "metrics": {"cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "MEDIUM",
                                            "cvssData": {"version": "2.0", "baseScore": 4.6,
                                                         "vectorString": "AV:L/AC:M/Au:S/C:C/I:N/A:N"}}]},
              "weaknesses": [], "references": []}
    return [win, desc, long_os, v4, v2only]

DB = sorted([make(i) for i in range(400)] + special(), key=lambda c: c["published"])  # oldest first, like NVD
WINDOW_REQUESTS = 0  # after the first date-window request, a "new" CVE gets published

def publish_new():
    c = make(0)
    c["id"] = "CVE-2026-99999"
    c["published"] = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.000")
    c["descriptions"][0]["value"] = "Freshly published remote code execution in mock router firmware."
    DB.append(c)

def parse_t(s):
    return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def epss(self):
        if os.environ.get("MOCK_EPSS_FAIL"):
            self.send_response(500); self.end_headers(); return
        ids = parse_qs(urlparse(self.path).query).get("cve", [""])[0].split(",")
        table = {
            "CVE-2025-20004": {"epss": "0.944310000", "percentile": "0.999870000", "date": "2026-11-28"},
            "CVE-2026-10000": {"epss": 0.00043, "percentile": 0.1, "date": "2026-11-28"},   # numbers
            "CVE-2026-10001": {"epss": "abc", "percentile": "0.5", "date": "2026-11-28"},    # malformed
            "CVE-2026-10002": {"epss": "1.5", "percentile": "0.5", "date": "2026-11-28"},    # out of range
            "CVE-2026-10003": {"epss": "0.5", "percentile": "0.9", "date": "28/11/2026"},    # bad date
        }
        data = [dict(cve=i, **table[i]) for i in ids if i in table]
        data.append({"cve": "CVE-1999-9999", "epss": "0.99", "percentile": "0.99", "date": "2026-11-28"})  # not requested
        body = json.dumps({"status": "OK", "status-code": 200, "version": "1.0", "access": "public",
                           "total": len(data), "offset": 0, "limit": 100, "data": data}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        if urlparse(self.path).path.startswith("/epss"):
            return self.epss()
        if self.headers.get("apiKey") == "bad-key-0000":
            self.send_response(404); self.end_headers(); return
        q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
        rows = DB
        if "cveId" in q:
            rows = [c for c in rows if c["id"] == q["cveId"]]
        if "keywordSearch" in q:
            words = q["keywordSearch"].lower().split()
            rows = [c for c in rows if all(w in c["descriptions"][0]["value"].lower() for w in words)]
        if "cvssV3Severity" in q:
            rows = [c for c in rows if c["metrics"].get("cvssMetricV31", [{}])[0]
                    .get("cvssData", {}).get("baseSeverity") == q["cvssV3Severity"]]
        global WINDOW_REQUESTS
        if "pubStartDate" in q:
            WINDOW_REQUESTS += 1
            if WINDOW_REQUESTS == 2 and os.environ.get("MOCK_PUBLISH_NEW"):
                publish_new()
            s, e = parse_t(q["pubStartDate"]), parse_t(q["pubEndDate"])
            if (e - s).days > 120:
                self.send_response(404); self.end_headers(); return
            rows = [c for c in rows if s <= parse_t(c["published"]) <= e]
        start = int(q.get("startIndex", 0)); per = min(int(q.get("resultsPerPage", 2000)), 2000)
        page = rows[start:start + per]
        body = json.dumps({"resultsPerPage": len(page), "startIndex": start,
                           "totalResults": len(rows), "format": "NVD_CVE", "version": "2.0",
                           "vulnerabilities": [{"cve": c} for c in page]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
