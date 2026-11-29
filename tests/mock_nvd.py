#!/usr/bin/env python3
"""Minimal mock of the NVD CVE API 2.0 for offline testing.

Usage: python3 mock_nvd.py <port>
Requests with header "apiKey: bad-key-0000" get HTTP 404 (like NVD for invalid keys).
"""
import json, sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
SEV = [(9.8, "CRITICAL"), (7.5, "HIGH"), (5.3, "MEDIUM"), (3.1, "LOW")]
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
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
    }
    if i % 11 != 10:  # some CVEs are not yet scored
        cve["metrics"]["cvssMetricV31"] = [{"type": "Primary", "cvssData": {
            "version": "3.1", "baseScore": score, "baseSeverity": sev,
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]
    return cve

DB = sorted((make(i) for i in range(400)), key=lambda c: c["published"])  # oldest first, like NVD

def parse_t(s):
    return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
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
        if "pubStartDate" in q:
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
