"""Frontend source code and HTTP security header static auditor."""

import re
import sys
from urllib.parse import urljoin
import httpx

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
}

SEC_HEADERS = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "strict-transport-security",
    "access-control-allow-origin",
]

SECRET_PATTERNS = [
    ("API_KEY", r'(?i)(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*["\']([A-Za-z0-9_\-]{12,})["\']'),
    ("AWS_KEY", r"AKIA[0-9A-Z]{16}"),
    ("JWT", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("TG_BOT", r"\d{8,10}:[A-Za-z0-9_-]{35}"),
    ("SOURCEMAP", r"//# sourceMappingURL=([^\s]+)"),
]

SINK_AND_PIVOT_PATTERNS = [
    ("DOM_SINK", r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|eval\(|document\.write\()"),
    ("WEB3_SIGN", r"(?:eth_sign|personal_sign|eth_signTypedData|setApprovalForAll|increaseAllowance|permit\()"),
    ("EVM_ADDR", r"0x[a-fA-F0-9]{40}"),
    ("TIMER_LOOP", r"setInterval\s*\("),
    ("HARDCODED_URL", r"https?://[a-zA-Z0-9\.\-_]+(?::\d+)?(?:/[a-zA-Z0-9\.\-_/%]*)?"),
]

NOISE_DOMAINS = ("w3.org", "schema.org", "nextjs.org", "reactjs.org", "mozilla.org", "google.com/chrome")


def scan_text(text: str) -> list[tuple[str, list[str]]]:
    """Scan HTML or JS text for secrets, sinks, Web3 calls, and URLs."""
    findings: list[tuple[str, list[str]]] = []
    for name, pat in SECRET_PATTERNS + SINK_AND_PIVOT_PATTERNS:
        matches = re.findall(pat, text)
        if not matches:
            continue
        unique = sorted(set(matches))
        if name == "HARDCODED_URL":
            unique = [u for u in unique if not any(n in u for n in NOISE_DOMAINS)][:25]
        else:
            unique = unique[:15]
        if unique:
            findings.append((name, unique))
    return findings


def audit_target(target: str, max_scripts: int = 30) -> None:
    """Fetch target URL and its external scripts, printing audit findings."""
    with httpx.Client(verify=False, headers=HEADERS, timeout=20.0, follow_redirects=True) as client:
        resp = client.get(target)
        print(f"=== Target: {resp.url} (HTTP {resp.status_code}) ===")
        print("Security Headers:")
        for h in SEC_HEADERS:
            print(f"  {h}: {resp.headers.get(h, 'MISSING')}")

        html_findings = scan_text(resp.text)
        if html_findings:
            print("HTML Findings:")
            for k, v in html_findings:
                print(f"  {k}: {v}")

        scripts = re.findall(r'<script[^>]*src=["\']([^"\']+)["\']', resp.text)
        print(f"External scripts found: {len(scripts)}")
        for s in scripts[:max_scripts]:
            abs_url = urljoin(str(resp.url), s)
            try:
                sr = client.get(abs_url)
                if sr.status_code != 200:
                    print(f"  [{s}] HTTP {sr.status_code}")
                    continue
                sf = scan_text(sr.text)
                if sf:
                    print(f"  [{s}] Findings:")
                    for k, v in sf:
                        print(f"    {k}: {v}")
            except Exception as exc:
                print(f"  [{s}] Error: {exc}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python audit_frontend.py <url> [url2 ...]")
        sys.exit(1)
    for url in sys.argv[1:]:
        audit_target(url)
