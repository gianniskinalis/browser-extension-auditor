import os
import re

SUSPICIOUS_PATTERNS = {
    "high": [
        (r"eval\s*\(", "eval() usage - executes arbitrary code"),
        (r"document\.cookie", "cookie access - can steal session data"),
        (r"atob\s*\(", "base64 decoding - possible hidden payload"),
        (r"btoa\s*\(", "base64 encoding - possible data exfiltration"),
    ],
    "medium": [
        (r"XMLHttpRequest", "XHR request - possible data exfiltration"),
        (r"fetch\s*\(", "fetch() call - possible data exfiltration"),
        (r"localStorage", "localStorage access - reading stored data"),
        (r"sessionStorage", "sessionStorage access - reading session data"),
        (r"window\.location", "location access - possible redirect"),
    ],
    "low": [
        (r"chrome\.tabs", "tabs API usage"),
        (r"chrome\.cookies", "cookies API usage"),
        (r"chrome\.history", "history API usage"),
    ]
}


def analyze_js(folder_path):
    findings = []

    for root, dirs, files in os.walk(folder_path):
        for filename in files:
            if filename.endswith(".js"):
                filepath = os.path.join(root, filename)

                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                for risk_level, patterns in SUSPICIOUS_PATTERNS.items():
                    for pattern, description in patterns:
                        matches = re.findall(pattern, content)
                        if matches:
                            findings.append({
                                "file": filepath,
                                "risk": risk_level,
                                "pattern": pattern,
                                "description": description,
                                "count": len(matches)
                            })
    return findings


if __name__ == "__main__":
    folder_path = "test_extension"
    findings = analyze_js(folder_path)
    if not findings:
        print("[+] No suspicious patterns found")
    else:
        print(f"[!] Found {len(findings)} suspicious pattern(s)\n")
        for f in findings:
            print(f" File:         {f['file']}")
            print(f" Risk:         {f['risk'].upper()}")
            print(f" Pattern:      {f['description']}")
            print(f" Occurrences:  {f['count']}")
            print()
