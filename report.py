import json
import os
import re
from datetime import datetime

from scanner import scan_permissions, PERMISSIONS_RISK
from js_analyzer import analyze_js, SUSPICIOUS_PATTERNS
from network_checker import extract_urls, flag_suspicious

def generate_report(extension_path):
    print("=" * 60)
    print("  BROWSER EXTENSION SECURITY AUDIT REPORT")
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    manifest_path = os.path.join(extension_path, "manifest.json")
    if not os.path.exists(manifest_path):
        print("[!] No manifest.json found - cannot audit this extension")
        return
    
    print("\n[1] PERMISSION ANALYSIS")
    print("-" * 40)
    scan_permissions(manifest_path)

    print("\n[2] JAVASCRIPT ANALYSIS")
    print("-" * 40)
    findings = analyze_js(extension_path)
    if not findings:
        print("[+] No suspicious patterns found")
    else:

        for f in findings:
            print(f" Risk:     {f['risk'].upper()}")
            print(f" Pattern:  {f['description']}")
            print(f" File:     {f['file']}")
            print(f" Count:    {f['count']}")
            print()

    print("\n[3] NETWORK DESTINATION ANALYSIS")
    print("-" * 40)
    urls = extract_urls(extension_path)
    flagged = flag_suspicious(urls)
    print(f"[+] Total URLs found: {len(urls)}")
    if not flagged:
        print("[+] No suspicious urls found")
    else:
        print(f"[!] Suspicious URLs: {len(flagged)}")
        for entry in flagged:
            print(f" URL:     {entry['url']}")
            print(f" File:    {entry['file']}")
            print(f" Reasons: {', '.join(entry['reasons'])}")
            print()

    print("\n[4] OVERALL RISK ASSESSMENT")
    print("-" * 40)

    high_js = [f for f in findings if f["risk"] == "high"]
    medium_js = [f for f in findings if f["risk"] == "medium"]

    with open(manifest_path, "r") as f:
        manifest = json.load(f)
    permissions = manifest.get("permissions", []) + manifest.get("host_permissions", [])
    high_perms = [p for p in permissions if p in PERMISSIONS_RISK["high"]]

    if high_perms and high_js and flagged:
        overall = "CRITICAL"
    elif high_perms and high_js or flagged:
        overall = "HIGH"
    elif medium_js:
        overall = "MEDIUM"
    else:
        overall = "LOW"

    print(f" High risk permissions: {len(high_perms)}")
    print(f" High risk JS patterns: {len(high_js)}")
    print(f" Suspicious URLs:       {len(flagged)}")
    print(f"\n OVERALL RISK: {overall}")
    print(f"\n" + "=" * 60)

generate_report("test_extension")