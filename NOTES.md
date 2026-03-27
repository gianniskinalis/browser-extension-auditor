Project: Browser Extension Security Auditor

Goal: Build a defensive tool that analyzes browser extension files and flags suspicious behavior before any installation.

Phase 1 - Permission scanner
- Created test_extension/manifest.json with a realistic mix of permissions for testing
- Wrote scanner.py: reads manifest.json, categorizes permissions into high/medium/low risk and outputs an overall risk level
- Successfully detected dangerous permission combination: cookies + webRequest + <all_urls>, the classic data exfiltration setup
- Risk scoring logic: any high risk permission present -> HIGH, medium only -> MEDIUM, otherwise LOW

Phase 2 - JavaScript analyzer
- Wrote js_analyzer.py: walks all .js files in an extension folder and scans for suspicious patterns using regex
- Patterns categorized into high risk (eval,cookie theft,base64),medium risk (fetch,localStorage) and low risk (Chrome API usage)
- Successfully detected 5 suspicious patterns in test background.js including the classic cookie theft and exfiltration chain: document.cookie -> btoa() -> fetch()

Phase 3 - Network destination checker
- Wrote network_checker.py: extracts all URLs from .js and .html files using regex
- Flags suspicious URLs based on known malicious TLDs (.ru, .cn, .tk etc) and suspicious keywords (collect, steal, exfil, track etc)
- Succeffully flagged https://suspicious-domain.ru/collect with two reasons:
suspicious TLD and suspicious keyword

Phase 4 - Report generator
- Wrote report.py: ties all three analyzers together into a single unified audit report
- Report covers four sections: permission analysis, JavaScript analysis, network destination analysis and overall risk assessment
- Risk scoring: CRITICAL when all three analyzers flag findings, HIGH when one or two do, MEDIUM for medium risk JS only, LOW when clean
- Successfully generated a CRITICAL risk report on the test extension - correct result given the dangerous permission combination, malicious JS patterns and suspicious exfiltration URL
- Update scanner.py, js_analyzer.py and network_checker.py to use if__name__ == "__main__" so they can be imported cleanly by report.py