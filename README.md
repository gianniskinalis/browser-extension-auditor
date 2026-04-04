# Browser Extension Security Auditor

A defensive security tool that analyzes browser extensions for 
suspicious behavior — dangerous permission combinations, malicious 
JavaScript patterns, and data exfiltration indicators — and generates 
a risk report to help users and organizations evaluate extensions 
before installing them.

## What it does
- Scans manifest.json for dangerous permission combinations
- Analyzes JavaScript files for malicious patterns (eval, cookie theft, base64 encoding)
- Extracts and flags suspicious external URLs and domains
- Generates a unified CRITICAL/HIGH/MEDIUM/LOW risk report

## Pipeline
scanner.py + js_analyzer.py + network_checker.py → report.py

## Tools & libraries
- Python 3
- re, json, os (all built-in)

## Usage
python3 report.py

## Docker

You can run this tool inside a Docker container without installing any dependencies locally.

**Build the image:**
```bash
docker build -t browser-extension-auditor .
```

**Run the container:**
```bash
docker run browser-extension-auditor
```

## Disclaimer
This tool is built for defensive security research purposes only.

## Author 
**Giannis Kinalis**
*Cybersecurity Enthusiast*

- **GitHub:** [gianniskinalis](https://github.com/gianniskinalis)
- **LinkedIn:** [Ioannis Kinalis](https://linkedin.com/in/ioannis-kinalis)
