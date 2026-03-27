import os 
import re

SUSPICIOUS_TLDS = [".ru", ".cn", ".tk", ".ml", ".ga", ".cf", ".gq"]
SUSPICIOUS_KEYWORDS = ["collect", "steal", "exfil", "track", "log", "grab"]

def extract_urls(folder_path):
    urls_found = []

    for root, dirs, files in os.walk(folder_path):
        for filename in files:
            if filename.endswith(".js") or filename.endswith(".html"):
                filepath = os.path.join(root, filename)

                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                
                urls = re.findall(r'https?://[^\s\'"<>]+', content)
                for url in urls:
                    urls_found.append({
                        "file": filepath,
                        "url": url
                    })
                
    return urls_found

def flag_suspicious(urls):
    flagged = []
    for entry in urls:
        url = entry["url"]
        reasons = []

        for tld in SUSPICIOUS_TLDS:
            if tld in url:
                reasons.append(f"suspicious TLD: {tld}")
        
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in url.lower():
                reasons.append(f"suspicious keyword: {keyword}")

        if reasons:
            flagged.append({
                "file": entry["file"],
                "url": url,
                "reasons": reasons
            })
    
    return flagged

if __name__ == "__main__":
    folder_path = "test_extension"
    urls = extract_urls(folder_path)
    flagged = flag_suspicious(urls)
    print(f"[+] Total URLs found: {len(urls)}")
    for entry in urls:
        print(f"  {entry['url']}  ({entry['file']})")
    print(f"\n[!] Suspicious URLs: {len(flagged)}")
    for entry in flagged:
        print(f"\n URL:   {entry['url']}")
        print(f" File:    {entry['file']}")
        print(f" Reasons: {', '.join(entry['reasons'])}")