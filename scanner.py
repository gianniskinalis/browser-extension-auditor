import json
import os

PERMISSIONS_RISK = {
    "high": [
        "<all_urls>",
        "cookies",
        "webRequest",
        "webRequestBlocking",
        "nativeMessaging",
        "debugger",
        "proxy"
    ],
    "medium": [
        "tabs",
        "history",
        "bookmarks",
        "downloads",
        "clipboardRead",
        "geolocation",
        "management"
    ],
    "low": [
        "storage",
        "notifications",
        "contextMenus",
        "alarms",
        "idle"
    ]
}

def scan_permissions(manifest_path):
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    name = manifest.get("name", "Uknown")
    version = manifest.get("version", "Uknown")
    description = manifest.get("description", "No description")

    permissions = manifest.get("permissions", [])
    host_permissions = manifest.get("host_permissions", [])
    all_permissions = permissions + host_permissions

    high = [p for p in all_permissions if p in PERMISSIONS_RISK["high"]]
    medium = [p for p in all_permissions if p in PERMISSIONS_RISK["medium"]]
    low = [p for p in all_permissions if p in PERMISSIONS_RISK["low"]]
    uknown = [p for p in all_permissions if not any(
        p in PERMISSIONS_RISK[r] for r in PERMISSIONS_RISK
    )]

    if high:
        risk = "HIGH"
    elif medium:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    print(f"Extension:  {name}")
    print(f"Version:  {version}")
    print(f"Description:  {description}")
    print(f"\nPermissions found: {len(all_permissions)}")
    print(f"  High risk:  {high if high else 'None'}")
    print(f"  Medium risk:  {medium if medium else 'None'}")
    print(f"  Low risk:  {low if low else 'None'}")
    print(f"  Uknown:  {uknown if uknown else 'None'}")
    print(f"\nRisk level: {risk}")

if __name__ == "__main__":
    manifest_path = "test_extension/manifest.json"
    scan_permissions(manifest_path)