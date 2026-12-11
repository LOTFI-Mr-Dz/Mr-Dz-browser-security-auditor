# language: Python 3.12, file: src/browser_audit.py, target: Windows/macOS/Linux
"""Mr. Dz Browser Security Auditor.

Metadata-only inspection for Chrome, Microsoft Edge, and Firefox.
Never reads usernames, passwords, encrypted credential blobs, cookies, or tokens.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import shutil
import sqlite3
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

APP_NAME = "Mr. Dz Browser Security Auditor"
BROWSERS = ("Chrome", "Microsoft Edge", "Firefox")


def _home() -> Path:
    return Path.home()


def browser_roots() -> dict[str, list[Path]]:
    """Return likely browser profile roots for the current OS."""
    system = platform.system()
    home = _home()
    roots: dict[str, list[Path]] = {"Chrome": [], "Microsoft Edge": [], "Firefox": []}

    if system == "Windows":
        appdata = Path(os.environ.get("APPDATA", home / "AppData/Roaming"))
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local"))
        roots["Chrome"] = [local / "Google/Chrome/User Data"]
        roots["Microsoft Edge"] = [local / "Microsoft/Edge/User Data"]
        roots["Firefox"] = [appdata / "Mozilla/Firefox/Profiles"]
    elif system == "Darwin":
        support = home / "Library/Application Support"
        roots["Chrome"] = [support / "Google/Chrome"]
        roots["Microsoft Edge"] = [support / "Microsoft Edge"]
        roots["Firefox"] = [home / "Library/Application Support/Firefox/Profiles"]
    else:
        config = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
        roots["Chrome"] = [config / "google-chrome", config / "chromium"]
        roots["Microsoft Edge"] = [config / "microsoft-edge"]
        roots["Firefox"] = [home / ".mozilla/firefox"]
    return roots


def discover_profiles(browser: str, roots: list[Path]) -> list[Path]:
    profiles: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        if browser == "Firefox":
            profiles.extend(
                p for p in root.iterdir()
                if p.is_dir() and (p / "logins.json").is_file()
            )
        else:
            profiles.extend(
                p for p in root.iterdir()
                if p.is_dir()
                and (p.name == "Default" or p.name.startswith("Profile "))
                and (p / "Login Data").is_file()
            )
    # Stable de-duplication when multiple root aliases resolve to the same path.
    unique: dict[str, Path] = {str(p.resolve()): p for p in profiles}
    return sorted(unique.values(), key=lambda p: str(p).casefold())


def _host(value: str) -> str:
    return (urlparse(value).hostname or "(unparseable origin)").lower()


def inspect_chromium_profile(profile: Path) -> dict:
    """Count website origins in Chromium Login Data without selecting secret columns."""
    database = profile / "Login Data"
    with tempfile.TemporaryDirectory(prefix="mr_dz_audit_") as tmp:
        snapshot = Path(tmp) / "Login Data"
        shutil.copy2(database, snapshot)
        connection = sqlite3.connect(
            f"file:{snapshot.as_posix()}?mode=ro", uri=True
        )
        try:
            columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(logins)"
                ).fetchall()
            }
            if "origin_url" not in columns:
                return _empty_result(profile, "Login Data found; origin_url unavailable")
            origins = connection.execute(
                "SELECT origin_url FROM logins WHERE origin_url IS NOT NULL"
            ).fetchall()
        finally:
            connection.close()

    counts = Counter(_host(row[0]) for row in origins)
    return _result(profile, len(origins), counts)


def inspect_firefox_profile(profile: Path) -> dict:
    """Read Firefox login metadata hostnames only; never access encrypted secrets."""
    data = json.loads((profile / "logins.json").read_text(encoding="utf-8"))
    logins = data.get("logins", [])
    counts: Counter[str] = Counter()
    for entry in logins:
        hostname = entry.get("hostname", "")
        if hostname:
            counts[_host(hostname)] += 1
    return _result(profile, len(logins), counts)


def _empty_result(profile: Path, status: str) -> dict:
    return {
        "profile": profile.name, "profile_path": str(profile),
        "status": status, "saved_login_records": None,
        "distinct_site_count": None, "sites": [],
    }


def _result(profile: Path, total: int, counts: Counter[str]) -> dict:
    return {
        "profile": profile.name, "profile_path": str(profile),
        "status": "Metadata inspected; credential secrets not accessed",
        "saved_login_records": total,
        "distinct_site_count": len(counts),
        "sites": [
            {"site": site, "saved_login_records": count}
            for site, count in sorted(counts.items())
        ],
    }


def run_audit() -> dict:
    roots = browser_roots()
    results = []
    browser_summary = []
    for browser in BROWSERS:
        profiles = discover_profiles(browser, roots[browser])
        inspected = 0
        for profile in profiles:
            try:
                result = (
                    inspect_firefox_profile(profile)
                    if browser == "Firefox"
                    else inspect_chromium_profile(profile)
                )
            except (OSError, sqlite3.Error, json.JSONDecodeError, ValueError) as error:
                result = _empty_result(
                    profile, f"Inspection failed: {type(error).__name__}"
                )
            result["browser"] = browser
            results.append(result)
            inspected += 1
        browser_summary.append({
            "browser": browser,
            "profile_roots": [str(p) for p in roots[browser]],
            "profiles_found": inspected,
            "saved_login_records_total": sum(
                p["saved_login_records"] or 0 for p in results
                if p["browser"] == browser
            ),
        })

    return {
        "application": APP_NAME,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "operating_system": platform.platform(),
        "scope": (
            "Metadata-only audit. No usernames, passwords, encrypted credential "
            "blobs, cookies, or authentication tokens were read or exported."
        ),
        "browsers": browser_summary,
        "profiles": results,
    }


def write_reports(report: dict, output: Path) -> list[Path]:
    output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = output / f"mr_dz_browser_audit_{stamp}.json"
    csv_path = output / f"mr_dz_browser_audit_{stamp}.csv"
    txt_path = output / f"mr_dz_browser_audit_{stamp}.txt"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.writer(stream)
        writer.writerow(["browser", "profile", "site", "saved_login_records"])
        for profile in report["profiles"]:
            for site in profile["sites"]:
                writer.writerow([
                    profile["browser"], profile["profile"],
                    site["site"], site["saved_login_records"]
                ])

    lines = [
        APP_NAME.upper(),
        f"Generated UTC: {report['generated_at_utc']}",
        f"Operating system: {report['operating_system']}",
        "",
        report["scope"],
        "",
        "BROWSER SUMMARY",
    ]
    for item in report["browsers"]:
        lines.append(
            f"{item['browser']}: {item['profiles_found']} profile(s), "
            f"{item['saved_login_records_total']} saved-login record(s)"
        )
    lines.append("")
    for profile in report["profiles"]:
        lines.extend([
            f"{profile['browser']} / {profile['profile']}",
            f"Status: {profile['status']}",
            f"Saved-login records: {profile['saved_login_records']}",
        ])
        for site in profile["sites"]:
            lines.append(f"  {site['site']}: {site['saved_login_records']}")
        lines.append("")
    txt_path.write_text("\n".join(lines), encoding="utf-8")
    return [json_path, csv_path, txt_path]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME}: local metadata-only browser audit"
    )
    parser.add_argument(
        "--output", type=Path, default=Path("reports"),
        help="Report directory (default: ./reports)"
    )
    args = parser.parse_args()
    report = run_audit()
    for path in write_reports(report, args.output):
        print(f"Created: {path}")
    for item in report["browsers"]:
        print(
            f"{item['browser']}: {item['profiles_found']} profile(s), "
            f"{item['saved_login_records_total']} record(s)"
        )
    print("Credential values were not accessed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
