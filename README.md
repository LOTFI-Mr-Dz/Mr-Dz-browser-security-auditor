# Mr. Dz Browser Security Auditor

**A local, metadata-only browser security auditor for Google Chrome, Microsoft Edge, and Mozilla Firefox.**

Copyright (c) 2026 Mr. Dz. All rights reserved.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Browsers](https://img.shields.io/badge/Browsers-Chrome%20%7C%20Edge%20%7C%20Firefox-informational)
![License](https://img.shields.io/badge/License-Proprietary-red)

## Features

- Detects common browser profile directories on Windows, macOS, and Linux.
- Discovers Chrome, Edge, and Firefox profiles.
- Counts saved-login records and groups them by website hostname.
- Generates timestamped JSON, CSV, and TXT reports.
- Runs locally with no API key, external service, or network connection.
- Includes unit tests and a command-line interface.

## Data handling and boundaries

This tool inspects **metadata only**. It does not read, decrypt, print, export,
or transmit usernames, passwords, encrypted credential blobs, cookies, or
authentication tokens. It does not collect browser history.

A site-level inventory can still contain sensitive browsing information.
Protect generated reports and share them only with authorized people.

## Supported browsers

| Browser | Windows | macOS | Linux |
|---|---:|---:|---:|
| Google Chrome | Yes | Yes | Yes |
| Microsoft Edge | Yes | Yes | Yes |
| Mozilla Firefox | Yes | Yes | Yes |

Browser profile locations vary by installation and operating-system configuration.
Portable installs and custom profile paths may not be detected automatically.

## Requirements

- Python 3.10 or newer
- No third-party Python dependencies

## Quick start

### Windows PowerShell

```powershell
git clone https://github.com/YOUR-USERNAME/mr-dz-browser-security-auditor.git
cd mr-dz-browser-security-auditor
py -3.12 src/browser_audit.py
```

### macOS / Linux

```bash
git clone https://github.com/YOUR-USERNAME/mr-dz-browser-security-auditor.git
cd mr-dz-browser-security-auditor
python3 src/browser_audit.py
```

Reports are written to `./reports/`. Choose another output directory with:

```bash
python src/browser_audit.py --output ./my-reports
```

## Example output

```text
MR. DZ BROWSER SECURITY AUDITOR
Generated UTC: 2026-12-11T...
Chrome: 2 profile(s), 18 record(s)
Microsoft Edge: 1 profile(s), 4 record(s)
Firefox: 1 profile(s), 7 record(s)
Credential values were not accessed.
```

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Project layout

```text
mr-dz-browser-security-auditor/
├── .github/workflows/tests.yml
├── src/
│   ├── __init__.py
│   └── browser_audit.py
├── tests/
│   └── test_browser_audit.py
├── .env.example
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── pyproject.toml
├── README.md
└── SECURITY.md
```

## Publish on GitHub

1. Create or sign in to your GitHub account.
2. Select **New repository**.
3. Set the repository name to `mr-dz-browser-security-auditor`.
4. Choose **Private** if you want access restricted by default. Choose **Public**
   if you want people to view the project.
5. Do not initialize the repository with a README, license, or `.gitignore`;
   this project already includes them.
6. On your computer, open a terminal in the project folder and run:

   ```bash
   git init
   git add .
   git commit -m "Initial release: Mr. Dz Browser Security Auditor"
   git branch -M main
   git remote add origin https://github.com/YOUR-USERNAME/mr-dz-browser-security-auditor.git
   git push -u origin main
   ```

7. Replace `YOUR-USERNAME` with your GitHub username. GitHub may ask you to
   authenticate through a browser or personal access token.
8. Open the repository page and verify that the files and proprietary LICENSE
   are visible.

## Keeping your rights

- The included `LICENSE` states **All rights reserved** and grants no general
  reuse, modification, redistribution, or commercial license.
- GitHub hosting does not by itself transfer your copyright to GitHub or to
  repository viewers.
- A public repository can still be viewed and technically copied; the notice
  does not prevent someone from taking a copy. Use a **Private** repository
  when you want access control.
- Keep dated source archives and development records. Consider registering
  the copyright where available in your jurisdiction.
- Do not add an MIT, Apache, GPL, or other open-source license unless you
  intentionally want to grant those permissions.
- This project notice is a practical rights statement, not a substitute for
  jurisdiction-specific legal advice.

## Ownership and contact

Project owner: **Mr. Dz**

For permission requests, use the contact method listed on the repository
owner's GitHub profile.
