# WPSleuth

WPSleuth is an **offline WordPress recon analyzer**.

It does **not** connect to targets and it does **not** perform network scanning.
Instead, it parses **locally saved artifacts** (HTML/JSON) and prints a terminal report.

## Features

- Extract usernames from a saved `wp-json/wp/v2/users` JSON response
- Extract WordPress version from a saved homepage HTML generator meta tag
- Report exposure findings from a saved status list (ex: `/readme.html`, `/wp-config.php.bak`)

## Install

```bash
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows (PowerShell)
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

## Run

You provide:

- A saved homepage HTML file (example: `homepage.html`)
- A saved REST users JSON file (example: `users.json`)
- Optional: a saved checks JSON file (example: `checks.json`)

```bash
python wpsleuth.py -u https://example.com --homepage homepage.html --users-json users.json --checks-json checks.json
```

### `checks.json` formats supported

Dictionary form:

```json
{
  "/readme.html": 200,
  "/wp-config.php.bak": 404
}
```

List form:

```json
[
  {"path": "/readme.html", "status": 200},
  {"path": "/wp-config.php.bak", "status": 404}
]
```

## Legal disclaimer

This project is provided for **authorized security auditing and defensive assessment only**.

You are responsible for ensuring you have **explicit permission** to test any systems or data involved. The author(s) and contributors assume **no liability** for misuse or damage.
