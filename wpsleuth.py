import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rich.console import Console
from rich.panel import Panel
from rich.table import Table


DEFAULT_USER_AGENT = "WPSleuth/1.0 (+offline-analyzer)"


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _read_json(path: Path) -> Any:
    return json.loads(_read_text(path))


def _extract_wp_version_from_html(html: str) -> Optional[str]:
    # Matches typical generator tag:
    # <meta name="generator" content="WordPress 6.5.2" />
    # Allow minor variations in spacing/quotes/self-closing.
    m = re.search(
        r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']WordPress\s*([0-9]+(?:\.[0-9]+){0,4})[^\"']*[\"'][^>]*>",
        html,
        flags=re.IGNORECASE,
    )
    if not m:
        return None
    return m.group(1)


def _extract_users_from_wp_users_json(data: Any) -> List[Dict[str, Any]]:
    # Expected (common): list[ { id, name, slug, ... }, ... ]
    if isinstance(data, list):
        users = data
    elif isinstance(data, dict) and isinstance(data.get("users"), list):
        users = data["users"]
    elif isinstance(data, dict) and isinstance(data.get("data"), list):
        users = data["data"]
    else:
        return []

    out: List[Dict[str, Any]] = []
    for u in users:
        if not isinstance(u, dict):
            continue
        out.append(
            {
                "id": u.get("id"),
                "slug": u.get("slug"),
                "name": u.get("name"),
            }
        )
    return out


def _parse_checks(checks_data: Any) -> List[Tuple[str, Optional[int]]]:
    # Supported shapes:
    # 1) [{"path": "/readme.html", "status": 200}, ...]
    # 2) {"/readme.html": 200, "/wp-config.php.bak": 404}
    checks: List[Tuple[str, Optional[int]]] = []

    if isinstance(checks_data, list):
        for item in checks_data:
            if not isinstance(item, dict):
                continue
            path = item.get("path") or item.get("url")
            status = item.get("status")
            if isinstance(path, str):
                checks.append((path, int(status) if isinstance(status, int) else None))
        return checks

    if isinstance(checks_data, dict):
        for k, v in checks_data.items():
            if isinstance(k, str):
                checks.append((k, int(v) if isinstance(v, int) else None))
        return checks

    return checks


def _build_users_table(users: List[Dict[str, Any]]) -> Table:
    table = Table(title="User Enumeration (offline)")
    table.add_column("ID", style="green", no_wrap=True)
    table.add_column("Slug", style="green")
    table.add_column("Name", style="green")

    if not users:
        table.add_row("-", "-", "No users found in provided JSON")
        return table

    for u in users:
        table.add_row(
            str(u.get("id") if u.get("id") is not None else "-"),
            str(u.get("slug") if u.get("slug") else "-"),
            str(u.get("name") if u.get("name") else "-"),
        )

    return table


def _build_version_table(version: Optional[str]) -> Table:
    table = Table(title="WordPress Version (offline)")
    table.add_column("Signal", style="green")
    table.add_column("Value")

    if version:
        table.add_row("Generator meta", f"[green]WordPress {version}[/green]")
    else:
        table.add_row("Generator meta", "[red]Not found in provided HTML[/red]")

    return table


def _build_exposure_table(checks: List[Tuple[str, Optional[int]]]) -> Table:
    table = Table(title="Exposure Checks (offline)")
    table.add_column("Path", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)

    if not checks:
        table.add_row("/wp-config.php.bak", "-", "[red]UNKNOWN (no checks file provided)[/red]")
        table.add_row("/readme.html", "-", "[red]UNKNOWN (no checks file provided)[/red]")
        return table

    for path, status in checks:
        if status == 200:
            verdict = "[red]EXPOSED[/red]"
        elif status is None:
            verdict = "[red]UNKNOWN[/red]"
        else:
            verdict = "[green]Not exposed[/green]"

        table.add_row(path, str(status) if status is not None else "-", verdict)

    return table


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="wpsleuth",
        description="WPSleuth (offline): analyze saved WordPress artifacts for usernames/version/exposures.",
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL (label only; no requests are made)")
    parser.add_argument(
        "--homepage",
        dest="homepage_html",
        help="Path to a saved homepage HTML file (used to extract WordPress generator version)",
    )
    parser.add_argument(
        "--users-json",
        dest="users_json",
        help="Path to a saved /wp-json/wp/v2/users JSON response file (used to list usernames)",
    )
    parser.add_argument(
        "--checks-json",
        dest="checks_json",
        help="Path to a JSON file containing saved status codes for paths like /readme.html (offline mode)",
    )

    args = parser.parse_args()

    console = Console()

    inputs: List[str] = []
    version: Optional[str] = None
    users: List[Dict[str, Any]] = []
    checks: List[Tuple[str, Optional[int]]] = []

    if args.homepage_html:
        p = Path(args.homepage_html)
        inputs.append(f"homepage={p}")
        if not p.exists() or not p.is_file():
            console.print(f"[red]Missing homepage HTML file:[/red] {p}")
            return 2
        version = _extract_wp_version_from_html(_read_text(p))

    if args.users_json:
        p = Path(args.users_json)
        inputs.append(f"users_json={p}")
        if not p.exists() or not p.is_file():
            console.print(f"[red]Missing users JSON file:[/red] {p}")
            return 2
        users = _extract_users_from_wp_users_json(_read_json(p))

    if args.checks_json:
        p = Path(args.checks_json)
        inputs.append(f"checks_json={p}")
        if not p.exists() or not p.is_file():
            console.print(f"[red]Missing checks JSON file:[/red] {p}")
            return 2
        checks = _parse_checks(_read_json(p))

    header = Panel.fit(
        f"[green]Target:[/green] {args.url}\n"
        f"[green]Mode:[/green] offline (no HTTP requests)\n"
        f"[green]User-Agent:[/green] {DEFAULT_USER_AGENT}\n"
        f"[green]Inputs:[/green] {', '.join(inputs) if inputs else 'none'}",
        title="WPSleuth",
        border_style="red",
    )
    console.print(header)

    console.print(_build_users_table(users))
    console.print(_build_version_table(version))

    if not checks:
        checks = [("/wp-config.php.bak", None), ("/readme.html", None)]

    console.print(_build_exposure_table(checks))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
