import argparse
import html
import re
import json
import subprocess
import sys
from pathlib import Path

import yaml

CONFIG_FILE = Path(__file__).parent / "config.yml"
REPORT_DIR = Path(__file__).parent / "reports"
SUMMARY_FILE = REPORT_DIR / "summaries.json"
MARKDOWN_FILE = REPORT_DIR / "summaries.md"
# Base path for links in summaries.md, relative to the place where it is viewed
LINK_BASE = f"{REPORT_DIR.name}/"
HTML_TEMPLATE = Path(__file__).parent / "html.tpl"

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🔵",
    "LOW": "⚪",
    "NONE": "🟢",
    "ERROR": "⚠️",
}


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def error_summary(error: str) -> dict:
    return {
        "max_severity": "ERROR",
        "scanned_at": None,
        "created_at": None,
        "critical": 0,
        "high": 0,
        "warn": 0,
        "medium": 0,
        "low": 0,
        "total": 0,
        "packages": {severity: [] for severity in SEVERITIES},
        "findings": [],
        "error": error,
    }


def get_image_created_at(url: str) -> str | None:
    """Creation timestamp of a Docker image (RFC 3339), or None if unavailable.

    Uses the local Docker image and pulls it first if it is not available yet.
    """
    inspect = ["docker", "image", "inspect", "--format", "{{.Created}}", url]
    try:
        result = subprocess.run(inspect, capture_output=True, text=True)
        if result.returncode != 0:
            subprocess.run(["docker", "pull", "--quiet", url], capture_output=True)
            result = subprocess.run(inspect, capture_output=True, text=True)
    except FileNotFoundError:
        print("docker not found, cannot get image creation date", file=sys.stderr)
        return None
    if result.returncode != 0:
        print(f"Could not get creation date of {url}", file=sys.stderr)
        return None
    return result.stdout.strip() or None


def summarize(report_file: Path, image_created_at: str | None = None) -> dict:
    """Summarize a trivy JSON report.

    image_created_at: creation date of the Docker image; if not given, the
    date stored in the trivy report (image config) is used.
    """
    report = json.loads(report_file.read_text())
    if not image_created_at:
        image_created_at = (
            (report.get("Metadata") or {}).get("ImageConfig", {}).get("created")
        )

    critical = 0
    high = 0
    medium = 0
    low = 0
    findings = []
    packages = {severity: set() for severity in SEVERITIES}

    for result in report.get("Results", []):
        for vuln in result.get("Vulnerabilities", []) or []:
            severity = (vuln.get("Severity") or "").upper()

            if severity == "CRITICAL":
                critical += 1
            elif severity == "HIGH":
                high += 1
            elif severity == "MEDIUM":
                medium += 1
            elif severity == "LOW":
                low += 1

            if severity in packages and vuln.get("PkgName"):
                packages[severity].add(vuln["PkgName"])

            findings.append({
                "Severity": severity,
                "Package": vuln.get("PkgName", ""),
                "CVE": vuln.get("VulnerabilityID", ""),
                "Installed": vuln.get("InstalledVersion", ""),
                "Fixed": vuln.get("FixedVersion", ""),
                "Title": vuln.get("Title", ""),
                "Description": vuln.get("Description", ""),
                "PrimaryURL": vuln.get("PrimaryURL", ""),
            })

    warn = medium + low
    total = critical + high + warn
    max_severity = next(
        (
            name
            for name, count in (
                ("CRITICAL", critical),
                ("HIGH", high),
                ("MEDIUM", medium),
                ("LOW", low),
            )
            if count > 0
        ),
        "NONE",
    )

    return {
        "max_severity": max_severity,
        "scanned_at": report.get("CreatedAt"),
        "created_at": image_created_at,
        "critical": critical,
        "high": high,
        "warn": warn,
        "medium": medium,
        "low": low,
        "total": total,
        "packages": {severity: sorted(names) for severity, names in packages.items()},
        "findings": findings,
    }


def md_escape(value) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def count_with_tooltip(count: int, packages: list[str]) -> str:
    """Table cell with the count, followed by an info icon listing the packages on hover."""
    if not count or not packages:
        return str(count)
    tooltip = html.escape(", ".join(packages), quote=True).replace("|", "&#124;")
    return f'{count} <span title="{tooltip}">ⓘ</span>'


def format_timestamp(value: str | None) -> str:
    # Trivy writes RFC 3339 with nanoseconds, e.g. 2026-12-10T14:03:21.123456789+01:00
    return value[:16].replace("T", " ") if value else "–"


def docker_hub_url(image: str, version: str) -> str:
    if "/" in image:
        return f"https://hub.docker.com/r/{image}?tag={version}"
    return f"https://hub.docker.com/_/{image}/tags?name={version}"


def group_summaries(summaries: list[dict], groups: list[dict]) -> list[tuple[str, list[dict]]]:
    """Split summaries into (title, rows) groups according to the `groups` config.

    A summary belongs to a group if its version equals the group name or is
    listed in the group's `also` list (and may therefore be in several groups).
    Summaries matching no group are collected in a trailing "other" group.
    """
    if not groups:
        return [("", summaries)]

    result = []
    used = set()
    for group in groups:
        versions = {str(group["name"])} | {str(v) for v in group.get("also") or []}
        rows = [s for s in summaries if str(s["version"]) in versions]
        used.update(id(s) for s in rows)
        result.append((str(group["name"]), rows))

    other = [s for s in summaries if id(s) not in used]
    if other:
        result.append(("other", other))
    return result


def render_markdown(
    summaries: list[dict], tables: dict[str, Path], groups: list[dict] | None = None
) -> str:
    legend = " · ".join(f"{icon} {name}" for name, icon in SEVERITY_ICONS.items())
    lines = ["# QWC Image Scan Results", "", legend, ""]

    for title, rows in group_summaries(summaries, groups or []):
        if title:
            lines += [f"## {title}", ""]
        lines += render_table(rows, tables)
        lines.append("")

    lines += [f"[{SUMMARY_FILE.name}]({LINK_BASE}{SUMMARY_FILE.name})", ""]
    return "\n".join(lines)


def render_table(summaries: list[dict], tables: dict[str, Path]) -> list[str]:
    lines = [
        "| Image | Version | Max severity | Critical | High | Medium | Low | Created | Scanned | Details |",
        "|---|---|:---:|---:|---:|---:|---:|---|---|---|",
    ]
    for s in summaries:
        table = tables.get(f"{s['image']}:{s['version']}")
        details = f"[report]({LINK_BASE}{table.name})" if table else "–"
        pkgs = s.get("packages", {})
        counts = {
            key: count_with_tooltip(s[key], pkgs.get(key.upper(), []))
            for key in ("critical", "high", "medium", "low")
        }
        lines.append(
            f"| {md_escape(s['name'])} "
            f"| [{md_escape(s['version'])}]({docker_hub_url(s['image'], s['version'])}) "
            f"| {SEVERITY_ICONS.get(s['max_severity'], s['max_severity'])} | {counts['critical']} | {counts['high']} "
            f"| {counts['medium']} | {counts['low']} "
            f"| {format_timestamp(s.get('created_at'))} "
            f"| {format_timestamp(s['scanned_at'])} | {details} |"
        )
    return lines


def report_path(url: str) -> Path:
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", url)
    return REPORT_DIR / f"{safe_name}.json"


def scan(url: str) -> bool:
    output = report_path(url)
    print(f"Scanning {url} -> {output}")
    result = subprocess.run(
        ["trivy", "image", "--format", "json", "--output", str(output), url]
    )
    if result.returncode != 0:
        print(f"Scan failed for {url} (exit code {result.returncode})", file=sys.stderr)
        return False
    return True


def write_table(url: str, report: Path) -> Path | None:
    html_file = report.with_suffix(".html")
    result = subprocess.run(
        [
            "trivy", "convert",
            "--format", "template",
            "--template", f"@{HTML_TEMPLATE}",
            "--output", str(html_file),
            str(report),
        ]
    )
    if result.returncode != 0:
        print(f"HTML conversion failed for {url}", file=sys.stderr)
        return None
    return html_file


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan images from config.yml with trivy and write summaries."
    )
    parser.add_argument(
        "--no-scan",
        action="store_true",
        help="skip trivy and summarize the existing JSON reports only",
    )
    parser.add_argument(
        "--markdown-only",
        action="store_true",
        help="only (re)create summaries.md from the existing JSON reports; "
             "does not run trivy and does not write summaries.json or HTML reports",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = yaml.safe_load(CONFIG_FILE.read_text())
    images = config.get("images") or []

    REPORT_DIR.mkdir(exist_ok=True)

    summaries = []
    tables = {}
    failed = False
    for image in images:
        for version in image.get("versions") or []:
            url = f"{image['image']}:{version}"
            report = report_path(url)
            if args.no_scan or args.markdown_only:
                if report.exists():
                    summary = summarize(report)
                else:
                    print(f"No report found for {url}: {report}", file=sys.stderr)
                    failed = True
                    summary = error_summary("report not found")
            elif scan(url):
                summary = summarize(report, get_image_created_at(url))
            else:
                failed = True
                summary = error_summary("trivy scan failed")
            if "error" not in summary:
                if args.markdown_only:
                    # link HTML reports from a previous run, if there are any
                    table = report.with_suffix(".html")
                    table = table if table.exists() else None
                else:
                    table = write_table(url, report)
                if table:
                    tables[url] = table
            summaries.append(
                {
                    "name": image.get("name", image["image"]),
                    "image": image["image"],
                    "version": version,
                    **summary,
                }
            )

    if not args.markdown_only:
        SUMMARY_FILE.write_text(json.dumps(summaries, indent=2, ensure_ascii=False))
        print(f"Wrote {len(summaries)} summaries -> {SUMMARY_FILE}")

    MARKDOWN_FILE.write_text(render_markdown(summaries, tables, config.get("groups")))
    print(f"Wrote markdown summary -> {MARKDOWN_FILE}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
