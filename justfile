_default:
    just --list

scan:
    uv run scan.py

summary:
    uv run scan.py --no-scan

query image="sourcepole/qwc-uwsgi-base" version="ubuntu-latest":
    jq -r '.[] | select(.image == "{{ image }}" and .version == "{{ version }}") | .max_severity' reports/summaries.json

md:
    uv run scan.py --markdown-only

publish:
    cp reports/summaries.md docs/image-scans.md
    mkdir -p docs/reports
    cp reports/*.html docs/reports/
    cp reports/summaries.json docs/reports/summaries.json

scan-image image="python:3.4-alpine":
    trivy image {{ image }}

scan-short image="python:3.4-alpine":
    trivy image --severity HIGH,CRITICAL --list-all-pkgs=false --table-mode summary -f table {{ image }}

# Serve documentation
serve:
    uv run zensical serve --open

# Build HTML
build:
    uv run zensical build --clean

# Update all dependencies
update:
    uv sync --upgrade
