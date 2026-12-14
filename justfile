_default:
    just --list

start:
    uv run scan.py

summary:
    uv run scan.py --no-scan

query image="sourcepole/qwc-uwsgi-base" version="ubuntu-latest":
    jq -r '.[] | select(.image == "{{ image }}" and .version == "{{ version }}") | .max_severity' reports/summaries.json

md:
    uv run scan.py --markdown-only

html:
    pandoc reports/summaries.md --standalone --metadata pagetitle="Vulnerability Summary" -o reports/summaries.html

scan image="python:3.4-alpine":
    trivy image {{ image }}

scan-short image="python:3.4-alpine":
    trivy image --severity HIGH,CRITICAL --list-all-pkgs=false --table-mode summary -f table {{ image }}
