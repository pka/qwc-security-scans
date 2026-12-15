# QWC security information collection

## JSON queries / Monitoring

For monitoring purposes you can query the JSON summaries.

Example:

```
curl -s https://docs.qwc.app/qwc-security-scans/reports/summaries.json | jq -r '.[] | select(.image == "sourcepole/qwc-ogc-service" and .version == "latest") | .max_severity'
```
