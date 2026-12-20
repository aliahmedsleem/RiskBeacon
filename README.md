# RiskBeacon

Read-only defensive security reporting for authorized projects. Version 0.1 is a standalone Python prototype and contains only synthetic fixtures.

## Try the offline demo

Requires Python 3.10+ and no external Python dependencies.

```sh
python watch.py --project demo --inventory examples/inventory.json --demo examples/advisories.json --sarif examples/code.sarif
python -m unittest -v
```

The synthetic example produces one advisory-version match and one static-analysis alert for review. Neither is a real finding. Use `--baseline` with a prior successful JSON report to compare runs for the same project and set of sources.

## Scope

- In explicit `--osv` mode, the CLI submits public PyPI/npm dependency names and exact versions to OSV. Never pass a private inventory to a public advisory service. Use the offline demo mode to make no network requests.
- The CLI imports existing SARIF 2.1.0 code-analysis results; it does not run an analyzer or send source code anywhere. Static alerts require review and advisory results are version matches, not proof of exploitability.
- No live target scans, probing, deployment, scheduling, web UI, or AI integration is enabled. A clear report is not proof that a project is secure.
- Keep actual inventories, scan outputs, credentials, and business data outside this public repository.

نسخة دفاعية تجريبية للقراءة فقط. الأمثلة اصطناعية، والتنبيه من تحليل الكود يحتاج مراجعة بشرية.


## Arabic dashboard

Run a local server from the repository root:

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory dashboard
```

Open http://127.0.0.1:8000 in your browser. The dashboard starts with synthetic data and has Overview, Findings, and Coverage views. Choose **استيراد تقرير** to open a schema-v1 JSON report produced by `watch.py` (up to 2 MiB and 5,000 results). Imports are kept in memory only and cleared by reloading; no data is uploaded. The CLI and dashboard remain separate: the browser does not start scans or contact OSV. Use verified local reports only and do not commit their contents to this public repository.

The optional Chromium UI smoke test checks all three views at 320, 390, 768, 1024, and 1440px, including keyboard dismissal, filtering, pagination, validation, and the absence of external requests:

```sh
python -m pip install playwright
python -m playwright install chromium
python tests/ui_smoke.py
```

## Local Linux listener inventory

Try the bundled synthetic evidence (no network):

```sh
python watch.py --project demo --inventory examples/inventory.json --demo examples/advisories.json --listeners examples/listeners.txt --port-policy examples/listener-policy.json > report.demo.json
```

On an authorized Linux machine, pass `--local-listeners` instead of `--listeners …` to collect the current network namespace's listening TCP and unconnected UDP sockets using Linux iproute2 (`ss`). It sends no probes and rejects partial output if `ss` reports an error or warning. For offline imports, capture `ss -H -lntu` in a private directory and only use the output of a successful, diagnostic-free capture. The port policy is optional and accepts a JSON array of approved non-loopback protocol/port pairs. The report omits host addresses and does not send listener data to OSV. Keep actual snapshots and reports out of the public repository.

Import the JSON report in the dashboard and open **التغطية**. Local listening is **not** proof of Internet reachability. The [coverage matrix](docs/security-coverage.md) distinguishes implemented evidence from unassessed controls in CIS, OWASP ASVS, and NIST CSF.
