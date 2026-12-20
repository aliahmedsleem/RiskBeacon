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
