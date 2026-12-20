# Security coverage | نطاق التغطية

RiskBeacon uses a selected set of checks, not every control and not an audit or certification. Report each control as evidence collected, needs review, or not assessed. Never infer a pass from a missing source or an empty result.

| Reference | What this version supports | What remains unassessed or manual |
|---|---|---|
| [CIS Controls v8.1](https://www.cisecurity.org/controls/CIS-controls-navigator), Control 4 | Local TCP/UDP listening inventory; flag non-loopback listeners missing from a supplied policy as **review**. This provides evidence for configuration review, not an implemented firewall. | Host and upstream firewall, cloud security policy, container networking, port forwarding, IPv4/IPv6 external reachability, review and approval of services. |
| [OWASP ASVS 5.0.0](https://asvs.owasp.org/downloads/) | Ingest static-analysis evidence for human triage; no ASVS requirement is marked verified by SARIF import alone. | Verification of authentication, authorization, session management, transport configuration, input handling, secrets and data protection, and logging against the chosen ASVS level. |
| [NIST CSF 2.0](https://www.nist.gov/cyberframework), Identify / Protect / Detect | Evidence for asset awareness and vulnerability triage: dependency version matches, static results, and host listener snapshots. | Organizational outcomes: ownership and policy, monitoring in production, incident response, recovery exercises, governance, and evidence sign-off. No CSF score is calculated. |

## Reading the evidence

- **Local bind** is the socket address category, not a route, access rule, or reachability verdict. A wildcard row does not distinguish dual-stack from a single family. A loopback row may still be behind a reverse proxy. Host forwarding or another network namespace may expose services not shown in the snapshot.
- A policy match means a protocol-and-port pair appears in a user-supplied list. It does not prove safety or external access. Empty snapshots are not evidence of no public services. Repeat collection in relevant authorized namespaces if needed.
- Next defensible milestone: import approved read-only host/cloud firewall evidence with provenance and document what still cannot be verified, then add one ASVS verification area at a time. Keep evidence, testing scope, and manual decisions distinct.
