# Security Policy

## Supported Versions

| Version | Supported |
|:--------|:---------:|
| 0.1.x   | Yes       |

## Responsible Disclosure

If you discover a security vulnerability in FragmentFlow, please **do not** open a public GitHub issue. Instead, email the maintainer directly with:

- A description of the vulnerability and its potential impact
- Steps to reproduce
- Any suggested mitigations

You will receive a response within 72 hours and a fix timeline within 14 days of confirmation.

---

## Security Design Principles

### No plaintext credentials

FragmentFlow never stores, logs, or displays plaintext passwords or credential hashes. The Proxynova COMB collector obfuscates all credential fragments to the first 3 characters before any storage or display operation.

### Local-only persistence by default

No data leaves your machine unless you explicitly configure a Neo4j URI or upload a STIX export to a third-party TIP. The `--save` flag is opt-in.

### Authorised use

This tool is designed for security professionals performing **authorised** assessments of their own organisation's external attack surface. Using FragmentFlow against targets you do not have explicit written permission to assess may violate the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and equivalent legislation in your jurisdiction.

### Rate limiting

All HTTP collectors implement polite rate limiting to avoid abusing third-party APIs. Do not modify rate limits to bypass terms of service.

### Dependency supply chain

Dependencies are pinned to major versions in `pyproject.toml`. Run `pip audit` regularly to check for known vulnerabilities in the dependency tree.
