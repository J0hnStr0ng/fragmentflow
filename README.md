# FragmentFlow

**Modular OSINT framework for identity intelligence.**

FragmentFlow correlates "identity fragments" — emails, usernames, breach records, infrastructure signals — across the public web to reveal the *adversary's view* of an organisation's attack surface before a single login attempt is made.

---

## Why This Exists

In 2026, the dominant attack vector is **impersonation, not exploitation**.

| The Gap | The Problem |
|:--------|:------------|
| Identity Debt | Employees carry 10+ years of leaked credentials and reused handles from personal accounts that map directly to corporate identities. |
| Visibility Gap | ITDR tools monitor internal logs. There is no tooling that maps the *external reconnaissance phase* where attackers build high-fidelity profiles for targeted BEC and MFA-fatigue attacks. |

FragmentFlow gives defenders the same pre-attack visibility that adversaries already have.

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                        CLI  (ff)                          │
│         collect │ score │ export                          │
└────────┬─────────────────────────┬────────────────────────┘
         │                         │
┌────────▼────────┐    ┌───────────▼──────────────────────┐
│   Collectors    │    │        Intelligence Layer         │
│                 │    │                                   │
│  HIBP           │    │  IdentityMatchEngine              │
│  Proxynova COMB │    │    • email_username_to_handle     │
│  EmailRep.io    │    │    • cross_breach_exposure        │
│  HandleChecker  │    │    • social_profile_match         │
│  InfraRecon     │    │                                   │
└────────┬────────┘    └───────────┬──────────────────────┘
         │                         │
         └──────────┬──────────────┘
                    │
         ┌──────────▼──────────┐
         │   FragmentStore     │
         │   (SQLite)          │
         └──────────┬──────────┘
                    │
         ┌──────────▼──────────────┐
         │       Exporters         │
         │  CypherExporter (Neo4j) │
         │  STIXExporter (STIX2.1) │
         └─────────────────────────┘
```

### Data Model

```
IdentityNode  ──[:HAS_ATTRIBUTE]──►  AttributeNode
     │
     └──[:CORRELATES_TO {weight, type}]──►  IdentityNode
```

- **IdentityNode** — the "who": an email, username, domain, or IP
- **AttributeNode** — the "what": a breach record, paste, platform hit, or DNS record
- **CorrelationEdge** — the "connection": a weighted, evidence-backed link between two identities

---

## Install

```bash
git clone https://github.com/<you>/fragmentflow
cd fragmentflow
pip install -e .
cp .env.example .env   # add API keys
```

**Requirements:** Python 3.11+

---

## Configuration

Copy `.env.example` to `.env` and configure:

| Variable | Required | Description |
|:---------|:--------:|:------------|
| `HIBP_API_KEY` | For HIBP collector | Get at [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key) |
| `EMAILREP_API_KEY` | No | Free key at [emailrep.io/key](https://emailrep.io/key) — 10 req/day without |
| `DB_PATH` | No | SQLite database path (default: `./fragmentflow.db`) |
| `NEO4J_URI` | No | For live Neo4j export (e.g. `bolt://localhost:7687`) |

All other collectors (Proxynova, HandleChecker, InfraRecon) work without credentials.

---

## Usage

### Collect

```bash
# Breach databases
ff collect hibp user@corp.com              # HaveIBeenPwned (requires key)
ff collect proxynova user@corp.com         # Proxynova COMB (~3.2B records, no key)
ff collect emailrep user@corp.com          # EmailRep.io reputation + social profiles
ff collect breach-all user@corp.com        # Run all breach collectors in parallel

# Social platforms
ff collect handles johndoe                 # Probe 50+ platforms (Sherlock-style)
ff collect handles johndoe -p github,reddit,twitter

# Infrastructure
ff collect infra corp.com                  # crt.sh subdomains + SPF/DMARC
```

Add `--save` to any command to persist results to the local SQLite database:

```bash
ff collect hibp user@corp.com --save
ff collect handles johndoe --save
ff collect emailrep user@corp.com --save
```

Use `--json` for machine-readable output on any command.

### Score (Correlate)

Once you have collected from multiple sources, run the correlation engine:

```bash
ff score run
```

The `IdentityMatchEngine` runs three passes:

| Pass | Correlation Type | Weight | Signal |
|:-----|:----------------|-------:|:-------|
| 1 | `email_username_to_handle` | 40% | Email prefix `johndoe@...` matches handle `johndoe` found on platforms |
| 2 | `cross_breach_exposure` | 60% | Two independent sources (e.g. HIBP + Proxynova) both confirm breach exposure |
| 3 | `social_profile_match` | 40% | EmailRep-reported platform confirmed independently by HandleChecker |

```
ff score run --json   # machine-readable output
```

### Export

```bash
# Neo4j Cypher — import into a graph database
ff export neo4j --output graph.cypher
ff export neo4j | cypher-shell -u neo4j -p secret

# STIX 2.1 — import into MISP, OpenCTI, or any TIP
ff export stix --output bundle.json
```

---

## Full Workflow Example

```bash
# --- Step 1: Collect evidence ---
ff collect breach-all johndoe@acme.com --save
ff collect handles johndoe --save

# --- Step 2: Correlate ---
ff score run

# --- Step 3: Export for your TIP ---
ff export stix --output acme_johndoe_bundle.json
ff export neo4j --output acme_johndoe_graph.cypher
```

**Example output from `ff score run`:**

```
╭─ Identity Correlation Report ─────────────────────────────────────────╮
│ Analysed 3 fragment(s). Found 2 correlation edge(s).                  │
│ Edges persisted to ./fragmentflow.db                                  │
╰───────────────────────────────────────────────────────────────────────╯

 Correlation Type              Weight  Evidence
 ─────────────────────────────────────────────────────────────────────
 email_username_to_handle        40%  Email prefix 'johndoe' matches handle
                                      Handle confirmed on 7 platform(s):
                                      github, reddit, twitter, ...
 cross_breach_exposure           60%  HIBP: 4 exposure record(s)
                                      PROXYNOVA: 2 exposure record(s)
                                      Independent sources both confirm breach
```

---

## Case Study: The Identity Trail of a Fictional Employee

**Target:** `alex.morgan@acme-corp.example` (fictional)

**Phase 1 — Breach reconnaissance**
Running `ff collect breach-all alex.morgan@acme-corp.example` reveals 3 HIBP breaches (LinkedIn 2012, Adobe 2013, RockYou2021), and 12 Proxynova COMB hits. The `cross_breach_exposure` edge fires at 60% confidence — this email has been in active credential markets for over a decade.

**Phase 2 — Handle mapping**
The email prefix `alex.morgan` is a long-shot, but `ff collect handles alexmorgan` returns GitHub, LinkedIn, and Stack Overflow hits. The `email_username_to_handle` correlation links the email identity to a username with a decade of public activity — portfolio projects, employer history, and timezone signals are now on the table.

**Phase 3 — Infrastructure**
`ff collect infra acme-corp.example` surfaces `dev-okta.acme-corp.example` and `sso-legacy.acme-corp.example` in crt.sh logs — legacy identity provider subdomains that may not share the hardening posture of the production SSO instance.

**Blast Radius**
An adversary with this profile can construct a highly targeted BEC spear-phish (breach history → password pattern inference), a credential stuffing attack against the legacy Okta subdomain, and an MFA-fatigue push attack timed to business hours inferred from the Stack Overflow activity pattern.

This is the intelligence an ITDR platform will eventually see — as authentication anomalies, *after* the attacker is already inside.

---

## Output Formats

### STIX 2.1 JSON

```json
{
  "type": "bundle",
  "spec_version": "2.1",
  "objects": [
    { "type": "identity", "name": "user@corp.com", "identity_class": "individual" },
    { "type": "observed-data", "labels": ["breach", "linkedin"], ... },
    { "type": "relationship", "relationship_type": "cross-breach-exposure", ... }
  ]
}
```

Import into: MISP, OpenCTI, Cortex XSOAR, or any STIX 2.1-compatible TIP.

### Neo4j Cypher

```cypher
MERGE (i:IdentityFragment {node_id: '...'})
  SET i += {label: 'user@corp.com', fragment_type: 'email', ...};

MERGE (a:Attribute {node_id: '...'})
  SET a += {attribute_type: 'breach', value: 'LinkedIn', ...};

MATCH (i:IdentityFragment {node_id: '...'}),
      (a:Attribute {node_id: '...'})
  MERGE (i)-[:HAS_ATTRIBUTE]->(a);
```

---

## Legal & Ethical Guardrails

- **No PII persistence by default.** Results are only stored locally when you explicitly pass `--save`.
- **Credential obfuscation.** Proxynova COMB hits show only the first 3 characters of any leaked credential — never plaintext.
- **Rate limiting.** All HTTP collectors implement polite backoff (HIBP: 1 req/1.5s; Proxynova: 1 req/2s; handles: configurable semaphore).
- **Authorised use only.** This tool is intended for security professionals performing authorised assessments of their own organisation's external attack surface.

---

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check .
mypy fragmentflow/
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contribution guide.

---

## License

MIT — see [LICENSE](LICENSE).
