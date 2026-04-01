# Contributing to FragmentFlow

Thank you for considering a contribution. This document covers everything you need to get started.

---

## Development Setup

```bash
git clone https://github.com/<you>/fragmentflow
cd fragmentflow
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
cp .env.example .env
```

## Running Tests

```bash
pytest                  # all tests
pytest -x               # stop on first failure
pytest tests/test_hibp.py   # single module
```

## Code Style

```bash
ruff check .            # linting
ruff format .           # auto-format
mypy fragmentflow/      # type checking
```

All three must pass before a PR is merged.

---

## Adding a New Collector

1. Create `fragmentflow/collectors/<name>.py` subclassing `BaseCollector`.
2. Implement `async def run(self, target: str, **kwargs) -> CollectionResult`.
3. Add a new `SourceType` enum value in `fragmentflow/models/enums.py`.
4. Register the CLI command in `fragmentflow/cli/collect.py`.
5. Add a renderer in `fragmentflow/output/console.py` (or fall back to `_render_generic_summary`).
6. Write tests in `tests/test_<name>.py` using `pytest-httpx` to mock HTTP.

## Adding a Correlation Pass

Add a `_correlate_<description>` method to `IdentityMatchEngine` in `fragmentflow/scoring/engine.py` and call it from `score()`. Weights live in `WEIGHTS`. Keep evidence strings human-readable — they end up in STIX `description` fields.

---

## Pull Request Checklist

- [ ] Tests pass (`pytest`)
- [ ] Linting passes (`ruff check .`)
- [ ] No PII in test fixtures — use fictional targets only
- [ ] New collectors implement rate limiting via `RateLimitedClient`
- [ ] Credential values are never stored or displayed in plaintext

---

## Ethical Commitment

By contributing, you agree that your contribution will only be used for authorised security assessments. Please read the [SECURITY.md](SECURITY.md) responsible disclosure policy before reporting vulnerabilities.
