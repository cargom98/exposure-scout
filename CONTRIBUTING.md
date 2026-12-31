# Contributing

Thanks for your interest in exposure-scout.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Checks

```bash
ruff check .
ruff format --check .
pytest
```

Tests use moto and must not call real AWS accounts or the network. Mock every network
primitive used by confirmation.

## Adding a collector

1. Add a module under `src/exposure_scout/collectors/` with a class that subclasses `Collector`.
2. Use only read-only API calls, and record failures with `ctx.record_error` instead of raising.
3. Register the class in `ALL_COLLECTORS`.
4. Add the required read actions to `iam/exposure-audit-role-policy.json` and the CloudFormation template.
5. Add moto tests and document the collector in the README.

## Pull requests

Keep changes focused, update `CHANGELOG.md`, and describe any behavior change in the README.
