# Contributing to LogSentinel AI

1. Fork the repository and create a feature branch.
2. Install development dependencies: `pip install -r requirements.txt && pip install -e . --no-deps --no-build-isolation`.
3. Follow code style rules enforced by Ruff (`ruff check .` and `ruff format --check .`).
4. Add or update unit/integration tests under `tests/` and verify `pytest -v` passes.
5. Never commit real server logs containing PII, credentials, or large generated datasets.
