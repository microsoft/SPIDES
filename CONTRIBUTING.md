# Contributing

Contributions and suggestions are welcome. Open an issue to discuss a proposed change, then submit
a pull request with a focused diff and a description of the change and its validation.

All contributions are subject to Microsoft's
[Contributor License Agreement (CLA)](https://cla.opensource.microsoft.com). You must agree to the
CLA before your contribution can be accepted. When you submit a pull request, the CLA bot will
guide you through the process.

Follow the setup instructions in [README.md](README.md) and the contribution guidance in
[AGENTS.md](AGENTS.md). For code changes, run the relevant tests and lint checks from the repository
root:

```bash
./.venv/bin/python -c "import agent_framework"
./.venv/bin/python -m pytest tests/
./.venv/bin/python -m ruff check <changed-python-files>
```

This project follows the [Microsoft Open Source Code of Conduct](CODE_OF_CONDUCT.md).
Report security vulnerabilities using [SECURITY.md](SECURITY.md), not public GitHub issues.
