# LICS

LICS (Linux Intelligent Controlling System) is a Python project for a local Linux desktop assistant. It currently provides a permission-controlled foundation for filesystem and selected system tools; the local LLM, desktop interface, and voice features are planned, not implemented.

## Current status

Early development. The project includes a security gate, policy and configuration loading, authorization and execution audit logging, filesystem tools, allowlisted application launching, command display, model response validation and dispatch, and automated tests. The conversational loop is still an echo loop. System power actions are not yet registered.

## Setup

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install LICS in editable mode:

```bash
python -m pip install --editable .
```

## Run

```bash
python -m lics
```

## Test

```bash
python -m unittest discover -s tests
```

## Documentation

- [Security Architecture](docs/security.md)
- [Configuration Guide](docs/config.md)
- [Response Validation & Dispatch](docs/responses.md)
- [Filesystem Tools](docs/tools/files.md)
- [Tool Registry](docs/tools/registry.md)
- [System Tools](docs/tools/system.md)
