# LICS

Linux Intelligent Controlling System: a local assistant for Linux desktop control, programming support, and voice interaction.

## Current status

Early development. The project currently contains a minimal runnable Python package and an automated test.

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
