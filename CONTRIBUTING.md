# Contributing

```bash
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

A new defence needs a test that fails without it. A new scanner phrase also needs a harmless sentence that must stay quiet.
