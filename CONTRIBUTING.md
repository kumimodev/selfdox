# Contributing

False alarms are the most useful thing you can report. Include the line that was flagged, with your details changed.

```bash
git clone https://github.com/kumimodev/selfdox && cd selfdox
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest && ruff check .
```

A new rule needs a test that finds the leak and a test for something similar that must stay quiet. Use `error` only when
a match is certainly a leak.

**Never put real details in tests, issues or examples.** Use `192.0.2.x` addresses, `example.com`, and invented names. Build
secret-shaped test strings at runtime, as `tests/test_v3.py` does, so other scanners do not flag them.
