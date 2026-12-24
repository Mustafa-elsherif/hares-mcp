# Changelog

## 0.2.0 - 2026-12-24

- A public page replays eight sessions recorded from the real guard, the twenty attack texts and the rules file. `scripts/record_sessions.py` writes it and `tests/test_sessions.py` fails if it drifts from the guard.
- A browser check opens the page on a phone and a desk screen with every outside request refused, and a workflow publishes it.

## 0.1.0 - 2026-12-23

First release: policy with folder, host, pattern, size and rate limits; approved definitions; the session rule; credential masking; a chained log with saved-hash checks; `init`, `lock`, `run` and `verify`; and tests with a real MCP client and server.
