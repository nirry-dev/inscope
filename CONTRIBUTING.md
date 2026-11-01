# Contributing to inscope

Thanks for taking a look. inscope is a safety tool, so correctness beats
features: a scope should never say "in" when it means "out", and the common
scope forms should parse the way a tester expects.

## Ground rules

- **Standard library only.** No runtime dependencies. Tests use `unittest`.
- **Every change comes with a test**, in `tests/` — especially any change to how
  an entry is parsed or a target is matched.
- **No DNS, ever.** Matching stays lexical and offline. A feature that would
  resolve a name is out of scope by design (see "What it is not" in the README).
- **Fail closed.** When something is ambiguous, prefer "out of scope" and a clear
  error over a generous guess.

## Running the tests

```bash
python -m unittest discover -s tests -t .
```

No install needed — the tests import the package from the repo root.

## Good contributions

A scope syntax real engagements use and inscope mishandles; a target form it
parses wrong; a clearer reason string. Open an issue with the scope line and the
target, and what the verdict should be. Security-sensitive reports go to
**info@nirry.net** — see [SECURITY.md](SECURITY.md).
