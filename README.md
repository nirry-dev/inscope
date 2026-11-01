# inscope

**An authorized-scope gate for security testing.**

The rule that matters most on an engagement is the simplest to break: only touch
what you're cleared to touch. inscope turns the scope — the CIDRs, hosts and
domains you're authorized against, and the ones you must not hit — into a file
you check every target through before it reaches a scanner. In scope passes; out
of scope is refused and logged.

```bash
cat targets.txt | inscope -s engagement.scope | nmap -iL -
```

Whatever comes out the other side is in scope, by construction. Pure standard
library, Python 3.9+.

---

## Why

"Stay in scope" shouldn't rely on remembering to check. inscope makes the check a
pipe stage, so the safe thing is also the easy thing: the targets that reach your
tools are the ones that already passed the gate, and the rest are dropped with a
reason you can log. Matching is **lexical and offline** — it never resolves DNS,
so running a check can't itself reach a host or leak a lookup.

## Install

```bash
pip install inscope
```

Or vendor it: the `inscope/` package is pure standard library, no build step.

## The scope file

One entry per line. `#` starts a comment; a leading `!` makes an entry an
*exclusion*, which always wins.

```
# engagement.scope
10.0.0.0/24               # a CIDR
192.168.1.0/24
10.10.0.5-10.10.0.50      # an inclusive IP range
2001:db8::/48             # IPv6 works too
example.com               # the apex and all its subdomains
*.staging.example.com     # subdomains only (not the apex)
https://app.example.com   # a URL contributes its host
!10.0.0.1                 # exclude the gateway
!admin.example.com        # carve a host out of an in-scope domain
```

| Entry | Matches |
| --- | --- |
| `10.0.0.5` | that exact IP |
| `10.0.0.0/24`, `2001:db8::/48` | any IP in the network |
| `10.0.0.5-10.0.0.50` | any IP in the inclusive range |
| `example.com` | `example.com` **and** every subdomain |
| `*.example.com` | subdomains only — not the apex |
| `https://host/…` | the URL's host |
| `!entry` | **excluded** — checked first, always wins |

IP targets are only matched by IP rules and host targets only by domain rules,
so nothing is ever resolved behind your back.

## Use it

### On the command line

```bash
inscope -s engagement.scope 10.0.0.5 api.example.com      # in-scope targets to stdout
cat targets.txt | inscope -s engagement.scope --explain   # a verdict per target on stderr
inscope -s engagement.scope --strict 10.0.0.5 && run-scan  # gate a single target by exit code
```

Options: `--explain` (a verdict for every target), `--denied` (print the
out-of-scope ones instead), `--strict` (exit 1 if any target is out of scope),
`-q/--quiet`. Exit status: `0` normally, `1` under `--strict` with a denial, `2`
for a bad call or an unreadable scope file.

### In Python

```python
from inscope import Scope

scope = Scope.from_file("engagement.scope")

scope.allows("10.0.0.50")          # -> True / False
d = scope.check("10.0.0.1")        # -> Decision(allowed=False, reason='excluded', rule='!10.0.0.1', ...)
clear = [x for x in targets if scope.allows(x)]
```

`scope.check()` returns a `Decision` (truthy when allowed) carrying the target,
its host, the verdict, a reason, and the rule that decided it — enough to log an
audit line. `scope.filter(targets)` yields one `Decision` per target.

## What it is not

- **Not a scanner.** It decides what you *may* scan; it doesn't scan. Pipe it
  into your tool of choice.
- **Not a resolver.** It won't turn a hostname into an IP (or the reverse). List
  both forms in the scope if an engagement is defined by both.
- **Not authorization itself.** It enforces a scope you were given; it can't
  grant one. Keep the signed scope as the source of truth.

## License

MIT. Part of [Nirry Labs](https://nirry.net) — local-first AI and security tools,
dependency-light and auditable by design. The same "scope at the center" idea
that shapes the Nirry Pentest Suite, as one small gate you can drop into any
pipeline.
