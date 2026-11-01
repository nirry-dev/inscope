# Changelog

All notable changes to inscope are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-11-01

First release.

### Added
- `Scope` — parse a scope definition (IPs, CIDRs, inclusive IP ranges, domains,
  wildcard domains and URL hosts, with `!` exclusions) and decide whether a
  target (IP, host, `host:port` or URL) is in it. Exclusions are checked first
  and win; IP targets match only IP rules and host targets only domain rules;
  matching is lexical and never resolves DNS.
- `Scope.check()` returns a `Decision` (truthy when allowed) with the target,
  host, reason and deciding rule; `Scope.allows()` and `Scope.filter()` for the
  common cases.
- An `inscope` command-line tool: filter targets from arguments or stdin to
  stdout, with `--explain`, `--denied`, `--strict` and documented exit codes.
  Also runnable as `python -m inscope`.
