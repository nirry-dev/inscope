# Security Policy

## Reporting a vulnerability

inscope is a safety gate, so the issue that matters most is a **scope bypass**: a
target that is out of scope but which inscope reports as in scope (or the
reverse, which can send testing where it shouldn't go). Please report these
privately to **info@nirry.net** rather than in a public issue, with the scope
line and the target that reproduces it. You'll get an acknowledgement and a fix
or a clear explanation.

## Design notes

- Matching is **lexical and offline**: inscope never resolves DNS, opens a
  socket, or reads anything but the scope file you point it at, so checking a
  target cannot itself reach a host.
- Exclusions are evaluated first and always win, so carving a host out of an
  in-scope range can't be undone by a later include.
- inscope enforces a scope; it does not grant one. Keep the signed engagement
  scope as the source of truth.

## Supported versions

Fixes land on the latest release.
