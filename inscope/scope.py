"""The scope model: parse a scope definition, and decide if a target is in it.

A scope is a list of rules. Each rule is an IP, a CIDR, an inclusive IP range, a
domain, or a wildcard domain — and may be an *exclusion* (written with a leading
``!``). A target (an IP, host, ``host:port`` or URL) is reduced to its host, then:
exclusions are checked first and win, then inclusions; anything matched by
neither is out of scope. IP targets are only ever matched by IP rules, and host
targets only by domain rules — nothing is resolved, so the check stays offline.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable, Iterator, Optional
from urllib.parse import urlsplit

__all__ = ["Scope", "Decision", "ScopeError"]


class ScopeError(ValueError):
    """A scope definition could not be parsed."""


@dataclass(frozen=True)
class Decision:
    """The verdict for one target. Truthy when the target is allowed."""

    target: str
    host: Optional[str]
    allowed: bool
    reason: str
    rule: Optional[str] = None

    def __bool__(self) -> bool:
        return self.allowed


class _Rule:
    exclude: bool
    text: str

    def matches(self, host: str, host_ip) -> bool:  # pragma: no cover - interface
        raise NotImplementedError


class _NetRule(_Rule):
    """A single IP or a CIDR network."""

    def __init__(self, text: str, exclude: bool, network) -> None:
        self.text = text
        self.exclude = exclude
        self.net = network

    def matches(self, host: str, host_ip) -> bool:
        return host_ip is not None and host_ip.version == self.net.version and host_ip in self.net


class _RangeRule(_Rule):
    """An inclusive IP range, e.g. 10.0.0.5-10.0.0.50."""

    def __init__(self, text: str, exclude: bool, start, end) -> None:
        self.text = text
        self.exclude = exclude
        self.start = int(start)
        self.end = int(end)
        self.version = start.version

    def matches(self, host: str, host_ip) -> bool:
        return host_ip is not None and host_ip.version == self.version and self.start <= int(host_ip) <= self.end


class _DomainRule(_Rule):
    """A domain, matching the apex and/or its subdomains."""

    def __init__(self, text: str, exclude: bool, base: str, apex: bool, subs: bool) -> None:
        self.text = text
        self.exclude = exclude
        self.base = base
        self.apex = apex
        self.subs = subs

    def matches(self, host: str, host_ip) -> bool:
        if host_ip is not None or not host:
            return False
        if host == self.base:
            return self.apex
        if host.endswith("." + self.base):
            return self.subs
        return False


def _host_of(target: str) -> Optional[str]:
    """Reduce a target (IP / host / host:port / URL) to its bare, lowercased host."""
    t = target.strip()
    if not t:
        return None
    if "://" in t:
        host = urlsplit(t).hostname
        return host.lower().rstrip(".") if host else None
    t = t.split("/", 1)[0]  # drop any path
    if t.startswith("["):  # [IPv6] or [IPv6]:port
        end = t.find("]")
        if end != -1:
            return t[1:end].lower() or None
        t = t.strip("[]")
    elif t.count(":") == 1:  # host:port (a bare IPv6 has several colons)
        t = t.split(":", 1)[0]
    return t.lower().rstrip(".") or None


def _as_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _parse_entry(token: str, exclude: bool) -> _Rule:
    t = token.strip()
    if "://" in t:  # a URL entry contributes its host
        host = urlsplit(t).hostname
        if not host:
            raise ScopeError(f"no host in scope entry {token!r}")
        t = host

    if "-" in t:  # an IP range, but only if both sides are IPs (domains have dashes too)
        a, _, b = t.partition("-")
        start, end = _as_ip(a.strip()), _as_ip(b.strip())
        if start is not None and end is not None:
            if start.version != end.version or int(start) > int(end):
                raise ScopeError(f"bad IP range in scope entry {token!r}")
            return _RangeRule(token, exclude, start, end)

    if "/" in t:  # a CIDR network
        try:
            return _NetRule(token, exclude, ipaddress.ip_network(t, strict=False))
        except ValueError as err:
            raise ScopeError(f"bad network in scope entry {token!r}: {err}") from None

    ip = _as_ip(t)
    if ip is not None:  # a single IP
        return _NetRule(token, exclude, ipaddress.ip_network(ip))

    host = t.lower().rstrip(".")  # a domain or wildcard domain
    if host.startswith("*."):
        return _DomainRule(token, exclude, host[2:], apex=False, subs=True)
    if host.startswith("."):
        return _DomainRule(token, exclude, host[1:], apex=True, subs=True)
    if not host or any(c.isspace() for c in host):
        raise ScopeError(f"cannot parse scope entry {token!r}")
    return _DomainRule(token, exclude, host, apex=True, subs=True)


class Scope:
    """An engagement scope: a set of include and exclude rules."""

    def __init__(self, rules: Iterable[_Rule]) -> None:
        rules = list(rules)
        self.excludes = [r for r in rules if r.exclude]
        self.includes = [r for r in rules if not r.exclude]

    @classmethod
    def from_text(cls, text: str) -> "Scope":
        """Parse a scope definition: one entry per line, ``#`` comments, ``!`` to exclude."""
        rules = []
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split()[0]  # the entry; anything after it is a trailing comment
            exclude = token.startswith("!")
            if exclude:
                token = token[1:]
            if token:
                rules.append(_parse_entry(token, exclude))
        if not rules:
            raise ScopeError("scope is empty")
        return cls(rules)

    @classmethod
    def from_file(cls, path) -> "Scope":
        with open(path, encoding="utf-8") as handle:
            return cls.from_text(handle.read())

    def check(self, target: str) -> Decision:
        """Decide whether *target* is in scope. Exclusions are checked first and win."""
        host = _host_of(target)
        if host is None:
            return Decision(target, None, False, "unparseable target")
        host_ip = _as_ip(host)
        for rule in self.excludes:
            if rule.matches(host, host_ip):
                return Decision(target, host, False, "excluded", rule.text)
        for rule in self.includes:
            if rule.matches(host, host_ip):
                return Decision(target, host, True, "in scope", rule.text)
        return Decision(target, host, False, "not in scope")

    def allows(self, target: str) -> bool:
        """``True`` if *target* is in scope."""
        return self.check(target).allowed

    def filter(self, targets: Iterable[str]) -> Iterator[Decision]:
        """Yield a :class:`Decision` for each target, in order."""
        for target in targets:
            yield self.check(target)
