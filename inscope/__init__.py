"""inscope — an authorized-scope gate for security testing.

Declare an engagement's scope once — the CIDRs, hosts and domains you're cleared
to touch, and the ones you must not — then run every target through it before it
reaches a scanner. In scope passes; out of scope is refused and logged. The point
is to make staying in scope the default, not a thing you remember to check.

    >>> from inscope import Scope
    >>> s = Scope.from_text("10.0.0.0/24\\n*.example.com\\n!10.0.0.1")
    >>> s.allows("10.0.0.50")
    True
    >>> s.allows("10.0.0.1")        # excluded
    False
    >>> s.allows("api.example.com")
    True

Matching is lexical and offline: it never resolves DNS, so checking a target can
never itself reach a host. Pure standard library.
"""

from .scope import Decision, Scope, ScopeError

__version__ = "0.1.0"

__all__ = ["Scope", "Decision", "ScopeError", "__version__"]
