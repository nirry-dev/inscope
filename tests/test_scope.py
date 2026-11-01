"""Tests for scope parsing and matching."""

import unittest

from inscope import Scope, ScopeError


class TestIpMatching(unittest.TestCase):
    def test_single_ip(self):
        s = Scope.from_text("192.168.1.5")
        self.assertTrue(s.allows("192.168.1.5"))
        self.assertFalse(s.allows("192.168.1.6"))

    def test_cidr_v4(self):
        s = Scope.from_text("10.0.0.0/24")
        self.assertTrue(s.allows("10.0.0.200"))
        self.assertFalse(s.allows("10.0.1.1"))

    def test_cidr_v6(self):
        s = Scope.from_text("2001:db8::/32")
        self.assertTrue(s.allows("2001:db8::1"))
        self.assertFalse(s.allows("2001:dead::1"))

    def test_ip_range(self):
        s = Scope.from_text("10.0.0.5-10.0.0.50")
        self.assertTrue(s.allows("10.0.0.5"))
        self.assertTrue(s.allows("10.0.0.50"))
        self.assertFalse(s.allows("10.0.0.51"))
        self.assertFalse(s.allows("10.0.0.4"))

    def test_bad_range_raises(self):
        with self.assertRaises(ScopeError):
            Scope.from_text("10.0.0.50-10.0.0.5")  # end before start


class TestDomainMatching(unittest.TestCase):
    def test_domain_matches_apex_and_subdomains(self):
        s = Scope.from_text("example.com")
        self.assertTrue(s.allows("example.com"))
        self.assertTrue(s.allows("api.example.com"))
        self.assertTrue(s.allows("a.b.example.com"))
        self.assertFalse(s.allows("notexample.com"))
        self.assertFalse(s.allows("example.com.evil.net"))

    def test_wildcard_matches_subdomains_only(self):
        s = Scope.from_text("*.example.com")
        self.assertTrue(s.allows("api.example.com"))
        self.assertFalse(s.allows("example.com"))  # apex not included

    def test_case_and_trailing_dot_insensitive(self):
        s = Scope.from_text("Example.COM")
        self.assertTrue(s.allows("API.Example.com."))


class TestExclusions(unittest.TestCase):
    def test_exclusion_wins_over_inclusion(self):
        s = Scope.from_text("10.0.0.0/24\n!10.0.0.1")
        self.assertTrue(s.allows("10.0.0.2"))
        self.assertFalse(s.allows("10.0.0.1"))
        self.assertEqual(s.check("10.0.0.1").reason, "excluded")

    def test_exclude_subdomain(self):
        s = Scope.from_text("example.com\n!admin.example.com")
        self.assertTrue(s.allows("shop.example.com"))
        self.assertFalse(s.allows("admin.example.com"))


class TestTargetParsing(unittest.TestCase):
    def test_host_port(self):
        s = Scope.from_text("example.com")
        self.assertTrue(s.allows("api.example.com:8443"))

    def test_url(self):
        s = Scope.from_text("example.com")
        self.assertTrue(s.allows("https://api.example.com/login?x=1"))

    def test_ipv6_bracket_port(self):
        s = Scope.from_text("2001:db8::/32")
        self.assertTrue(s.allows("[2001:db8::5]:443"))

    def test_url_entry_contributes_host(self):
        s = Scope.from_text("https://app.example.com/")
        self.assertTrue(s.allows("app.example.com"))

    def test_unparseable_target(self):
        s = Scope.from_text("example.com")
        d = s.check("")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "unparseable target")


class TestNoResolution(unittest.TestCase):
    def test_ip_rule_does_not_match_hostname(self):
        s = Scope.from_text("93.184.216.34")  # does not resolve example.com
        self.assertFalse(s.allows("example.com"))

    def test_domain_rule_does_not_match_ip(self):
        s = Scope.from_text("example.com")
        self.assertFalse(s.allows("93.184.216.34"))


class TestParsingAndApi(unittest.TestCase):
    def test_comments_and_blank_lines(self):
        s = Scope.from_text("# header\n\n  10.0.0.0/8  # the lab\n")
        self.assertTrue(s.allows("10.1.2.3"))

    def test_empty_scope_raises(self):
        with self.assertRaises(ScopeError):
            Scope.from_text("# only comments\n\n")

    def test_bad_entry_raises(self):
        with self.assertRaises(ScopeError):
            Scope.from_text("10.0.0.0/999")

    def test_decision_is_truthy(self):
        s = Scope.from_text("10.0.0.0/24")
        self.assertTrue(bool(s.check("10.0.0.5")))
        self.assertFalse(bool(s.check("1.1.1.1")))

    def test_filter(self):
        s = Scope.from_text("10.0.0.0/24")
        allowed = [d.target for d in s.filter(["10.0.0.1", "8.8.8.8", "10.0.0.2"]) if d.allowed]
        self.assertEqual(allowed, ["10.0.0.1", "10.0.0.2"])

    def test_not_in_scope_reason(self):
        s = Scope.from_text("10.0.0.0/24")
        self.assertEqual(s.check("8.8.8.8").reason, "not in scope")


if __name__ == "__main__":
    unittest.main()
