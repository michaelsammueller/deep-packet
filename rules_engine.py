"""
rules_engine.py — Loads YAML rules and matches domains against them.

This is the "brain" that decides whether a detected domain is interesting.
It loads your rules.yaml config and provides a simple match() function
that the other modules call whenever they see a domain.
"""

import yaml
from pathlib import Path
from dataclasses import dataclass
from typing import Optional


@dataclass
class RuleMatch:
    """Represents a successful match against a rule."""
    rule_name: str       # e.g., "YouTube"
    category: str        # e.g., "Streaming"
    matched_domain: str  # e.g., "googlevideo.com"
    action: str          # e.g., "alert" or "flag"


class RulesEngine:
    def __init__(self, rules_path: str = "config/rules.yaml"):
        """
        Load rules from YAML file and build an internal lookup structure.

        Instead of checking every rule for every domain (slow), we build
        a dictionary mapping each domain suffix to its rule. This makes
        lookups very fast — O(1) instead of O(n).
        """
        self.rules = []
        self._domain_map = {}  # type: dict[str, dict]

        rules_file = Path(rules_path)
        if not rules_file.exists():
            print(f"[!] Rules file not found: {rules_path}")
            return

        with open(rules_file) as f:
            config = yaml.safe_load(f)

        for rule in config.get("rules", []):
            self.rules.append(rule)
            # Map each domain to its parent rule for fast lookup
            for domain in rule.get("domains", []):
                self._domain_map[domain.lower()] = rule

        print(f"[✓] Loaded {len(self.rules)} rules with {len(self._domain_map)} domain patterns")

    def match(self, hostname: str) -> Optional[RuleMatch]:
        """
        Check if a hostname matches any rule.

        We check progressively broader domain suffixes. For example,
        if the hostname is "us-east.video.googlevideo.com", we check:
          1. us-east.video.googlevideo.com  (no match)
          2. video.googlevideo.com          (no match)
          3. googlevideo.com                (MATCH → YouTube rule)

        This way, subdomains are automatically caught.
        """
        hostname = hostname.lower().strip(".")

        # Split into parts and check from most specific to least
        parts = hostname.split(".")
        for i in range(len(parts)):
            candidate = ".".join(parts[i:])
            if candidate in self._domain_map:
                rule = self._domain_map[candidate]
                return RuleMatch(
                    rule_name=rule["name"],
                    category=rule.get("category", "Unknown"),
                    matched_domain=candidate,
                    action=rule.get("action", "flag"),
                )

        return None  # No rule matched


# ─── Quick test ─────────────────────────────────────────────
if __name__ == "__main__":
    engine = RulesEngine()

    test_domains = [
        "www.youtube.com",
        "r4---sn-abc123.googlevideo.com",
        "edge-chat.instagram.com",
        "docs.google.com",            # Should NOT match
        "api.twitter.com",
        "cdn.nflxvideo.net",
        "example.com",                # Should NOT match
    ]

    print("\n--- Testing domain matching ---\n")
    for domain in test_domains:
        result = engine.match(domain)
        if result:
            print(f"  ✓ {domain}")
            print(f"    → {result.rule_name} ({result.category}) [{result.action}]")
        else:
            print(f"  ✗ {domain} — no match")