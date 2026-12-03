"""Vulnerability-type-specific probe generation.

Generates inert probe inputs from static analysis findings.
No code execution required — safe to run on any finding.
"""
from __future__ import annotations

from vulnscanner.fuzzer.base import FuzzPayload
from vulnscanner.models import Finding, VulnType

# ── Probe libraries ────────────────────────────────────────────────────────────
#
# Probes are inert: syntax metacharacters, traversal-shaped tokens and canary strings
# that exercise a function's input handling (does it raise, hang or mis-parse?).
# They are not working attack strings, and the project rule is to keep none in the
# repository (see CLAUDE.md, "脆弱性情報の学習における原則").

_SQL = [
    ("'", "Lone single quote"),
    ('"', "Lone double quote"),
    ("''", "Doubled quote"),
    ("a;b", "Statement separator"),
    ("a--b", "Comment marker"),
    ("a/*b*/c", "Block comment marker"),
    ("\\", "Backslash"),
    ("%", "LIKE wildcard"),
    ("0", "Numeric zero"),
    ("-1", "Negative number"),
]

_CMD = [
    (";", "Command separator"),
    ("|", "Pipe"),
    ("&", "Background operator"),
    ("&&", "AND operator"),
    ("`x`", "Backtick pair"),
    ("$(x)", "Substitution pair"),
    ("a b", "Embedded space"),
    ("a\nb", "Embedded newline"),
    ("-x", "Leading dash (option-like)"),
    ("''", "Empty quoted string"),
]

_PATH = [
    ("..", "Parent segment"),
    ("../x", "Relative parent"),
    ("..\\x", "Relative parent, backslash"),
    ("/x", "Absolute path"),
    ("C:\\x", "Drive-letter path"),
    ("%2e%2e", "Encoded parent segment"),
    ("a\x00b", "Embedded NUL"),
    (".", "Current directory"),
    ("", "Empty string"),
    ("x/" * 200, "Very deep path"),
]

_XSS = [
    ("<", "Lone angle bracket"),
    ("<x>", "Unknown tag"),
    ('"', "Double quote"),
    ("'", "Single quote"),
    ("&amp;", "Entity text"),
    ("&", "Lone ampersand"),
    ("x=y", "Attribute-like text"),
    ("%3C", "Encoded angle bracket"),
    ("\\u003c", "Escaped angle bracket"),
    ("canary-xss-0", "Reflection canary"),
]

_SSRF = [
    ("http://localhost.invalid/canary", "Unresolvable host"),
    ("http://127.0.0.1:1/", "Closed local port"),
    ("file:///nonexistent-canary", "Missing local file URL"),
    ("ftp://localhost.invalid/", "Non-HTTP scheme"),
    ("//localhost.invalid/", "Scheme-relative URL"),
    ("http://", "Empty host"),
    ("http://[::1]:1/", "IPv6 closed port"),
    ("", "Empty string"),
    ("not a url", "Not a URL"),
    ("http://localhost.invalid@localhost.invalid/", "Userinfo in URL"),
]

_REDIRECT = [
    ("https://localhost.invalid", "External-looking URL"),
    ("//localhost.invalid", "Scheme-relative URL"),
    ("/relative", "Relative path"),
    ("\\\\localhost.invalid", "Backslash host"),
    ("https:localhost.invalid", "Missing slashes"),
    ("", "Empty string"),
    ("x\r\ny", "Embedded CR/LF"),
    ("javascript:", "Scheme without body"),
    ("%2F%2Flocalhost.invalid", "Encoded slashes"),
    ("https://localhost.invalid.localhost.invalid", "Look-alike host"),
]

_SSTI = [
    ("{{", "Open template delimiter"),
    ("}}", "Close template delimiter"),
    ("${", "Open expression delimiter"),
    ("#{", "Open hash delimiter"),
    ("<%", "Open script delimiter"),
    ("{{x}}", "Empty variable"),
    ("{% %}", "Empty block tag"),
    ("canary-ssti-0", "Reflection canary"),
]

_DESER = [
    ("not-a-serialized-object", "Malformed serialized data"),
    ("", "Empty input"),
    ("\x00\x00\x00\x00", "Zero bytes"),
]

_PAYLOADS: dict[VulnType, list[tuple[str, str]]] = {
    VulnType.SQL_INJECTION: _SQL,
    VulnType.COMMAND_INJECTION: _CMD,
    VulnType.PATH_TRAVERSAL: _PATH,
    VulnType.XSS: _XSS,
    VulnType.SSRF: _SSRF,
    VulnType.OPEN_REDIRECT: _REDIRECT,
    VulnType.SSTI: _SSTI,
    VulnType.INSECURE_DESERIALIZATION: _DESER,
}


def generate_payloads(finding: Finding) -> list[FuzzPayload]:
    """Return inert test probes for a static analysis finding."""
    entries = _PAYLOADS.get(finding.vuln_type, [])
    return [
        FuzzPayload(
            value=val,
            vuln_type=finding.vuln_type,
            description=desc,
            source_finding=finding,
        )
        for val, desc in entries
    ]


def generate_all_payloads(findings: list[Finding]) -> list[FuzzPayload]:
    """Generate probes for a list of findings, deduplicating by vuln_type."""
    seen_types: set[VulnType] = set()
    result: list[FuzzPayload] = []
    for f in findings:
        if f.vuln_type not in seen_types:
            result.extend(generate_payloads(f))
            seen_types.add(f.vuln_type)
    return result
