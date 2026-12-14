"""
Shared file-context classification for suppressing findings in test,
fixture, and vendor files.

Configuration
-------------
INCLUDE_TEST_FILES : bool
    When True, findings in test/fixture paths are reported normally.
    Default False (suppress).
INCLUDE_VENDOR_FILES : bool
    When True, findings in vendor/third-party paths are reported normally.
    Default False (suppress).
"""
from __future__ import annotations

import re

# ── Configuration (future CLI flag hooks) ─────────────────────────────────────

INCLUDE_TEST_FILES: bool = False
INCLUDE_VENDOR_FILES: bool = False

# ── Test path detection ────────────────────────────────────────────────────────

# Single directory-name segments that indicate test code.
# Checked against individual path components so "contest" or "latest"
# are NOT matched.
_TEST_SEGMENTS = frozenset({
    "test", "tests",
    "e2e", "cypress",   # browser end-to-end suites (src-ui/e2e/)
    "spec", "specs",
    "__tests__",
    "it",           # Java integration tests (src/it/)
    "integration",  # common integration-test directory
    "testing",      # e.g. pyspider/testing/
    "unittest", "unittests",   # C/C++ unit-test directories (libhv/unittest/)
    "fuzz", "fuzzing", "fuzzers",  # libFuzzer / OSS-Fuzz harnesses (quickjs/fuzz/)
})

# Single directory-name segments that indicate fixture / mock data.
_FIXTURE_SEGMENTS = frozenset({
    "fixture", "fixtures",
    "mock", "mocks",
    "stub", "stubs",
    "fake", "fakes",
    "testdata", "test_data",
    "sample", "samples",
    "dummy",
    "example", "examples",   # demo / tutorial code, not the shipped product
    ".semgrep",              # semgrep rule tests: samples that are vulnerable on purpose
})

# File-name patterns that identify test files without a dedicated directory.
_TEST_FILENAME_RE = re.compile(
    r"(?:"
    r"Test\.(?:java|kt|groovy)$"            # Java/Kotlin  *Test.java
    r"|Test\.php$"                           # PHP          *Test.php
    r"|_test\.py$"                           # Python       foo_test.py
    r"|(?:^|[\\/])test_[^/\\]+\.py$"        # Python       test_foo.py
    r"|\.test\.[jt]sx?$"                     # JS/TS        *.test.js/ts
    r"|\.spec\.[jt]sx?$"                     # JS/TS        *.spec.js/ts
    r"|(?:^|[\\/])(?:cypress|playwright|jest|vitest|karma|wdio|protractor)\.conf(?:ig)?\.[jt]s$"  # JS/TS test-runner config
    r"|(?:^|[\\/])(?:settings|config|configuration)_(?:test|testing)\.py$"  # Django/Python settings_test.py, configuration_testing.py
    r"|[\\/]settings[\\/]test(?:ing)?\.py$"  # Django       settings/test.py
    r"|_spec\.rb$"                           # Ruby         foo_spec.rb
    r"|_test\.(?:go|rb|c|cc|cpp|cxx)$"       # Go / minitest / C/C++ foo_test.go, foo_test.cc
    r"|(?-i:[a-z0-9_]Tests?\.(?:java|kt|groovy|cs)$)"  # JUnit / xUnit UserTests.cs
    r")",
    re.IGNORECASE,
)


_DOTNET_TEST_PROJECT_RE = re.compile(r"\w\.(?:unit|integration|functional|e2e)?tests?$")


def is_test_path(path: str) -> bool:
    """Return True if *path* resides in a test directory or has a test filename.

    Uses segment-level matching to avoid false positives on names like
    ``ContestController.php`` or ``LatestNews.php``.
    """
    norm = path.replace("\\", "/")
    parts = norm.lower().split("/")
    if any(p in _TEST_SEGMENTS for p in parts):
        return True
    # .NET convention: one test project per product project (NzbDrone.Core.Test/, Foo.UnitTests/)
    if any(_DOTNET_TEST_PROJECT_RE.search(p) for p in parts[:-1]):
        return True
    return bool(_TEST_FILENAME_RE.search(norm))


def is_fixture_path(path: str) -> bool:
    """Return True if *path* resides in a fixture, mock, or stub directory."""
    parts = path.replace("\\", "/").lower().split("/")
    # Doctrine / Symfony convention: src/DataFixtures/, tests/TestFixtures/ …
    if any(p in _FIXTURE_SEGMENTS or p.endswith(("fixture", "fixtures")) for p in parts):
        return True
    # Laravel convention: database/factories/ builds fake model rows for tests and seeding.
    return any(a == "database" and b == "factories" for a, b in zip(parts, parts[1:]))


# ── Vendor / third-party path detection ───────────────────────────────────────

# Unambiguous vendor directory segment names.
_VENDOR_SEGMENTS = frozenset({
    "vendor",
    "node_modules",
    "bower_components",
    "third_party",
    "3rdparty",
    "external",
    "externals",
})

# Known third-party library file-name prefixes/patterns.
_VENDOR_FILENAME_RE = re.compile(
    r"(?:^|[\\/])(?:"
    r"jquery[.\-]|bootstrap[.\-]|html5shiv|modernizr|respond[.\-]|polyfill|"
    r"lodash[.\-]|underscore|backbone|ember|angular|react|vue[.\-]|"
    r"moment[.\-]|chart\.js|d3[.\-]|leaflet|tinymce|ckeditor|codemirror|"
    r"font-awesome|normalize|reset\.css|datatables|select2|popper|prism[.\-]|highlight(?:\.min)?\.js|"
    r"flatpickr|swagger-ui|sortable(?:js)?[.\-]|bootstrap-\w+|jquery-\w+"
    r")",
    re.IGNORECASE,
)


# Minified bundles (`app.min.js`, `site.min.css`) are build output / third-party code.
_MINIFIED_RE = re.compile(r"(?:\.min|[._-]mini)\.(?:js|css)$", re.IGNORECASE)


# A line of JS/CSS that is thousands of characters long is minified build output (a webpack
# chunk, a vendored library concatenated into an app bundle), not reviewed source.  Judged per
# line: a hand-written call such as `eval(data.x)` elsewhere in the same bundle stays reportable.
_MINIFIED_EXTS = (".js", ".mjs", ".cjs", ".css")
_MINIFIED_LINE_LEN = 3000


def is_minified_line(path: str, line: str) -> bool:
    """Return True if *line* of the JS/CSS file *path* is minified code."""
    return len(line) > _MINIFIED_LINE_LEN and path.lower().endswith(_MINIFIED_EXTS)


# A compiler-minified file whose lines stay under the per-line limit (Closure-compiled Google
# libraries wrap at ~500 chars): judged on the file as a whole - big, and almost all of it in long lines.
_MINIFIED_FILE_MIN_CHARS = 20000
_MINIFIED_FILE_LONG_LINE = 200
_MINIFIED_FILE_LONG_SHARE = 0.8


def is_minified_file(path: str, lines: list[str]) -> bool:
    """Return True if the JS/CSS file *path* (given as *lines*) is machine-minified build output."""
    if not path.lower().endswith(_MINIFIED_EXTS):
        return False
    total = sum(len(l) for l in lines)
    if total < _MINIFIED_FILE_MIN_CHARS:
        return False
    long_chars = sum(len(l) for l in lines if len(l) > _MINIFIED_FILE_LONG_LINE)
    return long_chars >= _MINIFIED_FILE_LONG_SHARE * total


# Composer installs packages as <vendor-dir>/<vendor>/<package>/...; a project may set the
# vendor-dir to `lib` (FreshRSS: lib/phpmailer/phpmailer/src/, lib/simplepie/simplepie/src/).
_COMPOSER_LIB_RE = re.compile(r"(?:^|/)lib/[^/]+/[^/]+/(?:src|compat|library|lib)/.+\.php$", re.IGNORECASE)


def is_vendor_file(path: str) -> bool:
    """Return True if *path* is a third-party vendor or library file."""
    norm = path.replace("\\", "/")
    parts = norm.lower().split("/")
    if any(p in _VENDOR_SEGMENTS for p in parts):
        return True
    if _COMPOSER_LIB_RE.search(norm):
        return True
    return bool(_VENDOR_FILENAME_RE.search(norm) or _MINIFIED_RE.search(norm))


# ── Combined classifier ────────────────────────────────────────────────────────

def classify_file_context(path: str) -> dict:
    """Return a classification dict describing the nature of *path*.

    Returns
    -------
    {
        "is_test":    bool,
        "is_fixture": bool,
        "is_vendor":  bool,
        "reason":     "vendor_path" | "fixture_path" | "test_path" | None,
    }

    ``reason`` is the primary suppression reason in priority order:
    vendor > fixture > test.
    """
    vendor = is_vendor_file(path)
    fixture = is_fixture_path(path)
    test = is_test_path(path)

    if vendor:
        reason: str | None = "vendor_path"
    elif fixture:
        reason = "fixture_path"
    elif test:
        reason = "test_path"
    else:
        reason = None

    return {
        "is_test": test,
        "is_fixture": fixture,
        "is_vendor": vendor,
        "reason": reason,
    }


_RUST_TEST_ATTR_RE = re.compile(r"^\s*#\[(?:cfg\(test\)|test|tokio::test(?:\([^)]*\))?)\]")
_RUST_TEST_MOD_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
_RUST_STRIP_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)\'|//.*')


def rust_test_lines(content: str) -> set[int]:
    """1-based line numbers inside ``#[cfg(test)]`` items and ``#[test]`` functions of a Rust file."""
    lines = content.splitlines()
    out: set[int] = set()
    i = 0
    n = len(lines)
    while i < n:
        if not _RUST_TEST_ATTR_RE.match(lines[i]):
            i += 1
            continue
        start = i
        if "cfg(test)" in lines[i] and not lines[i].startswith(" "):
            nxt = next((l for l in lines[i + 1:] if not l.lstrip().startswith("#[")), "")
            if _RUST_TEST_MOD_RE.match(nxt):
                out.update(range(i + 1, n + 1))  # a top-level `#[cfg(test)] mod` runs to the end of the file
                break
        depth = 0
        seen_brace = False
        j = i
        while j < n:
            code = _RUST_STRIP_RE.sub("", lines[j])
            if not _RUST_TEST_ATTR_RE.match(lines[j]):
                for ch in code:
                    if ch == "{":
                        depth += 1
                        seen_brace = True
                    elif ch == "}":
                        depth -= 1
            if seen_brace and depth <= 0:
                break
            if not seen_brace and j > start and code.rstrip().endswith(";"):
                break
            j += 1
        out.update(range(start + 1, min(j, n - 1) + 2))
        i = j + 1
    return out
