import re
import threading

from vulnscanner.analyzers.ast_python import get_cross_file_contents
from vulnscanner.analyzers.base import BaseAnalyzer
from vulnscanner.models import Finding, Severity, VulnType

_CSRF = VulnType.CSRF

# ── Django ──────────────────────────────────────────────────────────────────────
# @csrf_exempt on a view that handles state-changing requests
_DJANGO_EXEMPT_RE = re.compile(r'@\s*csrf_exempt', re.IGNORECASE)

# Django form missing {% csrf_token %} — POST form without token tag
_DJANGO_FORM_RE  = re.compile(r'<form[^>]*method\s*=\s*["\']post["\'][^>]*>', re.IGNORECASE)
_DJANGO_TOKEN_RE = re.compile(r'\{%[-\s]*csrf_token[-\s]*%\}', re.IGNORECASE)

# Any other per-form token: Flask-WTF {{ form.csrf_token }} / hidden_tag(), Jinja csrftoken(),
# Rails authenticity_token, an <input name="_xsrf"> ... anywhere inside the same <form>.
_FORM_END_RE = re.compile(r'</form\s*>', re.IGNORECASE)
_FORM_TOKEN_RE = re.compile(
    r'csrf|xsrf|authenticity_token|hidden_tag\s*\(|\bform\.nonce\b|name\s*=\s*["\']nonce["\']',
    re.IGNORECASE)

# Thymeleaf renders a hidden CSRF input into every `th:action` form while Spring Security is on.
_THYMELEAF_ACTION_RE = re.compile(r'\bth:action\s*=', re.IGNORECASE)

# Project-wide token check: a hook that compares a session-stored token with the token sent in the
# form body or a request header and aborts on mismatch (session["nonce"] != request.form.get("nonce")).
_SESSION_TOKEN_CHECK_RE = re.compile(
    r'session\s*(?:\[|\.get\()\s*["\'](?:nonce|_?csrf\w*|_?xsrf\w*)["\']\s*[\])]?\s*!=\s*'
    r'request\.(?:form|headers)(?:\.get\(|\[)',
    re.IGNORECASE)

# Header-based CSRF defence (Fetch-Metadata / Origin check, Go's http.CrossOriginProtection):
# needs no token in the form, so a project that implements it is not exposed form by form.
_HEADER_DEFENCE_EXTS = (".py", ".js", ".ts", ".go", ".rb", ".php", ".java", ".cs")
_header_defence_local = threading.local()


def _project_has_header_csrf_defence() -> bool:
    """True when some source file of the project checks Sec-Fetch-Site as a CSRF/cross-origin guard."""
    contents = get_cross_file_contents()
    if not contents:
        return False
    cached = getattr(_header_defence_local, "entry", None)
    if cached is not None and cached[0] is contents:
        return cached[1]
    found = False
    for path, text in contents.items():
        if not path.endswith(_HEADER_DEFENCE_EXTS):
            continue
        low = text.lower()
        if "sec-fetch-site" in low and ("csrf" in low or "cross-origin" in low or "crossorigin" in low):
            found = True
            break
        if path.endswith(".py") and _SESSION_TOKEN_CHECK_RE.search(text):
            found = True
            break
    _header_defence_local.entry = (contents, found)
    return found


# ── Flask / Werkzeug ─────────────────────────────────────────────────────────────
# WTForms CSRF disabled: app.config['WTF_CSRF_ENABLED'] = False
_FLASK_CSRF_OFF_RE = re.compile(
    r'WTF_CSRF_ENABLED\s*[=:]\s*False',
    re.IGNORECASE,
)

# CSRFProtect not initialised but flask-wtf is imported
_FLASK_NO_PROTECT_RE = re.compile(
    r'from\s+flask_wtf(?:\.csrf)?\s+import\b(?!.*CSRFProtect)',
    re.IGNORECASE,
)

# ── Express / Node ───────────────────────────────────────────────────────────────
# csurf / csrf npm package not used while express-session is present
_EXPRESS_SESSION_RE = re.compile(r'require\s*\(\s*["\']express-session["\']', re.IGNORECASE)
_EXPRESS_CSRF_RE    = re.compile(r'require\s*\(\s*["\'](?:csurf|csrf)["\']', re.IGNORECASE)

# ── Spring (Java) ────────────────────────────────────────────────────────────────
# .csrf().disable() in Spring Security config
_SPRING_CSRF_DISABLE_RE = re.compile(
    r'\.csrf\s*\(\s*\)\s*\.disable\s*\(\s*\)',
    re.IGNORECASE,
)

# ── Ruby on Rails ────────────────────────────────────────────────────────────────
# skip_before_action :verify_authenticity_token
_RAILS_SKIP_RE = re.compile(
    r'skip_before_action\s+:verify_authenticity_token',
    re.IGNORECASE,
)
# protect_from_forgery with: :null_session or :exception disabled
_RAILS_NULL_SESSION_RE = re.compile(
    r'protect_from_forgery\s+with:\s*:null_session',
    re.IGNORECASE,
)

# ── PHP ──────────────────────────────────────────────────────────────────────────
# Laravel: ->withoutMiddleware(VerifyCsrfToken::class)
_LARAVEL_SKIP_RE = re.compile(
    r'withoutMiddleware\s*\(\s*(?:VerifyCsrfToken|\\\\App\\\\Http\\\\Middleware\\\\VerifyCsrfToken)',
    re.IGNORECASE,
)

_GUARD = re.compile(
    r'csrf_exempt|WTF_CSRF|csrf\(\)|\.csrf\(\)|verify_authenticity_token'
    r'|VerifyCsrfToken|csurf|<form[^>]*method'
    r'|protect_from_forgery|express-session',
    re.IGNORECASE,
)


# A view that never looks at the logged-in user / session has no ambient credentials for a
# cross-site request to ride on (webhooks, token- or signature-authenticated APIs).
_SESSION_USE_RE = re.compile(
    r"request\.user|login_required|permission_required|user_passes_test|is_authenticated"
    r"|request\.session|LoginRequired|IsAuthenticated|@staff_member_required",
)


def _view_uses_session(lines: list[str], lineno: int) -> bool:
    """True if the view decorated at 1-based *lineno* touches the session / current user."""
    start = max(0, lineno - 4)
    seg: list[str] = []
    seen_def = False
    for text in lines[start: lineno + 120]:
        is_def = bool(re.match(r"\s*(?:async\s+)?(?:def|class)\s", text))
        if seen_def and re.match(r"(?:@|def\s|async\s+def\s|class\s)", text):
            break                      # next top-level definition / decorator
        seen_def = seen_def or is_def
        seg.append(text)
    return bool(_SESSION_USE_RE.search("\n".join(seg)))


# CSRF forges a request that the browser authenticates with a cookie it holds.  A Rails controller that skips the
# token check and ALSO skips authentication for the same actions (a webhook that checks a secret in the URL or
# body) has no such cookie-based authority to forge.
_RAILS_SKIP_AUTH_RE = re.compile(
    r"skip_before_(?:action|filter)\s+:(?:authenticate\w*|require_(?:login|user|authentication)\w*|verify_user\w*)")
_RAILS_SKIP_OPTS_RE = re.compile(r"^\s*skip_before_(?:action|filter)\s+:\w+[!?]?\s*,?\s*")


def _rails_skip_has_no_authentication(lines: list[str], skip_line: str) -> bool:
    """True when another `skip_before_action :authenticate...` line has the same options (`only:` / `except:`)."""
    want = _RAILS_SKIP_OPTS_RE.sub("", skip_line.strip()).strip()
    for other in lines:
        if not other.lstrip().startswith("#") and _RAILS_SKIP_AUTH_RE.search(other) and _RAILS_SKIP_OPTS_RE.sub("", other.strip()).strip() == want:
            return True
    return False

class CSRFAnalyzer(BaseAnalyzer):
    supported_extensions = (
        ".py", ".html", ".js", ".ts", ".java", ".rb", ".php",
    )

    def analyze(self, file_path: str, content: str, repo_url: str = "") -> list[Finding]:
        if not _GUARD.search(content):
            return []

        findings: list[Finding] = []
        lines = content.splitlines()

        for lineno, line in enumerate(lines, 1):
            if self._is_comment(line):
                continue
            stripped = line.strip()

            # Django: @csrf_exempt decorator
            if file_path.endswith(".py") and _DJANGO_EXEMPT_RE.search(line):
                if _view_uses_session(lines, lineno):
                    findings.append(self._make(
                        "CSRF-001", Severity.HIGH,
                        "Django @csrf_exempt disables CSRF protection on this view",  # vulnscanner: ignore[CSRF-001]
                        file_path, lineno, stripped, lines, repo_url,
                    ))
                else:
                    f = self._make(
                        "CSRF-001", Severity.LOW,
                        "Django @csrf_exempt on a view that does not use the session or current user "  # vulnscanner: ignore[CSRF-001]
                        "[low_reach: token/signature-authenticated endpoints are not CSRF targets]",
                        file_path, lineno, stripped, lines, repo_url,
                    )
                    f.taint_status, f.confidence = "unknown", 0.3
                    findings.append(f)

            # Django HTML template: POST form without {% csrf_token %}
            if file_path.endswith((".html", ".htm")) and _DJANGO_FORM_RE.search(line):
                # The form's own markup (to its closing tag; at most 200 lines) must carry a token
                tail = "\n".join(lines[lineno - 1: lineno + 199])
                end = _FORM_END_RE.search(tail)
                window = tail[: end.end()] if end else "\n".join(lines[lineno - 1: lineno + 10])
                if not (_DJANGO_TOKEN_RE.search(window) or _FORM_TOKEN_RE.search(window)
                        or _THYMELEAF_ACTION_RE.search(window)
                        or _project_has_header_csrf_defence()):
                    findings.append(self._make(
                        "CSRF-002", Severity.HIGH,
                        "HTML POST form missing {% csrf_token %} — CSRF protection absent",
                        file_path, lineno, stripped, lines, repo_url,
                    ))

            # Flask/WTForms: CSRF disabled in config
            if file_path.endswith(".py") and _FLASK_CSRF_OFF_RE.search(line):
                findings.append(self._make(
                    "CSRF-003", Severity.HIGH,
                    "Flask-WTF CSRF protection explicitly disabled (WTF_CSRF_ENABLED = False)",  # vulnscanner: ignore[CSRF-003]
                    file_path, lineno, stripped, lines, repo_url,
                ))

            # Spring Security: .csrf().disable()
            if file_path.endswith(".java") and _SPRING_CSRF_DISABLE_RE.search(line):
                findings.append(self._make(
                    "CSRF-004", Severity.HIGH,
                    "Spring Security CSRF protection disabled via .csrf().disable()",
                    file_path, lineno, stripped, lines, repo_url,
                ))

            # Rails: skip_before_action :verify_authenticity_token
            if (file_path.endswith(".rb") and _RAILS_SKIP_RE.search(line)
                    and not _rails_skip_has_no_authentication(lines, line)):
                findings.append(self._make(
                    "CSRF-005", Severity.HIGH,
                    "Rails skips CSRF token verification — all actions in this controller are unprotected",
                    file_path, lineno, stripped, lines, repo_url,
                ))

            # Rails: protect_from_forgery with: :null_session
            if file_path.endswith(".rb") and _RAILS_NULL_SESSION_RE.search(line):
                findings.append(self._make(
                    "CSRF-006", Severity.MEDIUM,
                    "Rails protect_from_forgery uses :null_session — API endpoints may accept forged requests",
                    file_path, lineno, stripped, lines, repo_url,
                ))

            # Laravel: withoutMiddleware(VerifyCsrfToken)
            if file_path.endswith(".php") and _LARAVEL_SKIP_RE.search(line):
                findings.append(self._make(
                    "CSRF-007", Severity.HIGH,
                    "Laravel route bypasses VerifyCsrfToken middleware",
                    file_path, lineno, stripped, lines, repo_url,
                ))

        # Express: session used but no csrf middleware required in same file
        if file_path.endswith((".js", ".ts")):
            if _EXPRESS_SESSION_RE.search(content) and not _EXPRESS_CSRF_RE.search(content):
                findings.append(self._make(
                    "CSRF-008", Severity.MEDIUM,
                    "Express session used without csurf/csrf middleware in this file — verify CSRF protection is configured",
                    file_path, 1, lines[0].strip() if lines else "", lines, repo_url,
                ))

        return findings

    def _make(
        self, rule_id: str, severity: Severity, description: str,
        file_path: str, lineno: int, stripped: str,
        lines: list[str], repo_url: str,
    ) -> Finding:
        return Finding(
            vuln_type=_CSRF,
            severity=severity,
            file_path=file_path,
            line_number=lineno,
            line_content=stripped,
            description=description,
            rule_id=rule_id,
            repo_url=repo_url,
            snippet=self._extract_snippet(lines, lineno),
        )
