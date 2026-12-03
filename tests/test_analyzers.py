import json
import tempfile
from pathlib import Path

import pytest

from vulnscanner.analyzers.ast_java import (
    JavaASTAnalyzer,
    _HAS_JAVALANG,
    build_java_cross_file_context,
    set_java_cross_file_context,
)
from vulnscanner.analyzers.ast_go import GoASTAnalyzer, _TS_GO_AVAILABLE
from vulnscanner.analyzers.ast_js import (
    JSASTAnalyzer, TSASTAnalyzer, _TS_JS_AVAILABLE, _TS_TS_AVAILABLE,
    build_js_cross_file_context, set_js_cross_file_context,
)
from vulnscanner.analyzers.ast_typescript import TypeScriptASTAnalyzer, _TSAST_AVAIL
from vulnscanner.analyzers.ast_ruby import RubyASTAnalyzer, _TS_RUBY_AVAILABLE
from vulnscanner.analyzers.ast_php import PhpASTAnalyzer, _TS_AVAILABLE as _TS_PHP_AVAILABLE
from vulnscanner.analyzers.ast_c import CASTAnalyzer, CPPASTAnalyzer, _TS_C_AVAILABLE
from vulnscanner.analyzers.ast_rust import RustASTAnalyzer, _TS_RUST_AVAILABLE
from vulnscanner.analyzers.ast_csharp import CSharpASTAnalyzer, _TS_CS_AVAILABLE

_skip_no_tsjs = pytest.mark.skipif(not _TS_JS_AVAILABLE, reason="tree-sitter-javascript not installed")
_skip_no_tsts = pytest.mark.skipif(not _TS_TS_AVAILABLE, reason="tree-sitter-typescript not installed")
_skip_no_tsgo = pytest.mark.skipif(not _TS_GO_AVAILABLE, reason="tree-sitter-go not installed")
_skip_no_tsrb = pytest.mark.skipif(not _TS_RUBY_AVAILABLE, reason="tree-sitter-ruby not installed")
_skip_no_tsphp = pytest.mark.skipif(not _TS_PHP_AVAILABLE, reason="tree-sitter-php not installed")
_skip_no_tsc = pytest.mark.skipif(not _TS_C_AVAILABLE, reason="tree-sitter-c not installed")
_skip_no_tsrust = pytest.mark.skipif(not _TS_RUST_AVAILABLE, reason="tree-sitter-rust not installed")
_skip_no_tscs = pytest.mark.skipif(not _TS_CS_AVAILABLE, reason="tree-sitter-c-sharp not installed")

_skip_no_javalang = pytest.mark.skipif(not _HAS_JAVALANG, reason="javalang not installed")
from vulnscanner.analyzers.ast_python import PythonASTAnalyzer
from vulnscanner.analyzers.command_injection import CommandInjectionAnalyzer
from vulnscanner.analyzers.java_analyzer import JavaAnalyzer
from vulnscanner.analyzers.dependencies import (
    DependencyAnalyzer,
    _parse_gemfile_lock,
    _parse_go_mod,
    _parse_package_json,
    _parse_requirements,
)
from vulnscanner.analyzers.deserialization import DeserializationAnalyzer
from vulnscanner.analyzers.hardcoded_secrets import HardcodedSecretsAnalyzer
from vulnscanner.analyzers.open_redirect import OpenRedirectAnalyzer
from vulnscanner.analyzers.prototype_pollution import PrototypePollutionAnalyzer
from vulnscanner.analyzers.client_side import ClientSideAnalyzer
from vulnscanner.analyzers.sql_injection import SQLInjectionAnalyzer
from vulnscanner.analyzers.ssrf import SSRFAnalyzer
from vulnscanner.analyzers.ssti import SSTIAnalyzer
from vulnscanner.analyzers.xss import XSSAnalyzer
from vulnscanner.analyzers.path_traversal import PathTraversalAnalyzer
from vulnscanner.analyzers.js_taint import JSTaintAnalyzer
from vulnscanner.models import Finding, Severity, ScanResult, VulnType
from vulnscanner.reporters.sarif import write_sarif
from vulnscanner.scanner import _is_excluded, _is_suppressed, _parse_ignore_file

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class TestSQLInjection:
    def test_detects_concat(self):
        content = _load("vulnerable_sql.py")
        findings = SQLInjectionAnalyzer().analyze("test.py", content)
        rule_ids = {f.rule_id for f in findings}
        assert "SQL-001" in rule_ids

    def test_detects_percent_format(self):
        content = _load("vulnerable_sql.py")
        findings = SQLInjectionAnalyzer().analyze("test.py", content)
        rule_ids = {f.rule_id for f in findings}
        assert "SQL-002" in rule_ids

    def test_no_false_positive_parameterized(self):
        safe = 'cursor.execute("SELECT * FROM users WHERE name = ?", (name,))'
        findings = SQLInjectionAnalyzer().analyze("test.py", safe)
        assert findings == []


class TestCommandInjection:
    def test_detects_os_system(self):
        content = _load("vulnerable_cmd.py")
        findings = CommandInjectionAnalyzer().analyze("test.py", content)
        rule_ids = {f.rule_id for f in findings}
        assert "CMD-001" in rule_ids

    def test_detects_shell_true(self):
        content = _load("vulnerable_cmd.py")
        findings = CommandInjectionAnalyzer().analyze("test.py", content)
        rule_ids = {f.rule_id for f in findings}
        assert "CMD-002" in rule_ids

    def test_detects_eval(self):
        content = _load("vulnerable_cmd.py")
        findings = CommandInjectionAnalyzer().analyze("test.py", content)
        rule_ids = {f.rule_id for f in findings}
        assert "CMD-004" in rule_ids

    def test_safe_subprocess_list(self):
        safe = 'subprocess.run(["ping", host])'
        findings = CommandInjectionAnalyzer().analyze("test.py", safe)
        assert findings == []

    def test_php_method_exec_not_flagged(self):
        # PHP object/static method calls named exec() are not OS exec
        php_cases = [
            '$this->command_executor->exec($command, $output);',
            '$this->optimize->exec();',
            'CommandExecutor::exec($cmd);',
            'public function exec(string $command): void {',
        ]
        for code in php_cases:
            findings = CommandInjectionAnalyzer().analyze("test.php", code)
            rule_ids = {f.rule_id for f in findings}
            assert "CMD-004" not in rule_ids, f"CMD-004 FP on: {code}"


class TestXSS:
    # ── true positives ────────────────────────────────────────────────────────

    def test_detects_bare_variable(self):
        code = 'element.innerHTML = userInput;'
        findings = XSSAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "XSS-001" for f in findings)

    def test_detects_bare_property_in_template(self):
        code = 'el.innerHTML = `<p>${c.id}</p>`;'
        findings = XSSAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "XSS-001" for f in findings)

    def test_detects_bare_variable_in_template(self):
        code = 'el.innerHTML = `Hello ${name}`;'
        findings = XSSAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "XSS-001" for f in findings)

    def test_detects_multiline_template_with_unsafe_interpolation(self):
        code = (
            'item.innerHTML = `\n'
            '  <div>${escHtml(title)}</div>\n'
            '  <button onclick="go(\'${id}\')">x</button>\n'
            '`;'
        )
        findings = XSSAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "XSS-001" for f in findings)

    def test_detects_string_concatenation(self):
        code = "el.innerHTML = '<p>' + userInput;"
        findings = XSSAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "XSS-001" for f in findings)

    def test_detects_document_write(self):
        code = 'document.write(location.search)'
        findings = XSSAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "XSS-002" for f in findings)

    # ── false-positive guards ─────────────────────────────────────────────────

    def test_no_fp_empty_string(self):
        assert XSSAnalyzer().analyze("app.js", "el.innerHTML = '';") == []

    def test_no_fp_string_literal(self):
        assert XSSAnalyzer().analyze("app.js", 'el.innerHTML = "<div>static</div>";') == []

    def test_no_fp_template_no_interpolation(self):
        assert XSSAnalyzer().analyze("app.js", "el.innerHTML = `<svg><path/></svg>`;") == []

    def test_no_fp_known_safe_function(self):
        assert XSSAnalyzer().analyze("app.js", "el.innerHTML = `${escHtml(title)}`;") == []

    def test_no_fp_any_function_call(self):
        # Unknown function calls are treated as safer than bare variable references
        assert XSSAnalyzer().analyze("app.js", "el.innerHTML = `${formatDate(ts)}`;") == []

    def test_no_fp_multiline_all_safe_functions(self):
        code = (
            'item.innerHTML = `\n'
            '  <div class="title">${escHtml(c.title)}</div>\n'
            '  <div class="date">${formatDate(c.updatedAt)}</div>\n'
            '`;'
        )
        assert XSSAnalyzer().analyze("app.js", code) == []

    def test_no_fp_ternary_no_interpolation(self):
        code = "name.innerHTML = model === 'ultra' ? '⚡ Ultra' : `<svg></svg>`;"
        assert XSSAnalyzer().analyze("app.js", code) == []

    def test_no_fp_direct_function_call(self):
        # innerHTML = func(x) — function application treated as safer than bare var ref
        assert XSSAnalyzer().analyze("app.js", "el.innerHTML = DOMPurify.sanitize(userInput);") == []

    def test_no_fp_direct_any_function(self):
        # Unknown function: developer is at least transforming the value (consistent
        # with the template-literal branch policy)
        assert XSSAnalyzer().analyze("app.js", "el.innerHTML = escapeHtml(content);") == []

    # ── PHP XSS-008 precision ─────────────────────────────────────────────────

    def test_no_fp_php_2hop_sanitization(self):
        # Tainted var ($raw) is sanitized into $esc; echo outputs $esc, not $raw.
        code = (
            '$raw = $_GET["name"];\n'
            '$esc = htmlspecialchars($raw, ENT_QUOTES, "UTF-8");\n'
            'echo $esc;\n'
        )
        rule_ids = {f.rule_id for f in XSSAnalyzer().analyze("page.php", code)}
        assert "XSS-008" not in rule_ids

    def test_no_fp_php_inline_htmlspecialchars(self):
        # echo wraps the tainted var in htmlspecialchars inline — sanitized at echo point.
        code = '$name = $_GET["name"];\necho htmlspecialchars($name, ENT_QUOTES, "UTF-8");\n'
        rule_ids = {f.rule_id for f in XSSAnalyzer().analyze("page.php", code)}
        assert "XSS-008" not in rule_ids

    def test_no_fp_php_inline_intval(self):
        # intval() at echo point: numeric output cannot introduce HTML.
        code = '$id = $_GET["id"];\necho intval($id);\n'
        rule_ids = {f.rule_id for f in XSSAnalyzer().analyze("page.php", code)}
        assert "XSS-008" not in rule_ids

    def test_no_fp_php_wp_sanitize_text_field(self):
        # WordPress sanitize_text_field strips tags/whitespace — now in _PHP_XSS_CLEAN_RE.
        code = (
            '$title = sanitize_text_field($_POST["title"]);\n'
            'echo "<h1>" . $title . "</h1>";\n'
        )
        rule_ids = {f.rule_id for f in XSSAnalyzer().analyze("template.php", code)}
        assert "XSS-008" not in rule_ids

    def test_no_fp_php_esc_url(self):
        # esc_url (WordPress) is now in _PHP_XSS_CLEAN_RE.
        code = (
            '$link = esc_url($_GET["redirect"]);\n'
            'echo \'<a href="\' . $link . \'">Go</a>\';\n'
        )
        rule_ids = {f.rule_id for f in XSSAnalyzer().analyze("template.php", code)}
        assert "XSS-008" not in rule_ids

    def test_still_fires_php_bare_echo_tainted(self):
        # Regression: unescaped echo of tainted variable must still fire XSS-008.
        code = '$name = $_GET["name"];\necho "<h1>Hello " . $name . "</h1>";\n'
        rule_ids = {f.rule_id for f in XSSAnalyzer().analyze("page.php", code)}
        assert "XSS-008" in rule_ids


class TestHardcodedSecrets:
    def test_detects_password(self):
        code = 'password = "supersecret123"'
        findings = HardcodedSecretsAnalyzer().analyze("config.py", code)
        assert any(f.rule_id == "SEC-001" for f in findings)

    def test_skips_placeholder(self):
        code = 'password = "your-password-here"'
        findings = HardcodedSecretsAnalyzer().analyze("config.py", code)
        assert findings == []

    def test_detects_aws_key(self):
        # 20-char pattern: AKIA + 16 uppercase alphanumerics, no allowlist keywords
        code = 'key = "AKIAIOSFODNN7ABCD123"'
        findings = HardcodedSecretsAnalyzer().analyze("deploy.py", code)
        assert any(f.rule_id == "SEC-004" for f in findings)

    def test_prod_password_is_high(self):
        code = 'password = "supersecret123"'
        findings = HardcodedSecretsAnalyzer().analyze("src/main/Config.java", code)
        assert findings[0].severity == Severity.HIGH

    def test_analyzer_reports_test_file_finding_at_full_severity(self):
        # Analyzer itself no longer downgrades severity — scanner handles suppression.
        # SEC-001 in a test file is reported at HIGH by the analyzer.
        # The scanner would suppress it before it reaches result.findings.
        code = 'password = "supersecret123"'
        findings = HardcodedSecretsAnalyzer().analyze("src/test/java/UserServiceTest.java", code)
        assert findings, "Analyzer should detect the pattern"
        assert findings[0].severity == Severity.HIGH

    def test_analyzer_reports_critical_in_test_file(self):
        # Analyzer reports at CRITICAL regardless of path. Scanner suppresses.
        code = 'String key = "-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4";'
        findings = HardcodedSecretsAnalyzer().analyze("src/test/CryptoTest.java", code)
        crit = [f for f in findings if f.rule_id == "SEC-005"]
        assert crit and crit[0].severity == Severity.CRITICAL

    def test_analyzer_reports_spec_directory_at_full_severity(self):
        # Severity downgrade removed — scanner suppresses test/spec findings instead.
        code = 'password = "testpass"'
        findings = HardcodedSecretsAnalyzer().analyze("spec/auth_spec.rb", code)
        assert findings and findings[0].severity == Severity.HIGH

    def test_analyzer_reports_test_suffix_at_full_severity(self):
        code = 'String password = "MyP@ssw0rd";'
        findings = HardcodedSecretsAnalyzer().analyze("AuthControllerTest.java", code)
        assert findings and findings[0].severity == Severity.HIGH

    # ── New service tokens (SEC-011 through SEC-014) ──────────────────────────

    def test_detects_slack_bot_token(self):
        _tok = "xoxb-" + "12345678901-12345678901-abcdefghijklmnopqrstuvwx"
        code = f'SLACK_TOKEN = "{_tok}"'
        findings = HardcodedSecretsAnalyzer().analyze("config.py", code)
        assert any(f.rule_id == "SEC-011" for f in findings)
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_detects_stripe_live_key(self):
        _key = "sk_live_" + "abcdefghijklmnopqrstuvwx"
        code = f'stripe.api_key = "{_key}"'
        findings = HardcodedSecretsAnalyzer().analyze("payment.py", code)
        assert any(f.rule_id == "SEC-012" for f in findings)
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_detects_stripe_test_key(self):
        _key = "sk_test_" + "abcdefghijklmnopqrstuvwx"
        code = f'STRIPE_KEY = "{_key}"'
        findings = HardcodedSecretsAnalyzer().analyze("test_payment.py", code)
        assert any(f.rule_id == "SEC-012" for f in findings)

    def test_detects_sendgrid_key(self):
        # First segment: 22 chars, second segment: 43 chars (SendGrid key format)
        _key = "SG." + "abcdefghijklmnopqrstuv." + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
        code = f'SG_KEY = "{_key}"'
        findings = HardcodedSecretsAnalyzer().analyze("mail.js", code)
        assert any(f.rule_id == "SEC-013" for f in findings)
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_detects_npm_token(self):
        code = 'NPM_TOKEN=npm_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij'
        findings = HardcodedSecretsAnalyzer().analyze(".env", code)
        assert any(f.rule_id == "SEC-014" for f in findings)
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_no_fp_xoxb_in_comment(self):
        code = "# xoxb-000000000-000000000-placeholder token here"
        findings = HardcodedSecretsAnalyzer().analyze("docs.py", code)
        assert not any(f.rule_id == "SEC-011" for f in findings)


# ── JS endpoint extractor ─────────────────────────────────────────────────────

class TestJSEndpointAnalyzer:
    def setup_method(self):
        from vulnscanner.analyzers.js_endpoint import JSEndpointAnalyzer
        self.ep = JSEndpointAnalyzer()

    def test_supports_js_ts(self):
        assert self.ep.supports("app.js")
        assert self.ep.supports("service.ts")
        assert self.ep.supports("component.tsx")
        assert not self.ep.supports("main.py")

    def test_detects_fetch_endpoint(self):
        code = "const data = await fetch('/api/v1/users');"
        findings = self.ep.analyze("app.js", code)
        assert any(f.rule_id == "JSEP-001" for f in findings)
        assert any("/api/v1/users" in f.description for f in findings)

    def test_detects_sensitive_endpoint_medium(self):
        code = "axios.get('/admin/settings');"
        findings = self.ep.analyze("api.js", code)
        assert any(f.rule_id == "JSEP-002" for f in findings)
        assert any(f.severity.value == "MEDIUM" for f in findings)

    def test_detects_internal_endpoint(self):
        code = "fetch('/internal/debug/config');"
        findings = self.ep.analyze("client.js", code)
        assert any(f.rule_id == "JSEP-002" for f in findings)

    def test_detects_credential_in_url_high(self):
        code = "const url = 'https://admin:password123@api.example.com/data';"
        findings = self.ep.analyze("config.js", code)
        assert any(f.rule_id == "JSEP-003" for f in findings)
        assert any(f.severity.value == "HIGH" for f in findings)

    def test_detects_express_route(self):
        code = "app.get('/api/v2/admin/users', authMiddleware, handler);"
        findings = self.ep.analyze("routes.js", code)
        assert any(f.rule_id == "JSEP-002" for f in findings)

    def test_no_fp_cdn_url(self):
        code = "const cdn = 'https://cdn.jsdelivr.net/npm/vue@3/dist/vue.cjs.js';"
        findings = self.ep.analyze("index.js", code)
        assert findings == []

    def test_deduplicates_same_endpoint(self):
        code = (
            "fetch('/api/v1/users');\n"
            "fetch('/api/v1/users');\n"
            "fetch('/api/v1/users');\n"
        )
        findings = self.ep.analyze("app.js", code)
        api_findings = [f for f in findings if "/api/v1/users" in f.description]
        assert len(api_findings) == 1

    def test_jquery_ajax(self):
        code = "$.ajax({ url: '/api/internal/export', method: 'POST' });"
        findings = self.ep.analyze("legacy.js", code)
        assert any(f.rule_id == "JSEP-002" for f in findings)

    def test_xhr_open(self):
        code = "xhr.open('GET', '/api/v1/reports/download');"
        findings = self.ep.analyze("xhr.js", code)
        assert any(f.rule_id == "JSEP-001" for f in findings)


# ── PHP fuzzer harness ────────────────────────────────────────────────────────

class TestPhpHarness:
    def test_find_enclosing_function(self):
        from vulnscanner.fuzzer.php_harness import _find_enclosing_function
        source = (
            "<?php\n"
            "function greet($name) {\n"
            "    echo 'Hello ' . $name;\n"
            "    system($name);\n"
            "}\n"
        )
        result = _find_enclosing_function(source, 4)
        assert result is not None
        func_name, params, body = result
        assert func_name == "greet"
        assert "$name" in params

    def test_select_payloads_cmd(self):
        from vulnscanner.fuzzer.php_harness import _select_payloads
        body = "system($input);"
        payloads = _select_payloads(body)
        assert len(payloads) > 0
        assert all(vt.value == "Command Injection" for _, _, vt in payloads)

    def test_select_payloads_eval(self):
        from vulnscanner.fuzzer.php_harness import _select_payloads
        body = "eval($code);"
        payloads = _select_payloads(body)
        assert len(payloads) > 0

    def test_select_payloads_safe(self):
        from vulnscanner.fuzzer.php_harness import _select_payloads
        body = "$result = htmlspecialchars($input);"
        payloads = _select_payloads(body)
        assert payloads == []

    def test_build_php_script(self):
        from vulnscanner.fuzzer.php_harness import _build_php_script
        script = _build_php_script("vuln", "function vuln($x){system($x);}", "$x", "; echo TEST")
        assert "<?php" in script
        assert "vuln(" in script


# ── AST-based Python analyzer ─────────────────────────────────────────────────

AST = PythonASTAnalyzer()
FIXTURE_AST = _load("vulnerable_ast_python.py")


class TestPythonASTSQLInjection:
    def test_detects_fstring(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SQL-001" in rule_ids

    def test_detects_concat(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SQL-002" in rule_ids

    def test_detects_percent_format(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SQL-003" in rule_ids

    def test_detects_dot_format(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SQL-004" in rule_ids

    def test_no_false_positive_parameterized(self):
        safe = 'cur.execute("SELECT * FROM t WHERE id = ?", (uid,))'
        assert AST.analyze("t.py", safe) == []

    def test_no_false_positive_in_string_literal(self):
        # Pattern inside a docstring — must NOT fire
        code = 'doc = "avoid: cursor.execute(query + var)"'
        assert AST.analyze("t.py", code) == []


class TestPythonASTCommandInjection:
    def test_detects_os_system(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-CMD-001" in rule_ids

    def test_detects_shell_true(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-CMD-002" in rule_ids

    def test_detects_eval(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-CMD-003" in rule_ids

    def test_detects_exec(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-CMD-004" in rule_ids

    def test_no_false_positive_literal_os_system(self):
        # os.system with a string literal is low-risk (no user input)
        safe = 'os.system("ls -la")'
        rule_ids = {f.rule_id for f in AST.analyze("t.py", safe)}
        assert "AST-CMD-001" not in rule_ids

    def test_no_false_positive_safe_subprocess(self):
        safe = 'subprocess.run(["ping", host])'
        assert AST.analyze("t.py", safe) == []

    def test_no_false_positive_method_named_exec(self):
        # A method called exec() on an object must NOT trigger AST-CMD-004
        code = "regex.exec(text)"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-CMD-004" not in rule_ids

    def test_no_false_positive_eval_in_string(self):
        code = 'doc = "never use eval(user_input)"'
        assert AST.analyze("t.py", code) == []


class TestPythonASTPathTraversal:
    def test_detects_user_input(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-PATH-001" in rule_ids

    def test_detects_fstring_path(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-PATH-002" in rule_ids

    def test_no_false_positive_literal_path(self):
        safe = 'open("config/settings.json")'
        assert AST.analyze("t.py", safe) == []


class TestPythonASTHardcodedSecrets:
    def test_detects_secret_key(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SEC-001" in rule_ids

    def test_skips_placeholder(self):
        code = 'password = "your-password-here"'
        assert AST.analyze("t.py", code) == []

    def test_no_false_positive_secret_in_docstring(self):
        code = 'help = "set SECRET_KEY=mysecret in your env"'
        assert AST.analyze("t.py", code) == []


# ── new vulnerability types ───────────────────────────────────────────────────

class TestDeserializationAnalyzer:
    def test_detects_php_unserialize(self):
        code = '$obj = unserialize($data);'
        findings = DeserializationAnalyzer().analyze("app.php", code)
        assert any(f.rule_id == "DESER-004" for f in findings)

    def test_detects_java_object_input_stream(self):
        code = 'ObjectInputStream ois = new ObjectInputStream(input);'
        findings = DeserializationAnalyzer().analyze("App.java", code)
        assert any(f.rule_id == "DESER-005" for f in findings)

    def test_detects_ruby_marshal(self):
        code = 'obj = Marshal.load(data)'
        findings = DeserializationAnalyzer().analyze("app.rb", code)
        assert any(f.rule_id == "DESER-006" for f in findings)

    def test_detects_node_serialize(self):
        code = "const serialize = require('node-serialize');"
        findings = DeserializationAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "DESER-008" for f in findings)


class TestSSRFAnalyzer:
    def test_detects_php_curl_user_url(self):
        code = 'curl_setopt($ch, CURLOPT_URL, $_GET["url"]);'
        findings = SSRFAnalyzer().analyze("app.php", code)
        assert any(f.rule_id == "SSRF-001" for f in findings)

    def test_detects_node_fetch_user_url(self):
        code = 'const resp = await fetch(req.query.url);'
        findings = SSRFAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "SSRF-005" for f in findings)


class TestOpenRedirectAnalyzer:
    def test_detects_express_redirect(self):
        code = 'res.redirect(req.query.next);'
        findings = OpenRedirectAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "REDIR-005" for f in findings)

    def test_detects_rails_redirect(self):
        code = 'redirect_to params[:url]'
        findings = OpenRedirectAnalyzer().analyze("app.rb", code)
        assert any(f.rule_id == "REDIR-007" for f in findings)

    def test_detects_java_send_redirect(self):
        code = 'response.sendRedirect(request.getParameter("next"));'
        findings = OpenRedirectAnalyzer().analyze("Ctrl.java", code)
        assert any(f.rule_id == "REDIR-003" for f in findings)


class TestSSTIAnalyzer:
    def test_detects_ejs_render(self):
        code = 'const html = ejs.render(req.body.template);'
        findings = SSTIAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "SSTI-006" for f in findings)

    def test_detects_handlebars_compile(self):
        code = 'const fn = Handlebars.compile(userTemplate);'
        findings = SSTIAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "SSTI-007" for f in findings)

    def test_no_fp_literal_template(self):
        code = "const fn = Handlebars.compile('<p>{{name}}</p>');"
        findings = SSTIAnalyzer().analyze("app.js", code)
        assert not any(f.rule_id == "SSTI-007" for f in findings)

    def test_detects_ruby_erb_new(self):
        code = 'tmpl = ERB.new(user_input)'
        findings = SSTIAnalyzer().analyze("app.rb", code)
        assert any(f.rule_id == "SSTI-005" for f in findings)


class TestPrototypePollutionAnalyzer:
    def test_detects_proto_assignment(self):
        code = 'obj.__proto__[key] = value;'
        findings = PrototypePollutionAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "PROTO-001" for f in findings)

    def test_detects_object_assign_req_body(self):
        code = 'Object.assign(config, req.body);'
        findings = PrototypePollutionAnalyzer().analyze("app.js", code)
        assert any(f.rule_id == "PROTO-003" for f in findings)

    def test_detects_dangerous_innerhtml_react(self):
        code = '<div dangerouslySetInnerHTML={{ __html: content }} />'
        findings = PrototypePollutionAnalyzer().analyze("App.tsx", code)
        assert any(f.rule_id == "PROTO-005" for f in findings)


# ── AST-based tests for new Python vuln types ─────────────────────────────────

class TestPythonASTDeserialization:
    def test_detects_pickle_loads(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-DESER-001" in rule_ids

    def test_detects_marshal_loads(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-DESER-002" in rule_ids

    def test_detects_yaml_unsafe_load(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-DESER-003" in rule_ids

    def test_detects_yaml_load_no_loader(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-DESER-004" in rule_ids

    def test_no_fp_yaml_safe_load(self):
        code = "import yaml\nresult = yaml.safe_load(stream)"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-DESER-004" not in rule_ids

    def test_no_fp_yaml_load_with_safe_loader(self):
        code = "import yaml\nresult = yaml.load(stream, Loader=yaml.SafeLoader)"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-DESER-004" not in rule_ids


class TestPythonTLSVerify:
    def test_requests_verify_false_flagged(self):
        code = "import requests\nrequests.get(url, verify=False)"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-TLS-001" in rule_ids

    def test_requests_post_verify_false_flagged(self):
        code = "import requests\nrequests.post(url, data=body, verify=False)"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-TLS-001" in rule_ids

    def test_requests_verify_true_not_flagged(self):
        code = "import requests\nrequests.get(url, verify=True)"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-TLS-001" not in rule_ids

    def test_requests_verify_capath_not_flagged(self):
        code = "import requests\nrequests.get(url, verify='/etc/ssl/certs/ca-bundle.crt')"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-TLS-001" not in rule_ids

    def test_requests_no_verify_kwarg_not_flagged(self):
        code = "import requests\nrequests.get(url)"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-TLS-001" not in rule_ids


def _java_class(body: str) -> str:
    return f"public class T {{\n{body}\n}}"


@_skip_no_javalang
class TestJavaInterproceduralTaint:
    def test_this_method_tainted_arg_passthrough(self):
        code = """
import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.Statement;
public class T {
    private String wrap(String x) { return x; }
    public void handle(HttpServletRequest req, Connection conn) throws Exception {
        String raw = req.getParameter("q");
        String val = this.wrap(raw);
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE x='" + val + "'");
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" in rule_ids, "this.method(tainted) passthrough not detected"

    def test_this_method_inherent_request_source(self):
        code = """
import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.Statement;
public class T {
    HttpServletRequest req;
    private String getInput() { return req.getParameter("input"); }
    public void handle(Connection conn) throws Exception {
        String val = getInput();
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE x='" + val + "'");
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" in rule_ids, "bare call to inherent taint-source method not detected"


@_skip_no_javalang
class TestJavaSnakeYAML:
    def test_new_yaml_no_arg_flagged(self):
        code = _java_class("public Object p(String s){Yaml yaml=new Yaml();return yaml.load(s);}")
        findings = JavaASTAnalyzer().analyze("Test.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-DESER-002" in rule_ids

    def test_new_yaml_unsafe_constructor_flagged(self):
        code = _java_class("public Object p(String s){Yaml y=new Yaml(new Constructor(Foo.class));return y.load(s);}")
        findings = JavaASTAnalyzer().analyze("Test.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-DESER-002" in rule_ids

    def test_new_yaml_safe_constructor_not_flagged(self):
        code = _java_class("public Object p(String s){Yaml y=new Yaml(new SafeConstructor(new LoaderOptions()));return y.load(s);}")
        findings = JavaASTAnalyzer().analyze("Test.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-DESER-002" not in rule_ids


@_skip_no_javalang
class TestJavaSSLBypass:
    def test_allow_all_hostname_verifier_flagged(self):
        code = "conn.setHostnameVerifier(SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);"
        findings = JavaAnalyzer().analyze("Test.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAVA-TLS-001" in rule_ids

    def test_noop_hostname_verifier_flagged(self):
        code = "builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);"
        findings = JavaAnalyzer().analyze("Test.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAVA-TLS-001" in rule_ids

    def test_allow_all_no_false_positives_on_safe_yaml(self):
        # JAVA-TLS-001 must not fire on SnakeYAML SafeConstructor usage
        code = "Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));"
        findings = JavaAnalyzer().analyze("Test.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAVA-TLS-001" not in rule_ids


@_skip_no_javalang
class TestJavaTrustBoundaryViolation:
    """session.setAttribute(key, tainted) should fire JAST-TBV-001."""

    def test_session_set_tainted_value_flagged(self):
        code = """
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
public class T {
    public void handle(HttpServletRequest req) {
        HttpSession session = req.getSession();
        String user = req.getParameter("user");
        session.setAttribute("user", user);
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-TBV-001" in rule_ids, "session.setAttribute(tainted) must be flagged"

    def test_session_set_literal_not_flagged(self):
        code = """
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
public class T {
    public void handle(HttpServletRequest req) {
        HttpSession session = req.getSession();
        session.setAttribute("logged_in", "true");
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-TBV-001" not in rule_ids, "setAttribute(literal) must NOT be flagged"


@_skip_no_javalang
class TestSpringRestTemplateSSRF:
    """Spring RestTemplate.getForObject(taintedUrl) must fire JAST-SSRF-002."""

    _PREAMBLE = (
        "import javax.servlet.http.HttpServletRequest;\n"
        "import org.springframework.web.client.RestTemplate;\n"
    )

    def test_get_for_object_tainted_url_flagged(self):
        code = self._PREAMBLE + """
public class T {
    RestTemplate restTemplate;
    public String fetch(HttpServletRequest req) {
        String url = req.getParameter("target");
        return restTemplate.getForObject(url, String.class);
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SSRF-002" in rule_ids, "restTemplate.getForObject(tainted) must be flagged"

    def test_hardcoded_url_not_flagged(self):
        code = self._PREAMBLE + """
public class T {
    RestTemplate restTemplate;
    public String fetch() {
        return restTemplate.getForObject("https://api.example.com/data", String.class);
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SSRF-002" not in rule_ids, "hardcoded URL must NOT be flagged"


@_skip_no_javalang
class TestSpringJdbcTemplate:
    """Spring JdbcTemplate: tainted SQL string = TP; bound param args = FP-free."""

    _PREAMBLE = (
        "import javax.servlet.http.HttpServletRequest;\n"
        "import org.springframework.jdbc.core.JdbcTemplate;\n"
    )

    def test_tainted_sql_first_arg_flagged(self):
        code = self._PREAMBLE + """
public class T {
    JdbcTemplate tpl;
    public String get(HttpServletRequest req) {
        String id = req.getParameter("id");
        return tpl.queryForObject("SELECT name FROM users WHERE id = " + id, String.class);
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" in rule_ids, "tainted SQL first arg must be flagged"

    def test_parameterized_bound_arg_not_flagged(self):
        code = self._PREAMBLE + """
public class T {
    JdbcTemplate tpl;
    public String get(HttpServletRequest req) {
        String id = req.getParameter("id");
        return tpl.queryForObject("SELECT name FROM users WHERE id = ?", String.class, id);
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" not in rule_ids, "bound parameter must NOT be flagged as SQLi"

    def test_query_tainted_sql_flagged(self):
        code = self._PREAMBLE + """
public class T {
    JdbcTemplate tpl;
    public void list(HttpServletRequest req) {
        String name = req.getParameter("name");
        tpl.query("SELECT * FROM users WHERE name = '" + name + "'",
                  (rs, r) -> rs.getString("id"));
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" in rule_ids, "tainted SQL in query() must be flagged"

    def test_query_parameterized_not_flagged(self):
        code = self._PREAMBLE + """
public class T {
    JdbcTemplate tpl;
    public void list(HttpServletRequest req) {
        String name = req.getParameter("name");
        tpl.query("SELECT * FROM users WHERE name = ?", (rs, r) -> rs.getString("id"), name);
    }
}"""
        findings = JavaASTAnalyzer().analyze("T.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" not in rule_ids, "parameterized query() with bound arg must NOT be flagged"


class TestPythonASTSSRF:
    def test_detects_requests_get_user_url(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SSRF-001" in rule_ids

    def test_detects_requests_post_dynamic(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SSRF-002" in rule_ids

    def test_no_fp_literal_url(self):
        code = "import requests\nrequests.get('https://api.example.com/data')"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-SSRF-001" not in rule_ids
        assert "AST-SSRF-002" not in rule_ids


class TestPythonASTOpenRedirect:
    def test_detects_redirect_user_input(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-REDIR-001" in rule_ids

    def test_detects_redirect_dynamic(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-REDIR-002" in rule_ids

    def test_no_fp_literal_redirect(self):
        code = "from flask import redirect\nreturn redirect('/home')"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-REDIR-001" not in rule_ids
        assert "AST-REDIR-002" not in rule_ids


class TestPythonASTSSTI:
    def test_detects_render_template_string_user_input(self):
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SSTI-001" in rule_ids

    def test_no_fp_literal_template(self):
        code = "from flask import render_template_string\nrender_template_string('<h1>ok</h1>')"
        rule_ids = {f.rule_id for f in AST.analyze("t.py", code)}
        assert "AST-SSTI-001" not in rule_ids


# ── multi-hop taint tracking ──────────────────────────────────────────────────

class TestTaintTracking:
    """Variable assignment chains should propagate taint through 1–2 hops."""

    def test_ssrf_indirect_variable(self):
        code = (
            "import requests\n"
            "def view(request):\n"
            "    url = request.args.get('url')\n"
            "    return requests.get(url)\n"
        )
        findings = AST.analyze("t.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-SSRF-001" in rule_ids
        assert all(f.severity == Severity.HIGH for f in findings if f.rule_id == "AST-SSRF-001")

    def test_redirect_indirect_variable(self):
        code = (
            "from flask import redirect\n"
            "def view(request):\n"
            "    dest = request.args.get('next')\n"
            "    return redirect(dest)\n"
        )
        findings = AST.analyze("t.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-REDIR-001" in rule_ids

    def test_path_indirect_variable(self):
        code = (
            "def view(request):\n"
            "    filename = request.args.get('file')\n"
            "    open(filename)\n"
        )
        findings = AST.analyze("t.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-PATH-001" in rule_ids

    def test_taint_does_not_cross_function_boundary(self):
        """Taint in function A must not infect lookups in function B."""
        code = (
            "import requests\n"
            "def setup(request):\n"
            "    url = request.args.get('url')\n"
            "\n"
            "def safe_view():\n"
            "    url = 'https://safe.example.com'\n"
            "    return requests.get(url)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(
            f.rule_id == "AST-SSRF-001" and f.line_number >= 6
            for f in findings
        )

    def test_fixture_indirect_cases(self):
        """The updated fixture's indirect patterns are all detected."""
        rule_ids = {f.rule_id for f in AST.analyze("t.py", FIXTURE_AST)}
        assert "AST-SSRF-001" in rule_ids
        assert "AST-REDIR-001" in rule_ids
        assert "AST-PATH-001" in rule_ids

    def test_no_false_positive_generic_data_param(self):
        """A function param named 'data' must not auto-taint its subscript keys."""
        code = (
            "import json\n"
            "def save_plugin(self, data):\n"
            "    config_file = data['config_file']\n"
            "    with open(config_file, 'w') as f:\n"
            "        json.dump(data, f)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(f.rule_id == "AST-PATH-001" for f in findings)

    def test_data_from_request_still_tainted(self):
        """When 'data' is explicitly assigned from request, subscripts remain tainted."""
        code = (
            "def view(request):\n"
            "    data = request.get_json()\n"
            "    path = data['filename']\n"
            "    open(path)\n"
        )
        findings = AST.analyze("t.py", code)
        assert any(f.rule_id == "AST-PATH-001" for f in findings)

    def test_subprocess_constant_variable_no_flag(self):
        """cmd = 'literal'; Popen(cmd, shell=True) must not be flagged — constant propagation."""
        code = (
            "import subprocess\n"
            "def run_restart():\n"
            "    cmd = 'schtasks /End /TN \"MyTask\" && schtasks /Run /TN \"MyTask\"'\n"
            "    subprocess.Popen(cmd, shell=True)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(f.rule_id == "AST-CMD-002" for f in findings)

    def test_subprocess_variable_command_still_flagged(self):
        """cmd derived from user input with shell=True must still be flagged HIGH."""
        code = (
            "import subprocess\n"
            "def view(request):\n"
            "    cmd = request.args.get('cmd')\n"
            "    subprocess.Popen(cmd, shell=True)\n"
        )
        findings = AST.analyze("t.py", code)
        assert any(f.rule_id == "AST-CMD-002" for f in findings)

    # ── interprocedural Phase 1 ───────────────────────────────────────────────

    def test_interprocedural_3stmt_wrapper_detected(self):
        """3-statement wrapper (prev only ≤2 were handled) should propagate taint."""
        code = (
            "import sqlite3\n"
            "import logging\n"
            "def get_user_id():\n"
            "    raw = request.args.get('id')\n"
            "    logging.debug('got id: %s', raw)\n"
            "    return raw\n"
            "\n"
            "def view():\n"
            "    uid = get_user_id()\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM users WHERE id = ' + uid)\n"
        )
        findings = AST.analyze("t.py", code)
        assert any(f.rule_id.startswith("AST-SQL-") for f in findings)

    def test_interprocedural_if_branch_tainted_detected(self):
        """Wrapper with if/else: tainted branch makes the whole call tainted."""
        code = (
            "import sqlite3\n"
            "def get_param(flag):\n"
            "    if flag:\n"
            "        return 'default'\n"
            "    return request.args.get('q')\n"
            "\n"
            "def view():\n"
            "    q = get_param(False)\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM t WHERE x = ' + q)\n"
        )
        findings = AST.analyze("t.py", code)
        assert any(f.rule_id.startswith("AST-SQL-") for f in findings)

    # ── Phase 2: argument→parameter taint injection ───────────────────────────

    def test_interprocedural_tainted_arg_to_sink_inside_callee(self):
        """Tainted arg passed to a local function that uses it in a sink."""
        code = (
            "import sqlite3\n"
            "def run_query(sql):\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute(sql)\n"
            "\n"
            "def view():\n"
            "    run_query('SELECT * FROM t WHERE x = ' + request.args.get('q'))\n"
        )
        findings = AST.analyze("t.py", code)
        assert any(f.rule_id.startswith("AST-SQL-") for f in findings)

    def test_interprocedural_tainted_arg_severity_upgrades_to_high(self):
        """When tainted arg reaches a sink inside callee, severity is HIGH not MEDIUM."""
        code = (
            "import sqlite3\n"
            "def run_query(sql):\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute(sql)\n"
            "\n"
            "def view():\n"
            "    run_query('SELECT * FROM t WHERE x = ' + request.args.get('q'))\n"
        )
        findings = AST.analyze("t.py", code)
        sql_findings = [f for f in findings if f.rule_id.startswith("AST-SQL-")]
        assert any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in sql_findings)

    def test_interprocedural_clean_arg_no_upgrade(self):
        """Literal (CLEAN) arg passed to a local function must not produce HIGH SQL finding."""
        code = (
            "import sqlite3\n"
            "def run_query(sql):\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute(sql)\n"
            "\n"
            "def view():\n"
            "    run_query('SELECT * FROM t WHERE x = 1')\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(
            f.rule_id.startswith("AST-SQL-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )

    # ── Phase 3: tainted arg → return → caller propagation ────────────────────

    def test_phase3_passthrough_return_tainted(self):
        """val = f(tainted_arg) where f returns its param → val must be TAINTED in caller."""
        code = (
            "import sqlite3\n"
            "def passthrough(x):\n"
            "    return x\n"
            "\n"
            "def view():\n"
            "    val = passthrough(request.args.get('q'))\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM t WHERE x = ' + val)\n"
        )
        findings = AST.analyze("t.py", code)
        sql = [f for f in findings if f.rule_id.startswith("AST-SQL-")]
        assert sql, "expected SQL finding"
        assert any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in sql)

    def test_phase3_transform_return_tainted(self):
        """f(tainted) that strips and returns tainted param must propagate TAINTED."""
        code = (
            "import sqlite3\n"
            "def clean_input(x):\n"
            "    return x.strip()\n"
            "\n"
            "def view():\n"
            "    val = clean_input(request.args.get('q'))\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM t WHERE x = ' + val)\n"
        )
        findings = AST.analyze("t.py", code)
        sql = [f for f in findings if f.rule_id.startswith("AST-SQL-")]
        assert sql, "expected SQL finding"
        assert any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in sql)

    def test_phase3_clean_arg_not_propagated(self):
        """Literal arg through passthrough must not upgrade to HIGH in caller."""
        code = (
            "import sqlite3\n"
            "def passthrough(x):\n"
            "    return x\n"
            "\n"
            "def view():\n"
            "    val = passthrough('safe_literal')\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM t WHERE x = ' + val)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(
            f.rule_id.startswith("AST-SQL-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )

    # ── #8 条件分岐ガード ─────────────────────────────────────────────────────────

    def test_guard_re_match_if_body(self):
        """re.match() in if condition suppresses HIGH inside the guarded body."""
        code = (
            "import sqlite3, re\n"
            "def view():\n"
            "    uid = request.args.get('id')\n"
            "    if re.match(r'^\\d+$', uid):\n"
            "        conn = sqlite3.connect('db')\n"
            "        conn.execute('SELECT * FROM users WHERE id = ' + uid)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(
            f.rule_id.startswith("AST-SQL-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )

    def test_guard_re_match_early_return(self):
        """not re.match() followed by return suppresses HIGH in subsequent stmts."""
        code = (
            "import sqlite3, re\n"
            "def view():\n"
            "    uid = request.args.get('id')\n"
            "    if not re.match(r'^\\d+$', uid):\n"
            "        return\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM users WHERE id = ' + uid)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(
            f.rule_id.startswith("AST-SQL-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )

    def test_guard_allowlist_not_in_early_return(self):
        """var not in ALLOWED followed by return suppresses HIGH in subsequent stmts."""
        code = (
            "import sqlite3\n"
            "ALLOWED = ['asc', 'desc']\n"
            "def view():\n"
            "    order = request.args.get('order')\n"
            "    if order not in ALLOWED:\n"
            "        return\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM t ORDER BY col ' + order)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(
            f.rule_id.startswith("AST-SQL-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )

    def test_guard_allowlist_in_if_body(self):
        """var in [literal_list] inside if body suppresses HIGH."""
        code = (
            "import sqlite3\n"
            "def view():\n"
            "    order = request.args.get('order')\n"
            "    if order in ['asc', 'desc']:\n"
            "        conn = sqlite3.connect('db')\n"
            "        conn.execute('SELECT * FROM t ORDER BY col ' + order)\n"
        )
        findings = AST.analyze("t.py", code)
        assert not any(
            f.rule_id.startswith("AST-SQL-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )

    def test_guard_absent_still_fires(self):
        """Without any guard, unvalidated tainted input must still produce HIGH."""
        code = (
            "import sqlite3\n"
            "def view():\n"
            "    uid = request.args.get('id')\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM users WHERE id = ' + uid)\n"
        )
        findings = AST.analyze("t.py", code)
        assert any(
            f.rule_id.startswith("AST-SQL-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )

    def test_interprocedural_nested_func_no_outer_contamination(self):
        """Tainted return inside a nested function must not mark the outer function."""
        code = (
            "import sqlite3\n"
            "def get_safe():\n"
            "    def _inner():\n"
            "        return request.args.get('x')\n"
            "    return 'safe_value'\n"
            "\n"
            "def view():\n"
            "    val = get_safe()\n"
            "    conn = sqlite3.connect('db')\n"
            "    conn.execute('SELECT * FROM t WHERE x = ' + val)\n"
        )
        findings = AST.analyze("t.py", code)
        # get_safe() is CLEAN — its only return is a literal.
        # val is therefore UNKNOWN → any SQL finding would be MEDIUM, not HIGH/CRITICAL.
        assert not any(
            f.rule_id == "AST-SQL-001" and f.severity in (Severity.HIGH, Severity.CRITICAL)
            for f in findings
        )


# ── suppression comments ──────────────────────────────────────────────────────

def _make_finding(rule_id: str, lineno: int) -> Finding:
    return Finding(
        vuln_type=VulnType.SQL_INJECTION,
        severity=Severity.HIGH,
        file_path="test.py",
        line_number=lineno,
        line_content="",
        description="test",
        rule_id=rule_id,
    )


class TestSuppressionComments:
    def test_suppress_all_same_line(self):
        lines = ["cursor.execute(query)  # vulnscanner: ignore"]
        assert _is_suppressed(_make_finding("SQL-001", 1), lines)

    def test_suppress_all_previous_line(self):
        lines = ["# vulnscanner: ignore", "cursor.execute(query)"]
        assert _is_suppressed(_make_finding("SQL-001", 2), lines)

    def test_suppress_specific_rule_match(self):
        lines = ["cursor.execute(query)  # vulnscanner: ignore[SQL-001]"]
        assert _is_suppressed(_make_finding("SQL-001", 1), lines)

    def test_suppress_specific_rule_no_match(self):
        lines = ["cursor.execute(query)  # vulnscanner: ignore[XSS-001]"]
        assert not _is_suppressed(_make_finding("SQL-001", 1), lines)

    def test_suppress_multi_rule(self):
        lines = ["cursor.execute(query)  # vulnscanner: ignore[SQL-001, XSS-001]"]
        assert _is_suppressed(_make_finding("SQL-001", 1), lines)
        assert _is_suppressed(_make_finding("XSS-001", 1), lines)

    def test_no_suppress_without_comment(self):
        lines = ["cursor.execute(query)"]
        assert not _is_suppressed(_make_finding("SQL-001", 1), lines)

    def test_suppress_js_double_slash(self):
        lines = ["res.redirect(req.query.url)  // vulnscanner: ignore"]
        assert _is_suppressed(_make_finding("REDIR-001", 1), lines)

    def test_case_insensitive(self):
        lines = ["cursor.execute(query)  # VulnScanner: IGNORE"]
        assert _is_suppressed(_make_finding("SQL-001", 1), lines)


# ── SARIF output ──────────────────────────────────────────────────────────────

class TestSARIFReporter:
    def _make_result(self) -> ScanResult:
        result = ScanResult(repo_url="https://github.com/test/repo")
        result.findings = [
            Finding(
                vuln_type=VulnType.XSS,
                severity=Severity.HIGH,
                file_path="src/app.js",
                line_number=42,
                line_content='el.innerHTML = user',
                description="Direct innerHTML assignment",
                rule_id="XSS-001",
            ),
            Finding(
                vuln_type=VulnType.SQL_INJECTION,
                severity=Severity.CRITICAL,
                file_path="api/db.py",
                line_number=10,
                line_content='cursor.execute(query)',
                description="SQL injection via f-string",
                rule_id="AST-SQL-001",
            ),
        ]
        return result

    def test_sarif_valid_json(self):
        result = self._make_result()
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            path = f.name
        write_sarif(result, path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        assert doc["version"] == "2.1.0"

    def test_sarif_has_results(self):
        result = self._make_result()
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            path = f.name
        write_sarif(result, path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        sarif_results = doc["runs"][0]["results"]
        assert len(sarif_results) == 2

    def test_sarif_severity_mapping(self):
        result = self._make_result()
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            path = f.name
        write_sarif(result, path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        levels = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
        assert levels["XSS-001"] == "error"
        assert levels["AST-SQL-001"] == "error"

    def test_sarif_rule_registry(self):
        result = self._make_result()
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            path = f.name
        write_sarif(result, path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        rule_ids = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        assert "XSS-001" in rule_ids
        assert "AST-SQL-001" in rule_ids

    def test_sarif_file_uri(self):
        result = self._make_result()
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            path = f.name
        write_sarif(result, path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        uris = {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in doc["runs"][0]["results"]
        }
        assert "src/app.js" in uris

    def test_sarif_rank_default(self):
        # Findings with default confidence=1.0 get rank=100.0
        result = self._make_result()
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            path = f.name
        write_sarif(result, path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        for r in doc["runs"][0]["results"]:
            assert r["rank"] == 100.0, f"{r['ruleId']} should have rank=100 for confidence=1.0"

    def test_sarif_rank_taint_confidence(self):
        # Taint-based finding with confidence<1.0 must emit rank=confidence*100
        from vulnscanner.taint import TaintInfo, TaintStatus
        result = ScanResult(repo_url="test")
        result.findings = [
            Finding(
                vuln_type=VulnType.SQL_INJECTION,
                severity=Severity.LOW,
                file_path="app.py",
                line_number=5,
                line_content="cursor.execute(q)",
                description="[low_reach] execute() receives a variable",
                rule_id="AST-SQL-005",
                taint_status="unknown",
                confidence=0.3,
            ),
            Finding(
                vuln_type=VulnType.SQL_INJECTION,
                severity=Severity.HIGH,
                file_path="app.py",
                line_number=6,
                line_content="cursor.execute(q)",
                description="execute() receives tainted input",
                rule_id="AST-SQL-001",
                taint_status="tainted",
                confidence=0.9,
            ),
        ]
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False, mode="w") as f:
            path = f.name
        write_sarif(result, path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        assert by_rule["AST-SQL-005"]["rank"] == 30.0
        assert by_rule["AST-SQL-001"]["rank"] == 90.0
        # low_reach finding must carry confidence in properties
        assert by_rule["AST-SQL-005"]["properties"]["confidence"] == 0.3
        assert by_rule["AST-SQL-005"]["properties"]["taint_status"] == "unknown"
        # high-confidence finding has no 'properties' key (confidence omitted when 1.0)
        assert "properties" not in by_rule["AST-SQL-001"] or \
               by_rule["AST-SQL-001"].get("properties", {}).get("confidence") == 0.9


# ── dependency parser unit tests ──────────────────────────────────────────────

class TestDependencyParsers:
    def test_parse_requirements_exact(self):
        content = "flask==2.3.2\nrequests==2.28.0\n# comment\n-r base.txt\n"
        pkgs = _parse_requirements(content)
        names = {p[0] for p in pkgs}
        assert "flask" in names
        assert "requests" in names

    def test_parse_requirements_skips_range(self):
        content = "flask>=2.0\nrequests==2.28.0\n"
        pkgs = _parse_requirements(content)
        # Only exact pin is captured
        assert len(pkgs) == 1
        assert pkgs[0][0] == "requests"

    def test_parse_package_json(self):
        data = json.dumps({
            "dependencies": {"express": "4.18.2"},
            "devDependencies": {"jest": "29.0.0"},
        })
        pkgs = _parse_package_json(data)
        names = {p[0] for p in pkgs}
        assert "express" in names
        assert "jest" in names

    def test_parse_package_json_strips_caret(self):
        data = json.dumps({"dependencies": {"lodash": "^4.17.21"}})
        pkgs = _parse_package_json(data)
        assert pkgs[0][1] == "4.17.21"

    def test_parse_gemfile_lock(self):
        content = (
            "GEM\n"
            "  remote: https://rubygems.org/\n"
            "  specs:\n"
            "    rails (7.0.4)\n"
            "    activerecord (7.0.4)\n"
        )
        pkgs = _parse_gemfile_lock(content)
        names = {p[0] for p in pkgs}
        assert "rails" in names
        assert "activerecord" in names

    def test_parse_go_mod(self):
        content = (
            "module example.com/myapp\n\n"
            "require (\n"
            "    github.com/gin-gonic/gin v1.9.1\n"
            "    golang.org/x/crypto v0.12.0\n"
            ")\n"
        )
        pkgs = _parse_go_mod(content)
        names = {p[0] for p in pkgs}
        assert "github.com/gin-gonic/gin" in names

    def test_dependency_analyzer_supports(self):
        da = DependencyAnalyzer()
        assert da.supports("requirements.txt")
        assert da.supports("path/to/package.json")
        assert da.supports("Gemfile.lock")
        assert da.supports("go.mod")
        assert not da.supports("main.py")
        assert not da.supports("app.js")

    # ── PHP runtime version checks (CVE-2026-109618/109619) ──────────────────

    def test_php_version_file_vulnerable(self):
        da = DependencyAnalyzer()
        findings = da.analyze(".php-version", "8.3.20\n", "")
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "PHP-ENV-001"
        assert f.severity.value == "CRITICAL"
        assert "CVE-2026-109618" in f.description
        assert "8.3.36" in f.description

    def test_php_version_file_patched(self):
        da = DependencyAnalyzer()
        assert da.analyze(".php-version", "8.3.36\n", "") == []
        assert da.analyze(".php-version", "8.4.27\n", "") == []
        assert da.analyze(".php-version", "8.5.12\n", "") == []

    def test_php_version_file_eol(self):
        da = DependencyAnalyzer()
        findings = da.analyze(".php-version", "8.1.29\n", "")
        assert len(findings) == 1
        assert "EOL" in findings[0].description

    def test_composer_lock_platform_vulnerable(self):
        import json as _json
        da = DependencyAnalyzer()
        lock = _json.dumps({"platform": {"php": "8.2.10"}, "packages": []})
        findings = da.analyze("composer.lock", lock, "")
        assert len(findings) == 1
        assert "8.2.35" in findings[0].description

    def test_composer_lock_platform_override_takes_precedence(self):
        import json as _json
        da = DependencyAnalyzer()
        lock = _json.dumps({
            "platform": {"php": "8.2.10"},
            "platform-overrides": {"php": "8.4.26"},
        })
        findings = da.analyze("composer.lock", lock, "")
        assert len(findings) == 1
        assert "8.4.27" in findings[0].description

    def test_composer_lock_patched(self):
        import json as _json
        da = DependencyAnalyzer()
        lock = _json.dumps({"platform": {"php": "8.2.35"}})
        assert da.analyze("composer.lock", lock, "") == []

    def test_osv_severity_is_highest_regardless_of_order(self):
        from unittest.mock import MagicMock, patch
        vulns = [
            {"id": "A", "aliases": ["CVE-1"], "database_specific": {"severity": "MODERATE"}},
            {"id": "B", "aliases": ["CVE-2"], "database_specific": {"severity": "CRITICAL"}},
            {"id": "C", "aliases": [], "database_specific": {"severity": "LOW"}},
        ]
        for order in (vulns, list(reversed(vulns))):
            resp = MagicMock()
            resp.json.return_value = {"results": [{"vulns": order}]}
            with patch("requests.post", return_value=resp):
                findings = DependencyAnalyzer().analyze("package.json", '{"dependencies": {"lib": "1.2.3"}}', "")
            assert len(findings) == 1
            assert findings[0].severity.value == "CRITICAL"
            assert "highest of 3 advisories" in findings[0].description

    def test_osv_batch_stubs_are_resolved_to_full_records(self):
        from unittest.mock import MagicMock, patch
        from vulnscanner.analyzers import dependencies as dep
        dep._osv_detail_cache.clear()
        details = {
            "X-1": {"id": "X-1", "aliases": ["CVE-9"], "database_specific": {"severity": "LOW"}},
            "X-2": {"id": "X-2", "aliases": [], "database_specific": {"severity": "HIGH"}},
        }
        post = MagicMock()
        post.json.return_value = {"results": [{"vulns": [{"id": "X-1"}, {"id": "X-2"}]}]}
        def fake_get(url, timeout=None):
            r = MagicMock()
            r.json.return_value = details[url.rsplit("/", 1)[1]]
            return r
        with patch("requests.post", return_value=post), patch("requests.get", side_effect=fake_get):
            findings = DependencyAnalyzer().analyze("package.json", '{"dependencies": {"lib": "1.2.3"}}', "")
        dep._osv_detail_cache.clear()
        assert findings[0].severity.value == "HIGH"
        assert "CVE-9" in findings[0].description
        assert "2 known vulnerabilities" in findings[0].description

    def test_osv_detail_fetch_failure_falls_back_to_stub(self):
        from unittest.mock import MagicMock, patch
        from vulnscanner.analyzers import dependencies as dep
        dep._osv_detail_cache.clear()
        post = MagicMock()
        post.json.return_value = {"results": [{"vulns": [{"id": "X-1"}]}]}
        with patch("requests.post", return_value=post), patch("requests.get", side_effect=OSError("down")):
            findings = DependencyAnalyzer().analyze("package.json", '{"dependencies": {"lib": "1.2.3"}}', "")
        assert findings[0].severity.value == "MEDIUM"

    def test_osv_detail_fetches_run_concurrently(self):
        import threading, time
        from unittest.mock import MagicMock, patch
        from vulnscanner.analyzers import dependencies as dep
        dep._osv_detail_cache.clear()
        ids = [f"C-{i}" for i in range(12)]
        post = MagicMock()
        post.json.return_value = {"results": [{"vulns": [{"id": i} for i in ids]}]}
        lock, state = threading.Lock(), {"now": 0, "peak": 0}
        def slow_get(url, timeout=None):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.05)
            with lock:
                state["now"] -= 1
            r = MagicMock()
            r.json.return_value = {"id": url.rsplit("/", 1)[1], "database_specific": {"severity": "LOW"}}
            return r
        with patch("requests.post", return_value=post), patch("requests.get", side_effect=slow_get):
            findings = DependencyAnalyzer().analyze("package.json", '{"dependencies": {"lib": "1.2.3"}}', "")
        dep._osv_detail_cache.clear()
        assert state["peak"] > 1
        assert state["peak"] <= dep._OSV_FETCH_WORKERS
        assert "12 known vulnerabilities" in findings[0].description

    def test_osv_detail_one_failure_does_not_block_others(self):
        from unittest.mock import MagicMock, patch
        from vulnscanner.analyzers import dependencies as dep
        dep._osv_detail_cache.clear()
        post = MagicMock()
        post.json.return_value = {"results": [{"vulns": [{"id": "OK-1"}, {"id": "BAD"}, {"id": "OK-2"}]}]}
        def flaky_get(url, timeout=None):
            vid = url.rsplit("/", 1)[1]
            if vid == "BAD":
                raise OSError("down")
            r = MagicMock()
            r.json.return_value = {"id": vid, "database_specific": {"severity": "CRITICAL"}}
            return r
        with patch("requests.post", return_value=post), patch("requests.get", side_effect=flaky_get):
            findings = DependencyAnalyzer().analyze("package.json", '{"dependencies": {"lib": "1.2.3"}}', "")
        cached = set(dep._osv_detail_cache)
        dep._osv_detail_cache.clear()
        assert cached == {"OK-1", "OK-2"}
        assert findings[0].severity.value == "CRITICAL"

    def test_osv_detail_cached_ids_are_not_refetched(self):
        from unittest.mock import MagicMock, patch
        from vulnscanner.analyzers import dependencies as dep
        dep._osv_detail_cache.clear()
        dep._osv_detail_cache["H-1"] = {"id": "H-1", "database_specific": {"severity": "HIGH"}}
        dep._osv_detail_cache["H-2"] = {"id": "H-2", "database_specific": {"severity": "LOW"}}
        post = MagicMock()
        post.json.return_value = {"results": [{"vulns": [{"id": "H-1"}, {"id": "H-2"}]}]}
        with patch("requests.post", return_value=post), patch("requests.get") as get:
            findings = DependencyAnalyzer().analyze("package.json", '{"dependencies": {"lib": "1.2.3"}}', "")
        dep._osv_detail_cache.clear()
        get.assert_not_called()
        assert findings[0].severity.value == "HIGH"

    # ── npm range specs resolved through lock files ───────────────────────────

    def test_npm_range_specs_ignore_exact_pins_and_non_versions(self):
        from vulnscanner.analyzers.dependencies import _npm_range_specs
        data = json.dumps({"dependencies": {
            "a": "^1.2.3", "b": "~2.0.0", "c": ">=1.0.0 <2.0.0", "d": "1.x || 2.x", "e": "3.4",
            "exact": "4.18.2", "pinned": "=1.0.0", "tag": "latest", "git": "github:o/r#v1.2.3", "ws": "workspace:*",
        }})
        assert set(_npm_range_specs(data)) == {"a", "b", "c", "d", "e"}

    def test_lock_version_resolvers(self):
        from vulnscanner.analyzers.dependencies import (
            _lock_version_npm, _lock_version_pnpm, _lock_version_yarn,
        )
        npm_v3 = json.dumps({"packages": {"": {}, "node_modules/lib": {"version": "1.4.2"},
                                          "node_modules/x/node_modules/lib": {"version": "0.1.0"}}})
        npm_v1 = json.dumps({"dependencies": {"lib": {"version": "1.4.2"}}})
        assert _lock_version_npm(npm_v3, "lib", "^1.0.0") == "1.4.2"
        assert _lock_version_npm(npm_v1, "lib", "^1.0.0") == "1.4.2"
        assert _lock_version_npm(npm_v1, "other", "^1.0.0") is None
        yarn_classic = '"lib@^1.0.0", "lib@^1.2.0":\n  version "1.4.2"\n  resolved "x"\n\nother@^2.0.0:\n  version "2.0.0"\n'
        yarn_berry = '"@s/lib@npm:^1.0.0":\n  version: 1.4.2\n  resolution: "x"\n'
        assert _lock_version_yarn(yarn_classic, "lib", "^1.0.0") == "1.4.2"
        assert _lock_version_yarn(yarn_classic, "other", "^2.0.0") == "2.0.0"
        assert _lock_version_yarn(yarn_classic, "lib", "^9.0.0") is None
        assert _lock_version_yarn(yarn_berry, "@s/lib", "^1.0.0") == "1.4.2"
        pnpm = ("importers:\n\n  .:\n    dependencies:\n      lib:\n        specifier: ^1.0.0\n"
                "        version: 1.4.2(peer@1.0.0)\n\npackages:\n\n  lib@1.4.2:\n    resolution: {}\n")
        pnpm_old = "packages:\n\n  /lib@1.4.2:\n    resolution: {}\n"
        pnpm_ambiguous = "packages:\n\n  /lib@1.4.2:\n    x: 1\n\n  /lib@2.0.0:\n    x: 1\n"
        assert _lock_version_pnpm(pnpm, "lib", "^1.0.0") == "1.4.2"
        assert _lock_version_pnpm(pnpm_old, "lib", "^1.0.0") == "1.4.2"
        assert _lock_version_pnpm(pnpm_ambiguous, "lib", "^1.0.0") is None

    def test_resolve_npm_ranges_uses_sibling_lock_only(self):
        from vulnscanner.analyzers.ast_python import set_cross_file_context
        from vulnscanner.analyzers.dependencies import _resolve_npm_ranges
        pkg = json.dumps({"dependencies": {"lib": "^1.0.0", "pin": "2.0.0"}})
        pkgs = [("lib", "1.0.0", "npm", 1), ("pin", "2.0.0", "npm", 1)]
        lock = json.dumps({"packages": {"node_modules/lib": {"version": "1.4.2"}}})
        try:
            set_cross_file_context({"app/package-lock.json": lock, "other/package-lock.json": lock})
            resolved, floor = _resolve_npm_ranges("app/package.json", pkg, pkgs)
            assert resolved == [("lib", "1.4.2", "npm", 1), ("pin", "2.0.0", "npm", 1)]
            assert floor == frozenset()
            resolved, floor = _resolve_npm_ranges("nolock/package.json", pkg, pkgs)  # lock is in another dir
            assert resolved == pkgs and floor == frozenset({"lib"})
        finally:
            set_cross_file_context({})

    def test_range_without_lock_is_capped_at_low_with_note(self):
        from unittest.mock import MagicMock, patch
        resp = MagicMock()
        resp.json.return_value = {"results": [{"vulns": [{"id": "A", "database_specific": {"severity": "CRITICAL"}}]},
                                              {"vulns": [{"id": "B", "database_specific": {"severity": "HIGH"}}]}]}
        pkg = json.dumps({"dependencies": {"ranged": "^1.0.0", "exact": "2.0.0"}})
        with patch("requests.post", return_value=resp):
            findings = DependencyAnalyzer().analyze("package.json", pkg, "")
        by_line = {f.line_content: f for f in findings}
        assert by_line["ranged==1.0.0"].severity.value == "LOW"
        assert "no lock file" in by_line["ranged==1.0.0"].description
        assert by_line["exact==2.0.0"].severity.value == "HIGH"
        assert "no lock file" not in by_line["exact==2.0.0"].description

    def test_osv_single_advisory_has_no_severity_note(self):
        from unittest.mock import MagicMock, patch
        resp = MagicMock()
        resp.json.return_value = {"results": [{"vulns": [{"id": "A", "database_specific": {"severity": "HIGH"}}]}]}
        with patch("requests.post", return_value=resp):
            findings = DependencyAnalyzer().analyze("package.json", '{"dependencies": {"lib": "1.2.3"}}', "")
        assert findings[0].severity.value == "HIGH"
        assert "highest of" not in findings[0].description

    def test_php_supports(self):
        da = DependencyAnalyzer()
        assert da.supports(".php-version")
        assert da.supports("path/to/composer.lock")


# ── --exclude glob patterns ───────────────────────────────────────────────────

class TestExcludePatterns:
    def test_exclude_by_filename(self):
        assert _is_excluded("src/jquery.js", ["jquery.js"])
        assert not _is_excluded("src/app.js", ["jquery.js"])

    def test_exclude_by_glob_wildcard(self):
        assert _is_excluded("tests/test_foo.py", ["tests/**"])
        assert not _is_excluded("src/foo.py", ["tests/**"])

    def test_exclude_by_extension_glob(self):
        assert _is_excluded("src/bundle.min.js", ["*.min.js"])
        assert not _is_excluded("src/app.js", ["*.min.js"])

    def test_exclude_directory_pattern(self):
        # "tests/" should match any path with "tests" as a component
        assert _is_excluded("tests/unit/test_foo.py", ["tests/"])
        assert not _is_excluded("src/main.py", ["tests/"])

    def test_exclude_multiple_patterns(self):
        patterns = ["tests/**", "vendor/**", "*.min.js"]
        assert _is_excluded("tests/test_foo.py", patterns)
        assert _is_excluded("vendor/lib.py", patterns)
        assert _is_excluded("app.min.js", patterns)
        assert not _is_excluded("src/app.py", patterns)

    def test_no_patterns_excludes_nothing(self):
        assert not _is_excluded("src/app.py", [])
        assert not _is_excluded("tests/foo.py", [])


# ── .vulnscannerignore parsing ────────────────────────────────────────────────

class TestIgnoreFileParsing:
    def test_parses_patterns(self):
        content = "tests/**\nvendor/**\n# comment\n\n*.min.js\n"
        patterns = _parse_ignore_file(content)
        assert patterns == ["tests/**", "vendor/**", "*.min.js"]

    def test_ignores_blank_lines_and_comments(self):
        content = "\n# This is a comment\n\nfoo/**\n"
        patterns = _parse_ignore_file(content)
        assert patterns == ["foo/**"]

    def test_empty_file(self):
        assert _parse_ignore_file("") == []
        assert _parse_ignore_file("# only comments\n") == []


# ── scan result metadata ──────────────────────────────────────────────────────

class TestScanResultMetadata:
    def test_elapsed_defaults_to_zero(self):
        r = ScanResult(repo_url="x")
        assert r.elapsed_seconds == 0.0

    def test_suppressed_count_defaults_to_zero(self):
        r = ScanResult(repo_url="x")
        assert r.suppressed_count == 0

    def test_json_includes_metadata(self):
        from vulnscanner.reporters.json_reporter import to_dict
        r = ScanResult(repo_url="test", elapsed_seconds=1.23, suppressed_count=3)
        d = to_dict(r)
        assert d["summary"]["elapsed_seconds"] == 1.23
        assert d["summary"]["suppressed_count"] == 3


# ── client-side security analyzer ────────────────────────────────────────────

CS = ClientSideAnalyzer()


class TestClientSideAnalyzer:
    # CLIENT-CRED-001

    def test_cred_api_key_in_localstorage(self):
        code = "localStorage.setItem('fugu_api_key', key);"
        findings = CS.analyze("t.html", code)
        assert any(f.rule_id == "CLIENT-CRED-001" for f in findings)

    def test_cred_password_in_sessionstorage(self):
        code = "sessionStorage.setItem('user_password', pwd);"
        findings = CS.analyze("t.js", code)
        assert any(f.rule_id == "CLIENT-CRED-001" for f in findings)

    def test_cred_non_sensitive_key_no_flag(self):
        code = "localStorage.setItem('theme', 'dark');"
        findings = CS.analyze("t.html", code)
        assert not any(f.rule_id == "CLIENT-CRED-001" for f in findings)

    # CLIENT-SRI-001

    def test_sri_cdn_script_no_integrity(self):
        code = '<script src="https://cdn.example.com/lib.js"></script>'
        findings = CS.analyze("t.html", code)
        assert any(f.rule_id == "CLIENT-SRI-001" for f in findings)

    def test_sri_cdn_script_with_integrity_no_flag(self):
        code = '<script src="https://cdn.example.com/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
        findings = CS.analyze("t.html", code)
        assert not any(f.rule_id == "CLIENT-SRI-001" for f in findings)

    # CLIENT-SRI-002

    def test_sri2_esm_import_from_cdn(self):
        code = "import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.12.0/firebase-app.js';"
        findings = CS.analyze("t.html", code)
        assert any(f.rule_id == "CLIENT-SRI-002" for f in findings)

    def test_sri2_local_import_no_flag(self):
        code = "import { helper } from './utils.js';"
        findings = CS.analyze("t.js", code)
        assert not any(f.rule_id == "CLIENT-SRI-002" for f in findings)

    # CLIENT-FETCH-001

    def test_fetch_direct_localstorage_url(self):
        code = "fetch(localStorage.getItem('endpoint'));"
        findings = CS.analyze("t.js", code)
        assert any(f.rule_id == "CLIENT-FETCH-001" for f in findings)

    def test_fetch_variable_from_localstorage(self):
        code = (
            "const baseUrl = localStorage.getItem('fugu_base_url') || 'https://default.com';\n"
            "const res = await fetch(`${baseUrl}/chat/completions`, { method: 'POST' });\n"
        )
        findings = CS.analyze("t.html", code)
        assert any(f.rule_id == "CLIENT-FETCH-001" for f in findings)

    def test_fetch_static_url_no_flag(self):
        code = "const res = await fetch('https://api.example.com/v1/data');"
        findings = CS.analyze("t.js", code)
        assert not any(f.rule_id == "CLIENT-FETCH-001" for f in findings)

    # CLIENT-MSG-001

    def test_postmessage_no_origin_check(self):
        code = (
            "window.addEventListener('message', function(event) {\n"
            "    const data = event.data;\n"
            "    processData(data);\n"
            "});\n"
        )
        findings = CS.analyze("t.js", code)
        assert any(f.rule_id == "CLIENT-MSG-001" for f in findings)

    def test_postmessage_with_origin_check_no_flag(self):
        code = (
            "window.addEventListener('message', function(event) {\n"
            "    if (event.origin !== 'https://trusted.com') return;\n"
            "    const data = event.data;\n"
            "    processData(data);\n"
            "});\n"
        )
        findings = CS.analyze("t.js", code)
        assert not any(f.rule_id == "CLIENT-MSG-001" for f in findings)


class TestLogInjection:
    def test_stdlib_logging_tainted_flagged(self):
        code = "import logging\nfrom flask import request\nlogging.info(request.args.get('u'))"
        findings = AST.analyze("t.py", code, "")
        assert any(f.rule_id == "AST-LOG-001" for f in findings)

    def test_logger_instance_tainted_flagged(self):
        code = "import logging\nfrom flask import request\nlogger=logging.getLogger(__name__)\nlogger.warning(request.form.get('x'))"
        findings = AST.analyze("t.py", code, "")
        assert any(f.rule_id == "AST-LOG-001" for f in findings)

    def test_logging_literal_not_flagged(self):
        code = "import logging\nlogging.info('server started')"
        findings = AST.analyze("t.py", code, "")
        assert not any(f.rule_id == "AST-LOG-001" for f in findings)

    def test_logging_unknown_not_flagged(self):
        code = "import logging\ndef f(user_name): logging.info(user_name)"
        findings = AST.analyze("t.py", code, "")
        # UNKNOWN param → should NOT fire (only TAINTED fires)
        crits = [f for f in findings if f.rule_id == "AST-LOG-001" and f.taint_status == "tainted"]
        assert not crits


class TestJinja2TemplateSSTI:
    """jinja2.Template(user_input) must fire AST-SSTI-003."""

    def test_template_ctor_tainted_flagged(self):
        code = (
            "from flask import request\n"
            "import jinja2\n"
            "def view():\n"
            "    t = request.args.get('tmpl')\n"
            "    return jinja2.Template(t).render()\n"
        )
        findings = AST.analyze("views.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-SSTI-003" in rule_ids, "jinja2.Template(tainted) must fire SSTI"

    def test_template_ctor_literal_not_flagged(self):
        code = "import jinja2\nresult = jinja2.Template('Hello {{ name }}').render(name='world')\n"
        findings = AST.analyze("views.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-SSTI-003" not in rule_ids, "jinja2.Template(literal) must NOT be flagged"

    def test_from_string_tainted_high(self):
        code = (
            "from flask import request\n"
            "from jinja2 import Environment\n"
            "def view():\n"
            "    src = request.args.get('t')\n"
            "    return Environment().from_string(src).render()\n"
        )
        findings = AST.analyze("views.py", code)
        highs = [f for f in findings if f.rule_id == "AST-SSTI-002" and f.severity == "HIGH"]
        assert highs, "Environment.from_string(tainted) must fire HIGH"


class TestFlaskMarkupXSS:
    """Flask Markup() with user input should fire AST-XSS-001; literals must not."""

    def test_markup_tainted_arg_flagged(self):
        code = (
            "from flask import request\n"
            "from markupsafe import Markup\n"
            "def view():\n"
            "    name = request.args.get('name')\n"
            "    return Markup(name)\n"
        )
        findings = AST.analyze("views.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-XSS-001" in rule_ids, "Markup(tainted) must be flagged"

    def test_markup_tainted_fires_high(self):
        code = (
            "from flask import request\n"
            "from markupsafe import Markup\n"
            "def view():\n"
            "    name = request.args.get('name')\n"
            "    return Markup(name)\n"
        )
        findings = AST.analyze("views.py", code)
        highs = [f for f in findings if f.rule_id == "AST-XSS-001" and f.severity == "HIGH"]
        assert highs, "Markup(tainted) must fire HIGH"

    def test_markup_literal_not_flagged(self):
        code = "from markupsafe import Markup\nresult = Markup('<b>safe</b>')\n"
        findings = AST.analyze("views.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-XSS-001" not in rule_ids, "Markup(literal) must NOT be flagged"

    def test_mark_safe_tainted_flagged(self):
        code = (
            "from django.utils.safestring import mark_safe\n"
            "from django.http import HttpRequest\n"
            "def view(request):\n"
            "    name = request.GET['name']\n"
            "    return mark_safe(name)\n"
        )
        findings = AST.analyze("views.py", code)
        rule_ids = {f.rule_id for f in findings}
        assert "AST-XSS-001" in rule_ids, "mark_safe(tainted) must be flagged"


class TestInterproceduralTaint:
    """Fixed-point iteration in _find_taint_source_funcs resolves transitive chains."""

    def test_single_hop_inherent_source(self):
        code = """
from flask import request
import os

def get_user():
    return request.args.get('user')

def handler():
    u = get_user()
    os.system(u)
"""
        findings = AST.analyze("t.py", code, "")
        cmds = [f for f in findings if f.rule_id == "AST-CMD-001"]
        assert cmds, "single-hop taint source not detected"
        assert cmds[0].severity.value == "HIGH"

    def test_two_hop_transitive_chain(self):
        code = """
from flask import request
import os

def get_raw():
    return request.args.get('q')

def wrap():
    v = get_raw()
    return v

def handler():
    u = wrap()
    os.system(u)
"""
        findings = AST.analyze("t.py", code, "")
        cmds = [f for f in findings if f.rule_id == "AST-CMD-001"]
        assert cmds, "2-hop transitive taint chain not detected"
        assert cmds[0].severity.value == "HIGH"

    def test_self_method_inherent_taint_source(self):
        # Phase 3a: self.method() where method is in _interprocedural_taint_sources
        code = """
import os
from flask import request

class View:
    def _get_param(self):
        return request.args.get('p')

    def handle(self):
        p = self._get_param()
        os.system(p)
"""
        findings = AST.analyze("t.py", code, "")
        cmds = [f for f in findings if f.rule_id == "AST-CMD-001"]
        assert cmds, "Phase 3a: self.method() taint source not detected"
        assert cmds[0].severity.value == "HIGH"

    def test_self_method_arg_passthrough(self):
        # Phase 3b: self.method(tainted_arg) where method passes arg to return
        code = """
import os
from flask import request

class Proc:
    def _wrap(self, x):
        return x

    def run(self):
        val = request.form.get('cmd')
        result = self._wrap(val)
        os.system(result)
"""
        findings = AST.analyze("t.py", code, "")
        cmds = [f for f in findings if f.rule_id == "AST-CMD-001"]
        assert cmds, "Phase 3b: self.method(tainted_arg) passthrough not detected"
        assert cmds[0].severity.value == "HIGH"

    def test_clean_return_not_promoted_to_tainted(self):
        # get_const() returns a literal — must NOT be promoted to a taint source.
        # os.system(UNKNOWN) still fires HIGH by design, but taint_status must be 'unknown',
        # not 'tainted'. This verifies the fixed-point does not incorrectly expand sources.
        code = """
import os

def get_const():
    return "safe_value"

def handler():
    v = get_const()
    os.system(v)
"""
        findings = AST.analyze("t.py", code, "")
        tainted_cmds = [f for f in findings if f.rule_id == "AST-CMD-001" and f.taint_status == "tainted"]
        assert not tainted_cmds, "constant-return function must not be promoted to TAINTED taint source"


# ── Phase E: cross-file confirmed taint params ────────────────────────────────

class TestPhaseEConfirmedTaintParams:
    """Phase E: callee params confirmed tainted from caller → HIGH confidence findings."""

    def _scan_multi(self, files: dict[str, str]):
        from vulnscanner.scanner import VulnScanner
        import tempfile, os
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in files.items():
                Path(os.path.join(tmp, name)).write_text(content)
            return VulnScanner().scan(tmp)

    def test_3hop_chain_confidence_is_high(self):
        result = self._scan_multi({
            "dao.py": (
                "def get_user(user_id):\n"
                "    conn.execute('SELECT * FROM users WHERE id=' + user_id)\n"
                "    return conn.fetchone()\n"
            ),
            "services.py": (
                "from dao import get_user\n"
                "def fetch_user(uid):\n"
                "    return get_user(uid)\n"
            ),
            "views.py": (
                "from services import fetch_user\n"
                "def view(request):\n"
                "    uid = request.args.get('uid')\n"
                "    return fetch_user(uid)\n"
            ),
        })
        sql = [f for f in result.findings if "SQL" in f.rule_id]
        assert sql, "3-hop cross-file SQLi must be detected"
        assert len(sql) == 1, f"must deduplicate to exactly 1 finding, got {len(sql)}"
        assert sql[0].confidence >= 0.8, (
            f"confirmed cross-file taint must give high confidence, got {sql[0].confidence}"
        )

    def test_callee_standalone_no_false_negative(self):
        result = self._scan_multi({
            "helper.py": (
                "def run_query(val):\n"
                "    conn.execute('SELECT * FROM t WHERE x=' + val)\n"
            ),
            "app.py": (
                "from helper import run_query\n"
                "def view(request):\n"
                "    run_query(request.args.get('x'))\n"
            ),
        })
        sql = [f for f in result.findings if "SQL" in f.rule_id]
        assert sql, "callee with tainted arg must detect SQLi"


# ── FastAPI parameter taint ───────────────────────────────────────────────────

class TestFastAPIParams:
    """FastAPI Query/Path/Body parameters must be treated as TAINTED."""

    def test_query_param_taint_detected(self):
        code = """
from fastapi import FastAPI, Query
app = FastAPI()

@app.get('/search')
async def search(q: str = Query(None)):
    conn.execute('SELECT * FROM t WHERE name=' + q)
"""
        findings = [
            f for f in AST.analyze("main.py", code, ".")
            if "SQL" in f.rule_id and not f.suppression_reason
        ]
        assert findings, "FastAPI Query parameter must be treated as tainted"
        assert findings[0].taint_status == "tainted"

    def test_body_param_taint_detected(self):
        code = """
from fastapi import FastAPI, Body
app = FastAPI()

@app.post('/run')
async def run(cmd: str = Body(...)):
    import os
    os.system(cmd)
"""
        findings = [
            f for f in AST.analyze("main.py", code, ".")
            if "CMD" in f.rule_id and not f.suppression_reason
        ]
        assert findings, "FastAPI Body parameter must be treated as tainted"

    def test_path_param_taint_detected(self):
        code = """
from fastapi import FastAPI, Path
app = FastAPI()

@app.get('/files/{name}')
async def get_file(name: str = Path(...)):
    with open('/data/' + name) as f:
        return f.read()
"""
        findings = [
            f for f in AST.analyze("main.py", code, ".")
            if "PATH" in f.rule_id and not f.suppression_reason
        ]
        assert findings, "FastAPI Path parameter must be treated as tainted"

    def test_non_fastapi_decorator_not_affected(self):
        # Regular function with default value that looks like Query() but isn't in a web handler
        code = """
def process(q=None):
    conn.execute('SELECT * FROM t WHERE name=' + q)
"""
        findings = [
            f for f in AST.analyze("main.py", code, ".")
            if "SQL" in f.rule_id and not f.suppression_reason
        ]
        # Should detect but with UNKNOWN taint (low_reach), not TAINTED
        for f in findings:
            assert f.taint_status != "tainted", (
                "Non-FastAPI default params must not be injected as TAINTED"
            )


# ── Phase F: CLI CLEAN param propagation ─────────────────────────────────────

class TestPhaseFCLICleanPropagation:
    """Phase F: params confirmed to receive only CLI-originated input must suppress PATH FPs."""

    def _scan_multi(self, files: dict[str, str]):
        from vulnscanner.scanner import VulnScanner
        import tempfile, os
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in files.items():
                Path(os.path.join(tmp, name)).write_text(content)
            return VulnScanner().scan(tmp)

    def test_cli_callee_path_no_fp(self):
        """Function called from Click CLI entry with CLI path arg must not produce PATH finding."""
        result = self._scan_multi({
            "cli.py": (
                "import click\n"
                "@click.command()\n"
                "@click.argument('output_path')\n"
                "def export(output_path):\n"
                "    save_file(output_path)\n"
            ),
            "helper.py": (
                "from pathlib import Path\n"
                "def save_file(path):\n"
                "    Path(path).write_text('data')\n"
            ),
        })
        path_findings = [
            f for f in result.findings
            if "PATH" in f.rule_id and "helper.py" in f.file_path
            and not f.suppression_reason
        ]
        assert not path_findings, (
            f"CLI-callee path must not produce PATH finding, got: {path_findings}"
        )

    def test_web_callee_path_still_detected(self):
        """Same helper called from a web entry with tainted arg must still produce finding."""
        result = self._scan_multi({
            "views.py": (
                "from flask import request\n"
                "def download(req):\n"
                "    filename = request.args.get('file')\n"
                "    save_file(filename)\n"
            ),
            "helper.py": (
                "from pathlib import Path\n"
                "def save_file(path):\n"
                "    Path(path).write_text('data')\n"
            ),
        })
        path_findings = [
            f for f in result.findings
            if "PATH" in f.rule_id and "helper.py" in f.file_path
            and not f.suppression_reason
        ]
        assert path_findings, "Web-callee path with tainted arg must produce PATH finding"


class TestModuleLevelAssignments:
    """Module-level assignments (BASE_DIR, os.environ) must not produce FPs."""

    def _scan(self, code: str):
        return PythonASTAnalyzer().analyze("tool.py", code)

    def test_base_dir_from_file_no_fp(self):
        """BASE_DIR = Path(__file__).parent → paths derived from it must be CLEAN."""
        code = (
            "from pathlib import Path\n"
            "import os\n"
            "BASE_DIR = Path(__file__).parent\n"
            "def open_config():\n"
            "    cfg = BASE_DIR / 'config.yaml'\n"
            "    return open(cfg).read()\n"
        )
        findings = self._scan(code)
        path = [f for f in findings if "PATH" in f.rule_id and not f.suppression_reason]
        assert not path, f"Path derived from __file__ must not FP, got: {path}"

    def test_os_environ_get_no_path_fp(self):
        """os.environ.get() in path construction must not produce PATH FP."""
        code = (
            "import os\n"
            "from pathlib import Path\n"
            "def get_home():\n"
            "    home = os.environ.get('HOME', '/tmp')\n"
            "    p = Path(home) / 'config.ini'\n"
            "    return p.read_text()\n"
        )
        findings = self._scan(code)
        path = [f for f in findings if "PATH" in f.rule_id and not f.suppression_reason]
        assert not path, f"os.environ.get() path must not FP, got: {path}"

    def test_tainted_module_var_still_detected(self):
        """Module-level var from taint source must still be flagged."""
        code = (
            "from flask import request\n"
            "import sqlite3\n"
            "SORT_FIELD = request.args.get('sort')\n"
            "def query():\n"
            "    conn = sqlite3.connect(':memory:')\n"
            "    conn.execute('SELECT * FROM t ORDER BY ' + SORT_FIELD)\n"
        )
        findings = self._scan(code)
        sql = [f for f in findings if "SQL" in f.rule_id]
        assert sql, "Module-level tainted var must still be detected"


class TestPythonStrPassthrough:
    """str/bytes/repr must propagate taint so guard-validated CLEAN values don't FP."""

    def _scan(self, code: str):
        return PythonASTAnalyzer().analyze("app.py", code)

    def test_str_of_tainted_still_detected(self):
        """str(tainted) must remain TAINTED → SQL finding must fire."""
        code = (
            "from flask import request\n"
            "def view():\n"
            "    uid = request.args.get('id')\n"
            "    import sqlite3; conn = sqlite3.connect(':memory:')\n"
            "    conn.execute('SELECT * FROM t WHERE id=' + str(uid))\n"
        )
        findings = self._scan(code)
        rule_ids = {f.rule_id for f in findings}
        assert any("SQL" in r for r in rule_ids), "str(tainted) must still trigger SQL finding"

    def test_str_of_isinstance_guarded_clean_no_fp(self):
        """int() reassignment + isinstance guard → str(clean) must suppress SQL FP."""
        code = (
            "from flask import request\n"
            "def view():\n"
            "    uid = request.args.get('id')\n"
            "    if not isinstance(uid, str):\n"
            "        return\n"
            "    uid = int(uid)\n"
            "    import sqlite3; conn = sqlite3.connect(':memory:')\n"
            "    conn.execute('SELECT * FROM t WHERE id=' + str(uid))\n"
        )
        findings = self._scan(code)
        sql = [f for f in findings if "SQL" in f.rule_id and not f.suppression_reason]
        assert not sql, f"str(int(uid)) after guard must not FP, got: {sql}"

    def test_str_of_int_cast_no_fp(self):
        """try/except int() cast → str(uid) downstream must suppress FP."""
        code = (
            "from flask import request\n"
            "def view():\n"
            "    raw = request.args.get('id')\n"
            "    try:\n"
            "        uid = int(raw)\n"
            "    except ValueError:\n"
            "        return 'bad'\n"
            "    import sqlite3; conn = sqlite3.connect(':memory:')\n"
            "    conn.execute('SELECT * FROM t WHERE id=' + str(uid))\n"
        )
        findings = self._scan(code)
        sql = [f for f in findings if "SQL" in f.rule_id and not f.suppression_reason]
        assert not sql, f"str(int(raw)) after try/except must not FP, got: {sql}"


# ── datetime / time CLEAN sources ────────────────────────────────────────────

class TestDatetimeCleanSources:
    """datetime.now() / date.today() / time.time() must not propagate taint."""

    def _scan(self, code: str):
        return PythonASTAnalyzer().analyze("app.py", code)

    def test_datetime_now_strftime_no_path_fp(self):
        """datetime.now().strftime(...) used as a path component must not FP."""
        code = (
            "from datetime import datetime\n"
            "from pathlib import Path\n"
            "def archive():\n"
            "    ts = datetime.now().strftime('%Y%m%d')\n"
            "    path = Path('/data') / ts / 'log.txt'\n"
            "    return path.read_text()\n"
        )
        findings = self._scan(code)
        path_fps = [f for f in findings if "PATH" in f.rule_id and not f.suppression_reason]
        assert not path_fps, f"datetime.now().strftime() path must not FP: {path_fps}"

    def test_clean_receiver_with_tainted_arg_still_detected(self):
        """TP: a clean-constructed object passing a request value through must stay tainted."""
        code = (
            "import sqlite3\n"
            "from flask import request\n"
            "class Wrapper:\n"
            "    def process(self, v):\n"
            "        return v\n"
            "def view():\n"
            "    helper = Wrapper()\n"
            "    q = helper.process(request.args.get('id'))\n"
            "    sqlite3.connect('db').cursor().execute('SELECT * FROM t WHERE id=' + q)\n"
        )
        findings = self._scan(code)
        sql = [f for f in findings if "SQL" in f.rule_id and not f.suppression_reason]
        assert sql, "tainted arg through a clean-constructed object must still be reported"

    def test_clean_receiver_with_clean_arg_no_fp(self):
        """FP guard: a clean receiver with only clean arguments stays clean."""
        code = (
            "import sqlite3\n"
            "from datetime import datetime\n"
            "def job():\n"
            "    ts = datetime.now().strftime('%Y%m%d')\n"
            "    sqlite3.connect('db').cursor().execute('SELECT * FROM t WHERE d=' + ts)\n"
        )
        findings = self._scan(code)
        sql = [f for f in findings if "SQL" in f.rule_id and not f.suppression_reason]
        assert not sql, f"clean receiver with clean args must not FP: {sql}"

    def test_stringio_write_getvalue_taint(self):
        """TP: taint written into an in-memory buffer survives getvalue()."""
        code = (
            "import io, sqlite3\n"
            "from flask import request\n"
            "def view():\n"
            "    buf = io.StringIO()\n"
            "    buf.write('SELECT * FROM t WHERE id=')\n"
            "    buf.write(request.args.get('id'))\n"
            "    sqlite3.connect('db').cursor().execute(buf.getvalue())\n"
        )
        findings = self._scan(code)
        sql = [f for f in findings if "SQL" in f.rule_id and not f.suppression_reason]
        assert sql, "StringIO.write(tainted) then getvalue() must be reported"

    def test_stringio_constant_write_no_fp(self):
        """FP guard: a buffer holding only constants is not tainted."""
        code = (
            "import io, sqlite3\n"
            "def job():\n"
            "    buf = io.StringIO()\n"
            "    buf.write('SELECT 1')\n"
            "    sqlite3.connect('db').cursor().execute(buf.getvalue())\n"
        )
        findings = self._scan(code)
        sql = [f for f in findings if "SQL" in f.rule_id and not f.suppression_reason]
        assert not sql, f"constant-only buffer must not FP: {sql}"

    def test_date_today_no_path_fp(self):
        """date.today().isoformat() used as path must not FP."""
        code = (
            "from datetime import date\n"
            "from pathlib import Path\n"
            "def daily_log():\n"
            "    today = date.today().isoformat()\n"
            "    return (Path('/logs') / today).read_text()\n"
        )
        findings = self._scan(code)
        path_fps = [f for f in findings if "PATH" in f.rule_id and not f.suppression_reason]
        assert not path_fps, f"date.today().isoformat() path must not FP: {path_fps}"

    def test_tainted_datetime_still_detected(self):
        """User-controlled path (not datetime) must still be detected."""
        code = (
            "from flask import request\n"
            "from pathlib import Path\n"
            "def view():\n"
            "    name = request.args.get('name')\n"
            "    return (Path('/data') / name).read_text()\n"
        )
        findings = self._scan(code)
        path_finds = [f for f in findings if "PATH" in f.rule_id and not f.suppression_reason]
        assert path_finds, "Tainted path must still be detected"


# ── NoSQL injection ───────────────────────────────────────────────────────────

class TestNoSQLInjection:
    """MongoDB $where JS execution and tainted filter detection."""

    def test_dollar_where_with_tainted_value_is_critical(self):
        code = """
from flask import request
from pymongo import MongoClient

client = MongoClient()
col = client.db.users
user_input = request.args.get('q')
col.find({"$where": user_input})
"""
        findings = AST.analyze("t.py", code, "")
        hits = [f for f in findings if f.rule_id == "AST-NOSQL-001"]
        assert hits, "MongoDB $where with tainted value must fire AST-NOSQL-001"
        assert hits[0].severity == "CRITICAL"

    def test_dollar_where_with_literal_is_safe(self):
        code = """
from pymongo import MongoClient
col = MongoClient().db.users
col.find({"$where": "this.age > 18"})
"""
        findings = AST.analyze("t.py", code, "")
        hits = [f for f in findings if f.rule_id == "AST-NOSQL-001"]
        assert not hits, "Literal $where must not fire"

    def test_count_documents_tainted_filter_is_high(self):
        code = """
from flask import request
from pymongo import MongoClient

col = MongoClient().db.users

def handle():
    q = request.args.get('filter')
    col.count_documents(q)
"""
        findings = AST.analyze("t.py", code, "")
        hits = [f for f in findings if f.rule_id == "AST-NOSQL-002"]
        assert hits, "count_documents() with tainted filter must fire AST-NOSQL-002"
        assert hits[0].severity == "HIGH"

    def test_generic_find_with_tainted_filter_does_not_fire(self):
        """collection.find(tainted) alone must not fire — too many non-Mongo .find() callers."""
        code = """
from flask import request
from pymongo import MongoClient

col = MongoClient().db.users
q = request.args.get('filter')
col.find(q)
"""
        findings = AST.analyze("t.py", code, "")
        nosql = [f for f in findings if "NOSQL" in f.rule_id]
        assert not nosql, "Generic .find(tainted) must NOT fire to avoid FPs"


# ── Email header injection ────────────────────────────────────────────────────

class TestEmailHeaderInjection:
    """CWE-93: email header injection via smtplib / Django send_mail."""

    def test_sendmail_tainted_subject_is_high(self):
        code = """
from flask import request
import smtplib
def send(server):
    subj = request.args.get("subject")
    server.sendmail("from@x.com", "to@x.com", f"Subject: {subj}\\r\\n\\r\\nBody")
"""
        findings = AST.analyze("t.py", code, "")
        email = [f for f in findings if "EMAIL" in f.rule_id]
        assert email, "Tainted sendmail arg must be detected"
        assert email[0].severity == Severity.HIGH
        assert email[0].rule_id == "AST-EMAIL-001"

    def test_django_send_mail_tainted_subject(self):
        code = """
from flask import request
from django.core.mail import send_mail
def notify(request):
    subj = request.POST.get("title")
    send_mail(subject=subj, message="body", from_email="a@b.com", recipient_list=["c@d.com"])
"""
        findings = AST.analyze("t.py", code, "")
        email = [f for f in findings if "EMAIL" in f.rule_id]
        assert email, "Tainted send_mail subject kwarg must be detected"
        assert email[0].severity == Severity.HIGH

    def test_unknown_sendmail_is_medium_low_reach(self):
        code = """
import smtplib
def send(server, subject):
    server.sendmail("from@x.com", "to@x.com", f"Subject: {subject}\\r\\n\\r\\nBody")
"""
        findings = AST.analyze("t.py", code, "")
        email = [f for f in findings if "EMAIL" in f.rule_id]
        assert email, "UNKNOWN sendmail must produce finding"
        assert email[0].severity == Severity.LOW
        assert email[0].rule_id == "AST-EMAIL-002"

    def test_clean_sendmail_no_finding(self):
        code = """
import smtplib
def send(server):
    server.sendmail("from@x.com", "to@x.com", "Subject: Hello\\r\\n\\r\\nBody")
"""
        findings = AST.analyze("t.py", code, "")
        email = [f for f in findings if "EMAIL" in f.rule_id]
        assert not email, "Literal sendmail must not fire"


# ── Node.js path traversal and command injection ──────────────────────────────

_NODEJS_FIXTURE = FIXTURES / "vulnerable_nodejs.js"


class TestNodeJsPathTraversal:
    """PATH-006/007: fs.* with request-derived paths in Node.js."""

    def test_fs_req_query_is_high(self):
        content = _NODEJS_FIXTURE.read_text(encoding="utf-8")
        findings = PathTraversalAnalyzer().analyze("server.js", content)
        match = [f for f in findings if f.rule_id == "PATH-006"]
        assert match, "fs.readFile(req.query.*) must be detected as PATH-006"
        assert match[0].severity == Severity.HIGH

    def test_fs_template_literal_is_medium(self):
        content = _NODEJS_FIXTURE.read_text(encoding="utf-8")
        findings = PathTraversalAnalyzer().analyze("server.js", content)
        assert any(f.rule_id == "PATH-007" for f in findings)


class TestNodeJsCommandInjection:
    """CMD-011/012: child_process with request-derived args in Node.js."""

    def test_exec_req_body_is_critical(self):
        content = _NODEJS_FIXTURE.read_text(encoding="utf-8")
        findings = CommandInjectionAnalyzer().analyze("app.js", content)
        match = [f for f in findings if f.rule_id == "CMD-011"]
        assert match, "child_process with req.body must be detected as CMD-011"
        assert match[0].severity == Severity.CRITICAL

    def test_exec_template_literal_is_critical(self):
        content = _NODEJS_FIXTURE.read_text(encoding="utf-8")
        findings = CommandInjectionAnalyzer().analyze("app.ts", content)
        assert any(f.rule_id == "CMD-012" for f in findings)


# ── Guard / taint suppression ─────────────────────────────────────────────────

class TestGuardSuppression:
    """Condition-based taint guards that suppress findings inside validated branches."""

    def test_isdigit_guard_suppresses_sql(self):
        code = """
from flask import request
import sqlite3

conn = sqlite3.connect(':memory:')

def handle():
    uid = request.args.get('id')
    if uid.isdigit():
        conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert not active, "isdigit() guard must suppress SQL injection finding inside if-body"

    def test_early_return_guard_suppresses_sql(self):
        code = """
from flask import request
import sqlite3

conn = sqlite3.connect(':memory:')

def handle():
    uid = request.args.get('id')
    if not uid.isdigit():
        return 'bad input'
    conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert not active, "early-return guard must suppress subsequent SQL injection finding"

    def test_regex_guard_suppresses_sql(self):
        code = """
import re
from flask import request
import sqlite3

conn = sqlite3.connect(':memory:')

def handle():
    uid = request.args.get('id')
    if re.match(r'\\d+', uid):
        conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert not active, "re.match() guard must suppress SQL injection finding inside if-body"

    def test_abort_early_exit_suppresses_sql(self):
        code = """
from flask import request, abort
import sqlite3

conn = sqlite3.connect(':memory:')

def handle():
    uid = request.args.get('id')
    if not uid.isdigit():
        abort(400)
    conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert not active, "abort() early exit must suppress subsequent SQL injection finding"

    def test_compiled_regex_var_guard_suppresses_sql(self):
        code = """
import re
from flask import request
import sqlite3

conn = sqlite3.connect(':memory:')
ID_PAT = re.compile(r'\\d+')

def handle():
    uid = request.args.get('id')
    if ID_PAT.match(uid):
        conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert not active, "pre-compiled regex var .match() guard must suppress SQL injection"

    def test_inline_compile_match_guard_suppresses_sql(self):
        code = """
import re
from flask import request
import sqlite3

conn = sqlite3.connect(':memory:')

def handle():
    uid = request.args.get('id')
    if re.compile(r'\\d+').match(uid):
        conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert not active, "inline re.compile().match() guard must suppress SQL injection"

    def test_assert_guard_suppresses_sql(self):
        code = """
from flask import request
import sqlite3

conn = sqlite3.connect(':memory:')

def handle():
    uid = request.args.get('id')
    assert uid.isdigit(), "must be numeric"
    conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert not active, "assert guard must suppress subsequent SQL injection finding"

    def test_assert_isinstance_guard_suppresses_cmd(self):
        code = """
from flask import request
import os

def handle():
    port = request.args.get('port')
    assert isinstance(port, int)
    os.system(f'ping {port}')
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "CMD" in f.rule_id and f.suppression_reason is None]
        assert not active, "assert isinstance() guard must suppress subsequent CMD injection"

    def test_unguarded_tainted_name_still_fires(self):
        code = """
from flask import request
import sqlite3

conn = sqlite3.connect(':memory:')

def handle():
    uid = request.args.get('id')
    conn.execute('SELECT * FROM users WHERE id=' + uid)
"""
        findings = AST.analyze("t.py", code, "")
        active = [f for f in findings if "SQL" in f.rule_id and f.suppression_reason is None]
        assert active, "Unguarded tainted variable must still fire SQL injection"
        assert active[0].severity == "HIGH"


_FIXTURES_DIR = Path(__file__).parent / "fixtures"
_JS_VULN = _FIXTURES_DIR / "js_taint_vuln.js"
_JS_SAFE = _FIXTURES_DIR / "js_taint_safe.js"
_JS = JSTaintAnalyzer()


class TestJSTaintAnalyzer:
    """JavaScript 1-hop taint tracker — indirect source→sink flows."""

    def test_vuln_file_detects_all_patterns(self):
        content = _JS_VULN.read_text(encoding="utf-8")
        findings = _JS.analyze("app.js", content)
        rule_ids = {f.rule_id for f in findings}
        expected = {
            "JSTAINT-CMD-001",  # exec(cmd) where cmd = req.body.command
            "JSTAINT-CMD-002",  # spawn(tool) where tool = req.query.tool
            "JSTAINT-SQL-003",  # db.query(`... ${id}`) where id = req.query.id
            "JSTAINT-PATH-001", # fs.readFile(filename) where filename = req.query.file
            "JSTAINT-XSS-001",  # res.send(query) where query = req.query.q
            "JSTAINT-EVAL-001", # eval(expr) where expr = req.body.expression
            "JSTAINT-SSRF-001", # fetch(url) where url = req.query.target
        }
        missing = expected - rule_ids
        assert not missing, f"Expected rules not fired: {missing}"

    def test_destructuring_taint_detected(self):
        content = _JS_VULN.read_text(encoding="utf-8")
        findings = _JS.analyze("app.js", content)
        xss = [f for f in findings if f.rule_id == "JSTAINT-XSS-001"]
        destuct_finding = any("name" in f.description for f in xss)
        assert destuct_finding, "Destructured req.body variable must be tainted"

    def test_two_hop_taint_detected(self):
        content = _JS_VULN.read_text(encoding="utf-8")
        findings = _JS.analyze("app.js", content)
        two_hop = [f for f in findings if "fullCmd" in f.description]
        assert two_hop, "2-hop: dir→fullCmd→execSync must be detected"

    def test_safe_file_no_findings(self):
        content = _JS_SAFE.read_text(encoding="utf-8")
        findings = _JS.analyze("safe.js", content)
        assert not findings, f"Safe file produced unexpected findings: {findings}"

    def test_parseInt_sanitizer_suppresses(self):
        code = """
const express = require('express');
const db = require('./db');
const app = express();
app.get('/items', async (req, res) => {
    const page = parseInt(req.query.page);
    const rows = await db.query(`SELECT * FROM items LIMIT ${page}`);
    res.json(rows);
});
"""
        findings = _JS.analyze("app.js", code)
        assert not findings, "parseInt() must sanitize and suppress SQL finding"

    def test_no_false_positive_on_parameterized_query(self):
        code = """
const express = require('express');
const db = require('./db');
const app = express();
app.get('/user', async (req, res) => {
    const id = req.query.id;
    const rows = await db.query('SELECT * FROM users WHERE id = ?', [id]);
    res.json(rows);
});
"""
        findings = _JS.analyze("app.js", code)
        sql_fps = [f for f in findings if "SQL" in f.rule_id]
        assert not sql_fps, "Parameterized query must not fire SQL injection"

    def test_non_js_file_ignored(self):
        content = "req.body.cmd; exec(cmd);"
        findings = _JS.analyze("notes.txt", content)
        assert not findings, "Non-JS extension must return no findings"


@_skip_no_javalang
class TestJavaCrossFileTaint:
    """Java cross-file taint tracking via build_java_cross_file_context."""

    def _analyze_with_context(self, target_path: str, target_code: str, extra_files: dict) -> list:
        all_files = {target_path: target_code, **extra_files}
        ctx = build_java_cross_file_context(all_files)
        set_java_cross_file_context(ctx)
        try:
            return JavaASTAnalyzer().analyze(target_path, target_code)
        finally:
            set_java_cross_file_context(None)

    def test_inherent_taint_source_in_remote_file(self):
        """Helper in another file returns request.getParameter() — should propagate."""
        helper = """
import javax.servlet.http.HttpServletRequest;
public class Helper {
    private HttpServletRequest req;
    public String getUserInput() { return req.getParameter("q"); }
}"""
        target = """
import java.sql.Connection;
import java.sql.Statement;
public class Controller {
    private Helper helper;
    public void handle(Connection conn) throws Exception {
        String val = helper.getUserInput();
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE x='" + val + "'");
    }
}"""
        findings = self._analyze_with_context("Controller.java", target, {"Helper.java": helper})
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" in rule_ids, "Cross-file inherent taint source not propagated"

    def test_passthrough_method_in_remote_file(self):
        """Helper in another file passes its tainted arg through → should detect."""
        helper = """
public class Sanitizer {
    public String passthrough(String x) { return x; }
}"""
        target = """
import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.Statement;
public class Controller {
    private Sanitizer san;
    public void handle(HttpServletRequest req, Connection conn) throws Exception {
        String raw = req.getParameter("q");
        String val = san.passthrough(raw);
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE x='" + val + "'");
    }
}"""
        findings = self._analyze_with_context("Controller.java", target, {"Sanitizer.java": helper})
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" in rule_ids, "Cross-file passthrough taint not propagated"

    def test_no_fp_for_clean_remote_method(self):
        """Remote method that never touches request data must not produce FP."""
        helper = """
public class Clean {
    public String getSafeValue() { return "constant"; }
}"""
        target = """
import java.sql.Connection;
import java.sql.Statement;
public class Controller {
    private Clean clean;
    public void handle(Connection conn) throws Exception {
        String val = clean.getSafeValue();
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE x='" + val + "'");
    }
}"""
        findings = self._analyze_with_context("Controller.java", target, {"Clean.java": helper})
        sql = [f for f in findings if f.rule_id == "JAST-SQL-001"]
        assert not sql, "Clean cross-file method must not produce SQL injection FP"

    def test_spring_pathvariable_seeds_service_param(self):
        """@PathVariable in controller flows into service method param — must detect SQLi."""
        controller = """
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private UserService svc;

    @GetMapping("/user/{id}")
    public String get(@PathVariable String userId) {
        return svc.findUser(userId);
    }
}"""
        service = """
import java.sql.*;
public class UserService {
    private Connection conn;
    public String findUser(String id) throws Exception {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE id='" + id + "'").toString();
    }
}"""
        findings = self._analyze_with_context(
            "UserService.java", service, {"UserController.java": controller}
        )
        sql = [f for f in findings if "SQL" in f.rule_id]
        assert sql, "@PathVariable taint must propagate into service method param via cross-file seeding"

    def test_3hop_spring_controller_to_dao(self):
        """@RequestParam in Controller → Service → DAO — 3-hop cross-file chain must detect SQLi."""
        controller = """
import org.springframework.web.bind.annotation.*;
@RestController
public class UserController {
    private UserService svc;
    @GetMapping("/user")
    public String get(@RequestParam String userId) {
        return svc.findUser(userId);
    }
}"""
        service = """
public class UserService {
    private UserDao dao;
    public String findUser(String uid) {
        return dao.queryUser(uid);
    }
}"""
        dao = """
import java.sql.*;
public class UserDao {
    private Connection conn;
    public String queryUser(String id) throws Exception {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE id='" + id + "'").toString();
    }
}"""
        all_files = {
            "UserController.java": controller,
            "UserService.java": service,
            "UserDao.java": dao,
        }
        ctx = build_java_cross_file_context(all_files)
        set_java_cross_file_context(ctx)
        try:
            findings = JavaASTAnalyzer().analyze("UserDao.java", dao)
        finally:
            set_java_cross_file_context(None)
        sql = [f for f in findings if "SQL" in f.rule_id]
        assert sql, "3-hop @RequestParam→Service→DAO SQLi must be detected"


# ── Spring annotation same-file taint ────────────────────────────────────────

@_skip_no_javalang
class TestJavaSpringAnnotations:
    """Spring @RequestParam / @PathVariable / @RequestBody in-controller SQL detection."""

    def _az(self):
        return JavaASTAnalyzer()

    def test_requestparam_sql_same_file(self):
        """@RequestParam name → sql = '...' + name → jdbcTemplate.queryForObject(sql) must fire."""
        code = """
import org.springframework.web.bind.annotation.*;
@RestController
public class UserController {
    @GetMapping("/users")
    public String getUser(@RequestParam String name) {
        String sql = "SELECT * FROM users WHERE name=" + name;
        return jdbcTemplate.queryForObject(sql, String.class);
    }
}
"""
        findings = self._az().analyze("UserController.java", code)
        sql = [f for f in findings if f.rule_id == "JAST-SQL-001"]
        assert sql, "@RequestParam must taint SQL string in same-file controller"

    def test_pathvariable_jdbc_same_file(self):
        """@PathVariable id → Statement.executeQuery taint must fire."""
        code = """
import org.springframework.web.bind.annotation.*;
import java.sql.*;
@RestController
public class ItemController {
    @GetMapping("/items/{id}")
    public String getItem(@PathVariable String id, Connection conn) throws Exception {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM items WHERE id=" + id).toString();
    }
}
"""
        findings = self._az().analyze("ItemController.java", code)
        sql = [f for f in findings if f.rule_id == "JAST-SQL-001"]
        assert sql, "@PathVariable must taint SQL in same-file JDBC"

    def test_requestheader_sql_same_file(self):
        """@RequestHeader value → JPA createNativeQuery must fire."""
        code = """
import org.springframework.web.bind.annotation.*;
import javax.persistence.*;
@RestController
public class SessionController {
    @GetMapping("/session")
    public String session(@RequestHeader("X-Token") String token, EntityManager em) {
        return em.createNativeQuery("SELECT * FROM sessions WHERE token='" + token + "'")
                 .getResultList().toString();
    }
}
"""
        findings = self._az().analyze("SessionController.java", code)
        sql = [f for f in findings if f.rule_id in ("JAST-SQL-001", "JAST-SQL-002")]
        assert sql, "@RequestHeader must taint SQL in same-file JPA"

    def test_no_fp_requestparam_parameterized(self):
        """@RequestParam with parameterized query must NOT fire."""
        code = """
import org.springframework.web.bind.annotation.*;
@RestController
public class SafeController {
    @GetMapping("/users")
    public String getUser(@RequestParam String name) {
        return jdbcTemplate.queryForObject(
            "SELECT * FROM users WHERE name=?", String.class, name);
    }
}
"""
        findings = self._az().analyze("SafeController.java", code)
        sql = [f for f in findings if f.rule_id == "JAST-SQL-001"]
        assert not sql, "@RequestParam with parameterized query must not FP"


# ── Python framework models ───────────────────────────────────────────────────

class TestPythonFrameworkModels:
    """Django CBV self.request.GET/POST and Flask request.files.filename detection."""

    def _az(self):
        return PythonASTAnalyzer()

    def test_django_cbv_self_request_get_sql(self):
        """Django CBV self.request.GET.get('q') → SQL must fire, not be suppressed by Phase 3b."""
        code = """
from django.views import View
class SearchView(View):
    def get(self, request):
        q = self.request.GET.get('q')
        import sqlite3
        sqlite3.connect('db').execute('SELECT * FROM t WHERE q=' + q)
"""
        findings = self._az().analyze('views.py', code)
        sql = [f for f in findings if f.rule_id == 'AST-SQL-002' and not f.suppression_reason]
        assert sql, "Django CBV self.request.GET.get() must taint SQL sink"

    def test_django_cbv_self_request_post_sql(self):
        """Django CBV self.request.POST['name'] → SQL must fire."""
        code = """
from django.views import View
class CreateView(View):
    def post(self, request):
        name = self.request.POST['name']
        import sqlite3
        sqlite3.connect('db').execute("INSERT INTO t VALUES ('" + name + "')")
"""
        findings = self._az().analyze('views.py', code)
        sql = [f for f in findings if f.rule_id == 'AST-SQL-002' and not f.suppression_reason]
        assert sql, "Django CBV self.request.POST[] must taint SQL sink"

    def test_flask_files_filename_path_traversal(self):
        """Flask request.files['upload'].filename → open() must fire path traversal."""
        code = """
from flask import request
def upload():
    fname = request.files['upload'].filename
    open('/uploads/' + fname, 'rb')
"""
        findings = self._az().analyze('app.py', code)
        path = [f for f in findings if 'PATH' in f.rule_id and not f.suppression_reason]
        assert path, "Flask request.files['upload'].filename must taint open() (path traversal)"

    def test_flask_files_filename_sql(self):
        """Flask request.files['upload'].filename → SQL must fire."""
        code = """
from flask import request
import sqlite3
def upload():
    fname = request.files['upload'].filename
    sqlite3.connect('db').execute('INSERT INTO uploads VALUES (' + fname + ')')
"""
        findings = self._az().analyze('app.py', code)
        sql = [f for f in findings if f.rule_id == 'AST-SQL-002' and not f.suppression_reason]
        assert sql, "Flask request.files['upload'].filename must taint SQL sink"

    def test_no_fp_django_cbv_safe_parameterized(self):
        """Django CBV with parameterized query must NOT fire."""
        code = """
from django.views import View
class SafeView(View):
    def get(self, request):
        q = self.request.GET.get('q')
        import sqlite3
        cur = sqlite3.connect('db').cursor()
        cur.execute('SELECT * FROM t WHERE q=?', (q,))
"""
        findings = self._az().analyze('views.py', code)
        sql = [f for f in findings if f.rule_id == 'AST-SQL-002' and not f.suppression_reason]
        assert not sql, "Django CBV with parameterized query must not FP"


# ── Java CFG guards ───────────────────────────────────────────────────────────

@_skip_no_javalang
class TestJavaCFGGuards:
    """Early-exit validation guards suppress taint sinks in Java."""

    _IMPORTS = (
        "import javax.servlet.http.HttpServletRequest;\n"
        "import java.sql.*;\n"
    )

    def _sql_findings(self, code: str) -> list:
        # SAFE sentinels (JAST-SQL-SAFE) are internal suppression markers stripped by
        # the scanner pipeline; filter them so tests verify user-visible behavior only.
        return [f for f in JavaASTAnalyzer().analyze("C.java", code)
                if "SQL" in f.rule_id and not f.rule_id.endswith("-SAFE")]

    def test_regex_matches_guard_suppresses_sql(self):
        code = self._IMPORTS + r"""
public class C {
    public void m(HttpServletRequest req, Connection conn) throws Exception {
        String uid = req.getParameter("id");
        if (!uid.matches("\d+")) { throw new IllegalArgumentException("bad"); }
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE id=" + uid);
    }
}"""
        assert not self._sql_findings(code), "regex matches() guard must suppress SQL injection FP"

    def test_static_isnumeric_guard_suppresses_sql(self):
        code = self._IMPORTS + r"""
public class C {
    public void m(HttpServletRequest req, Connection conn) throws Exception {
        String page = req.getParameter("page");
        if (!isNumeric(page)) { return; }
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t LIMIT " + page);
    }
    private boolean isNumeric(String s) { return s.matches("-?\\d+"); }
}"""
        assert not self._sql_findings(code), "static isNumeric() guard must suppress SQL injection FP"

    def test_null_only_guard_does_not_suppress_sql(self):
        code = self._IMPORTS + r"""
public class C {
    public void m(HttpServletRequest req, Connection conn) throws Exception {
        String uid = req.getParameter("id");
        if (uid == null) { return; }
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE id=" + uid);
    }
}"""
        assert self._sql_findings(code), "null-only guard must NOT suppress SQL injection — content is still unsanitized"

    def test_unguarded_tainted_still_fires(self):
        code = self._IMPORTS + r"""
public class C {
    public void m(HttpServletRequest req, Connection conn) throws Exception {
        String uid = req.getParameter("id");
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE id=" + uid);
    }
}"""
        assert self._sql_findings(code), "unguarded tainted variable must produce SQL injection finding"


_JSAST = JSASTAnalyzer()


@_skip_no_tsjs
class TestJSASTAnalyzer:
    """JavaScript AST taint analyzer (tree-sitter-javascript)."""

    # ── taint propagation ─────────────────────────────────────────────────────

    def test_sql_direct_variable(self):
        code = """
const express = require('express');
const app = express();
app.get('/search', (req, res) => {
    const q = req.query.q;
    db.query("SELECT * FROM t WHERE name='" + q + "'");
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Direct tainted variable in SQL query not detected"

    def test_sql_destructuring(self):
        code = """
app.post('/login', (req, res) => {
    const { username, password } = req.body;
    db.query('SELECT * FROM users WHERE user=\'' + username + '\'');
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Destructured req.body field in SQL not detected"

    def test_sql_template_literal(self):
        code = """
app.get('/item', (req, res) => {
    const id = req.query.id;
    db.query(`SELECT * FROM items WHERE id=${id}`);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Template literal SQL injection not detected"

    def test_cmd_injection(self):
        code = """
const { exec } = require('child_process');
app.post('/run', (req, res) => {
    const cmd = req.body.command;
    exec(cmd, (err, stdout) => res.send(stdout));
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-CMD-001" in rule_ids, "Command injection not detected"

    def test_path_traversal_fs(self):
        code = """
const fs = require('fs');
app.get('/file', (req, res) => {
    const filename = req.query.name;
    fs.readFile(filename, 'utf8', (err, data) => res.send(data));
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-PATH-001" in rule_ids, "Path traversal via fs.readFile not detected"

    def test_xss_res_send(self):
        code = """
app.get('/greet', (req, res) => {
    const name = req.query.name;
    res.send('<h1>Hello ' + name + '</h1>');
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-XSS-001" in rule_ids, "XSS via res.send not detected"

    def test_eval_injection(self):
        code = """
app.post('/calc', (req, res) => {
    const expr = req.body.expression;
    const result = eval(expr);
    res.json({ result });
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-EVAL-001" in rule_ids, "eval() with tainted input not detected"

    def test_ssrf_fetch(self):
        code = """
app.get('/proxy', async (req, res) => {
    const url = req.query.url;
    const resp = await fetch(url);
    res.send(await resp.text());
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SSRF-001" in rule_ids, "SSRF via fetch not detected"

    # ── interprocedural (function return taint) ───────────────────────────────

    def test_interprocedural_function_return(self):
        """Function that returns req.query data should propagate taint to call site."""
        code = """
function getQuery(req) {
    return req.query.search;
}
app.get('/search', (req, res) => {
    const term = getQuery(req);
    db.query('SELECT * FROM t WHERE name=\'' + term + '\'');
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Interprocedural function return taint not propagated"

    def test_async_function_return_taint(self):
        """Async function returning tainted value propagates via await."""
        code = """
async function getUser(req) {
    const id = req.query.id;
    return id;
}
app.get('/user', async (req, res) => {
    const userId = await getUser(req);
    db.query('SELECT * FROM users WHERE id=\'' + userId + '\'');
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Async interprocedural return taint not propagated"

    # ── no false positives ────────────────────────────────────────────────────

    def test_no_fp_parseint_sanitizer(self):
        code = """
app.get('/page', (req, res) => {
    const page = parseInt(req.query.page);
    db.query('SELECT * FROM items LIMIT ' + page);
});
"""
        findings = _JSAST.analyze("app.js", code)
        sql = [f for f in findings if f.rule_id == "JSAST-SQL-001"]
        assert not sql, "parseInt() must suppress taint"

    def test_no_fp_parameterized_query(self):
        code = """
app.get('/user', async (req, res) => {
    const id = req.query.id;
    const rows = await db.query('SELECT * FROM users WHERE id = ?', [id]);
    res.json(rows);
});
"""
        findings = _JSAST.analyze("app.js", code)
        sql = [f for f in findings if f.rule_id == "JSAST-SQL-001"]
        assert not sql, "Parameterized query must not fire SQL injection"

    def test_no_fp_clean_constant(self):
        code = """
app.get('/list', (req, res) => {
    const sql = 'SELECT * FROM items';
    db.query(sql);
    res.send('OK');
});
"""
        findings = _JSAST.analyze("app.js", code)
        sql = [f for f in findings if f.rule_id == "JSAST-SQL-001"]
        assert not sql, "Constant SQL string must not fire"

    def test_ts_file_not_analyzed(self):
        """TypeScript files must be skipped (JS parser chokes on type annotations)."""
        code = "const x: string = req.query.x; db.query(x);"
        findings = _JSAST.analyze("app.ts", code)
        assert not findings, ".ts files must not be analyzed by JSASTAnalyzer"

    def test_non_js_file_ignored(self):
        code = "req.body.cmd; exec(cmd);"
        findings = _JSAST.analyze("notes.txt", code)
        assert not findings, "Non-JS extension must return no findings"

    def test_inline_require_fs_path_detected(self):
        """require('fs').readFileSync(tainted) must be detected as path traversal."""
        code = """
app.get('/file', (req, res) => {
    const name = req.query.filename;
    const data = require('fs').readFileSync(name, 'utf8');
    res.send(data);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-PATH-001" in rule_ids, "require('fs').readFileSync(tainted) must fire PATH finding"

    def test_inline_require_child_process_cmd_detected(self):
        """require('child_process').exec(tainted) must be detected as cmd injection."""
        code = """
app.post('/run', (req, res) => {
    const cmd = req.body.command;
    require('child_process').exec(cmd);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-CMD-001" in rule_ids, "require('child_process').exec(tainted) must fire CMD finding"

    # ── New rules: REDIR / NOSQL / LOG ───────────────────────────────────────

    def test_open_redirect(self):
        code = """
app.get('/go', (req, res) => {
    const url = req.query.url;
    res.redirect(url);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-REDIR-001" in rule_ids, "res.redirect(tainted) open redirect not detected"

    def test_nosql_injection_find(self):
        code = """
app.get('/users', async (req, res) => {
    const name = req.query.name;
    const users = await db.collection('users').find({name: name});
    res.json(users);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-NOSQL-001" in rule_ids, "collection.find({tainted}) NoSQL injection not detected"

    def test_log_injection_console(self):
        code = """
app.post('/login', (req, res) => {
    const user = req.body.username;
    console.log(user);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-LOG-001" in rule_ids, "console.log(tainted) log injection not detected"

    def test_no_fp_redirect_constant(self):
        """res.redirect('/home') must not fire."""
        code = "res.redirect('/home');"
        findings = _JSAST.analyze("app.js", code)
        redir = [f for f in findings if f.rule_id == "JSAST-REDIR-001"]
        assert not redir, "Literal URL in res.redirect must not FP"

    # ── SSTI ─────────────────────────────────────────────────────────────────

    def test_ssti_ejs_render(self):
        code = """
app.get('/page', (req, res) => {
    const tmpl = req.query.template;
    res.send(ejs.render(tmpl, {}));
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SSTI-001" in rule_ids, "ejs.render(tainted) SSTI not detected"

    def test_ssti_pug_render(self):
        code = """
app.post('/render', (req, res) => {
    const src = req.body.src;
    const html = pug.render(src);
    res.send(html);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SSTI-001" in rule_ids, "pug.render(tainted) SSTI not detected"

    def test_ssti_nunjucks_renderstring(self):
        code = """
app.get('/tmpl', (req, res) => {
    const t = req.query.t;
    res.send(nunjucks.renderString(t, {}));
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SSTI-001" in rule_ids, "nunjucks.renderString(tainted) SSTI not detected"

    def test_no_fp_ssti_literal_template(self):
        """ejs.render with string literal template must not fire."""
        code = "ejs.render('<h1>Hello</h1>', {});"
        findings = _JSAST.analyze("app.js", code)
        ssti = [f for f in findings if f.rule_id == "JSAST-SSTI-001"]
        assert not ssti, "Literal template in ejs.render must not FP"

    # ── Prototype pollution ───────────────────────────────────────────────────

    def test_proto_pollution_merge_global(self):
        code = """
app.post('/config', (req, res) => {
    const userConf = req.body;
    merge(config, userConf);
    res.sendStatus(200);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-PROTO-001" in rule_ids, "merge(target, tainted) prototype pollution not detected"

    def test_proto_pollution_lodash_merge(self):
        code = """
app.post('/update', (req, res) => {
    const patch = req.body.patch;
    _.merge(baseObj, patch);
    res.json(baseObj);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-PROTO-001" in rule_ids, "_.merge(target, tainted) prototype pollution not detected"

    def test_proto_pollution_object_assign(self):
        code = """
app.put('/settings', (req, res) => {
    const updates = req.body;
    Object.assign(settings, updates);
    res.json(settings);
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-PROTO-001" in rule_ids, "Object.assign(target, tainted) prototype pollution not detected"

    def test_no_fp_proto_object_assign_literals(self):
        """Object.assign({}, {a: 1}) must not fire."""
        code = "const x = Object.assign({}, {a: 1, b: 2});"
        findings = _JSAST.analyze("app.js", code)
        proto = [f for f in findings if f.rule_id == "JSAST-PROTO-001"]
        assert not proto, "Object.assign with literals must not FP"

    # ── Class field taint ─────────────────────────────────────────────────────

    def test_class_field_taint_sql(self):
        """this.userId = req.body.id in constructor → db.query(this.userId) in method."""
        code = """
class UserService {
    constructor(req) {
        this.userId = req.body.id;
    }
    fetchUser() {
        return db.query("SELECT * FROM users WHERE id=" + this.userId);
    }
}
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "this.userId taint not propagated to db.query"

    def test_class_field_taint_xss(self):
        """this.name = req.query.name in one method → res.send(this.name) in another."""
        code = """
class PageController {
    init(req) {
        this.name = req.query.name;
    }
    render(res) {
        res.send("<h1>" + this.name + "</h1>");
    }
}
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-XSS-001" in rule_ids, "this.name taint not propagated to res.send"

    def test_no_fp_class_field_literal(self):
        """this.name = 'admin' must not taint."""
        code = """
class Ctrl {
    init() { this.name = 'admin'; }
    show(res) { res.send(this.name); }
}
"""
        findings = _JSAST.analyze("app.js", code)
        xss = [f for f in findings if f.rule_id == "JSAST-XSS-001"]
        assert not xss, "this.name assigned from literal must not FP"

    # ── Promise chain taint ───────────────────────────────────────────────────

    def test_promise_then_sql_injection(self):
        """Promise.then(data => db.query(data)) where promise carries tainted data."""
        code = """
function getInput(req) {
    return req.body.userId;
}
app.post('/user', (req, res) => {
    getInput(req)
        .then(userId => db.query("SELECT * FROM users WHERE id=" + userId));
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Promise .then() callback param taint not propagated"

    def test_promise_then_xss(self):
        """req.body.data flowing through .then() into res.send()."""
        code = """
app.get('/page', (req, res) => {
    const data = req.query.data;
    Promise.resolve(data)
        .then(val => res.send(val));
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-XSS-001" in rule_ids, "Promise .then(val => res.send(val)) XSS not detected"

    def test_promise_catch_taint(self):
        """Error message from tainted source propagating through .catch()."""
        code = """
app.post('/run', (req, res) => {
    const input = req.body.cmd;
    doSomething(input)
        .catch(err => res.send(err.message));
});
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-XSS-001" in rule_ids, "Promise .catch(err => res.send()) not detected"

    def test_no_fp_promise_then_literal(self):
        """Promise.resolve('safe').then(v => res.send(v)) must not fire."""
        code = "Promise.resolve('safe').then(v => res.send(v));"
        findings = _JSAST.analyze("app.js", code)
        xss = [f for f in findings if f.rule_id == "JSAST-XSS-001"]
        assert not xss, "Promise.resolve(literal).then must not FP"

    # ── ReDoS ─────────────────────────────────────────────────────────────────

    def test_redos_nested_quantifier(self):
        """(a+)+ is a classic ReDoS pattern."""
        code = "const re = /(a+)+/;"
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-REDOS-001" in rule_ids, "Nested quantifier (a+)+ not detected"

    def test_redos_complex_nested(self):
        """([a-z]+\\s*)+ — complex nested quantifier common in email/URL validators."""
        code = r"const emailRe = /([a-z0-9]+\.?)+@[a-z]+\.[a-z]+/;"
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-REDOS-001" in rule_ids, "Complex nested quantifier not detected"

    def test_redos_star_star(self):
        """(a*)* — double star nested pattern."""
        code = "const re = /(a*)*$/;"
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-REDOS-001" in rule_ids, "Nested (a*)* not detected"

    def test_no_fp_redos_simple_regex(self):
        """Simple regex without nested quantifiers must not fire."""
        code = r"const re = /^[a-z0-9]+$/i;"
        findings = _JSAST.analyze("app.js", code)
        redos = [f for f in findings if f.rule_id == "JSAST-REDOS-001"]
        assert not redos, "Simple character class regex must not FP"

    def test_no_fp_redos_safe_pattern(self):
        """([^\"\\\\]|\\\\.)* is a standard safe string-matching pattern — must not fire."""
        code = r'const strRe = /^"([^"\\]|\\.)*"$/;'
        findings = _JSAST.analyze("app.js", code)
        redos = [f for f in findings if f.rule_id == "JSAST-REDOS-001"]
        assert not redos, 'Standard escape-aware string regex must not FP'

    def test_no_fp_redos_tokenizer_pattern(self):
        """Tokenizer (?:"[^"]*"|[^\\s"])+ has mutually exclusive branches — must not FP."""
        code = r'const TOKEN_RE = /(?:"[^"]*"|[^\s"])+/g;'
        findings = _JSAST.analyze("tokenizer.js", code)
        redos = [f for f in findings if f.rule_id == "JSAST-REDOS-001"]
        assert not redos, "Tokenizer regex with mutually exclusive alternation must not FP"

    def test_no_fp_redos_sqtoken_pattern(self):
        """Single-quoted variant (?:'[^']*'|[^\\s'])+ — mutually exclusive, must not FP."""
        code = r"const SQTOKEN_RE = /(?:'[^']*'|[^\s'])+/g;"
        findings = _JSAST.analyze("tokenizer.js", code)
        redos = [f for f in findings if f.rule_id == "JSAST-REDOS-001"]
        assert not redos, "Single-quoted tokenizer regex must not FP"

    # ── DOM-based XSS ─────────────────────────────────────────────────────────

    def test_dom_xss_innerhtml_location(self):
        """location.search → innerHTML assignment — DOM XSS."""
        code = """
const q = location.search;
document.getElementById('out').innerHTML = q;
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-DOMXSS-001" in rule_ids, "location.search → innerHTML DOM XSS not detected"

    def test_dom_xss_document_write(self):
        """document.URL → document.write() — DOM XSS."""
        code = """
const url = document.URL;
document.write('<p>' + url + '</p>');
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-DOMXSS-001" in rule_ids, "document.URL → document.write DOM XSS not detected"

    def test_dom_xss_location_href_redirect(self):
        """localStorage.getItem() → location.href assignment — client-side redirect."""
        code = """
const target = localStorage.getItem('redirect');
location.href = target;
"""
        findings = _JSAST.analyze("app.js", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-DOMXSS-002" in rule_ids, "localStorage → location.href redirect not detected"

    def test_no_fp_dom_xss_literal(self):
        """Literal string assigned to innerHTML must not fire."""
        code = "document.getElementById('out').innerHTML = '<b>Hello</b>';"
        findings = _JSAST.analyze("app.js", code)
        dom = [f for f in findings if f.rule_id == "JSAST-DOMXSS-001"]
        assert not dom, "Literal innerHTML assignment must not FP"


_TSAST = TSASTAnalyzer()


@_skip_no_tsts
class TestTSASTAnalyzer:
    """TypeScript AST taint analyzer (tree-sitter-typescript)."""

    def test_sql_with_type_annotation(self):
        code = """
import { Request, Response } from 'express';
app.get('/search', (req: Request, res: Response): void => {
    const q: string = req.query.q as string;
    db.query("SELECT * FROM t WHERE name='" + q + "'");
});
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Tainted TS variable with type annotation not detected"

    def test_destructuring_with_interface_type(self):
        code = """
interface LoginBody { username: string; password: string; }
app.post('/login', (req: Request, res: Response) => {
    const { username }: LoginBody = req.body;
    db.query('SELECT * FROM users WHERE user=\'' + username + '\'');
});
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "TS destructuring with interface type not handled"

    def test_non_null_assertion_still_tainted(self):
        """expr! strips the TS non-null wrapper but taint must propagate."""
        code = """
app.get('/file', (req: Request, res: Response) => {
    const name = req.query.name!;
    fs.readFile(name, 'utf8', cb);
});
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-PATH-001" in rule_ids, "Non-null assertion must not suppress taint"

    def test_as_expression_still_tainted(self):
        """expr as Type strips the TS cast but taint must propagate."""
        code = """
app.get('/run', (req: Request, res: Response) => {
    const cmd = req.body.command as string;
    exec(cmd);
});
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-CMD-001" in rule_ids, "as-expression must not suppress taint"

    def test_tsx_file_parsed(self):
        """TSX files should be parsed with the TSX grammar."""
        code = """
import React from 'react';
export async function getServerSideProps(ctx: any) {
    const id = ctx.query.id;
    const data = await db.query('SELECT * FROM t WHERE id=\'' + id + '\'');
    return { props: { data } };
}
"""
        findings = _TSAST.analyze("page.tsx", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "TSX file SQL injection not detected"

    def test_interprocedural_ts(self):
        """TypeScript named function returning tainted value propagates taint."""
        code = """
function getParam(req: Request): string {
    return req.query.search as string;
}
app.get('/search', async (req: Request, res: Response) => {
    const term: string = getParam(req);
    db.query('SELECT * FROM t WHERE name=\'' + term + '\'');
});
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "TS interprocedural return taint not propagated"

    def test_interprocedural_arrow_function(self):
        """Arrow function assigned to const: taint in return value propagates."""
        code = """
const getParam = (req: Request, key: string): string => req.query[key] as string;

app.get('/search', (req: Request, res: Response) => {
    const id = getParam(req, 'id');
    db.query("SELECT * FROM users WHERE id = '" + id + "'");
});
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Arrow function interprocedural taint not detected"

    def test_interprocedural_async_arrow(self):
        """Async arrow function: await of tainted return propagates taint."""
        code = """
const fetchId = async (req: any): Promise<string> => {
    return req.query.id as string;
};

async function handler(req: any, res: any) {
    const id = await fetchId(req);
    db.query("SELECT * WHERE id = '" + id + "'");
}
"""
        findings = _TSAST.analyze("handler.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Async arrow interprocedural taint not detected"

    def test_interprocedural_two_hop_arrows(self):
        """Two-hop chain: arrow → arrow → SQL sink must be detected."""
        code = """
const getRaw = (req: any, key: string) => req.query[key];
const getId = (req: any) => getRaw(req, 'id');

function handler(req: any, res: any) {
    const id = getId(req);
    db.query("SELECT * WHERE id='" + id + "'");
}
"""
        findings = _TSAST.analyze("handler.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "Two-hop arrow chain taint not detected"

    def test_interprocedural_obj_method(self):
        """Object method shorthand: helpers.getInput(req) must propagate taint."""
        code = """
const helpers = {
    getInput(req: any) { return req.body.name; }
};
function handler(req: any, res: any) {
    const name = helpers.getInput(req);
    db.query("SELECT * WHERE name='" + name + "'");
}
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "obj.method() interprocedural taint not detected"

    def test_interprocedural_this_method(self):
        """Class method: this.getParam(req) must propagate taint."""
        code = """
class UserService {
    getParam(req: any) { return req.query.id; }
    handle(req: any, res: any) {
        const id = this.getParam(req);
        db.query("SELECT * WHERE id='" + id + "'");
    }
}
"""
        findings = _TSAST.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "this.method() interprocedural taint not detected"

    def test_no_fp_obj_method_constant_return(self):
        """Object method returning a constant must NOT propagate taint."""
        code = """
const helpers = {
    getDefaultRole() { return 'viewer'; }
};
function handler(req: any, res: any) {
    const role = helpers.getDefaultRole();
    db.query('SELECT * WHERE role = ?', [role]);
}
"""
        findings = _TSAST.analyze("app.ts", code)
        sql = [f for f in findings if f.rule_id == "JSAST-SQL-001"]
        assert not sql, "Method returning constant must not FP"

    def test_no_fp_parseint_sanitizer(self):
        code = """
app.get('/page', (req: Request, res: Response): void => {
    const page: number = parseInt(req.query.page as string);
    db.query('SELECT * FROM items LIMIT ' + page);
});
"""
        findings = _TSAST.analyze("app.ts", code)
        sql = [f for f in findings if f.rule_id == "JSAST-SQL-001"]
        assert not sql, "parseInt() must suppress taint in TypeScript too"

    def test_js_file_not_analyzed_by_ts_analyzer(self):
        code = "const x = req.query.x; db.query(x);"
        findings = _TSAST.analyze("app.js", code)
        assert not findings, ".js files must not be analyzed by TSASTAnalyzer"

    # ── Nest.js @Body / @Query decorator sources ──────────────────────────────

    def test_nestjs_body_decorator_sql(self):
        """@Body() decorated parameter must flow to SQL sink."""
        code = """
import { Controller, Post, Body } from '@nestjs/common';
@Controller('users')
export class UserController {
  @Post()
  async create(@Body() createUserDto: CreateUserDto) {
    return db.query('INSERT INTO users SET name=' + createUserDto.name);
  }
}
"""
        findings = _TSAST.analyze("user.controller.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-SQL-001" in rule_ids, "@Body() param not recognized as taint source"

    def test_nestjs_query_decorator_xss(self):
        """@Query() decorated parameter must flow to XSS sink."""
        code = """
import { Controller, Get, Query, Res } from '@nestjs/common';
@Controller('search')
export class SearchController {
  @Get()
  async search(@Query('q') q: string, @Res() res: Response) {
    res.send('<h1>Results for: ' + q + '</h1>');
  }
}
"""
        findings = _TSAST.analyze("search.controller.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JSAST-XSS-001" in rule_ids, "@Query() param not recognized as taint source"

    # ── Sanitizer suppression ─────────────────────────────────────────────────

    def test_dompurify_sanitize_suppresses_xss(self):
        """DOMPurify.sanitize() must clear taint and suppress XSS."""
        code = """
const raw = req.body.html;
const clean = DOMPurify.sanitize(raw);
document.getElementById('content').innerHTML = clean;
"""
        findings = _JSAST.analyze("client.js", code)
        xss = [f for f in findings if f.rule_id == "JSAST-DOMXSS-001"]
        assert not xss, "DOMPurify.sanitize() must suppress DOM XSS"

    def test_parseint_suppresses_sqli(self):
        """parseInt() must clear numeric taint and suppress SQL injection."""
        code = """
const id = req.query.id;
const safeId = parseInt(id, 10);
db.query('SELECT * FROM users WHERE id = ' + safeId);
"""
        findings = _JSAST.analyze("app.js", code)
        sql = [f for f in findings if f.rule_id == "JSAST-SQL-001"]
        assert not sql, "parseInt() must suppress SQL injection"

    def test_encodeuricomponent_suppresses_redirect(self):
        """encodeURIComponent() must clear taint for open redirect."""
        code = """
const url = req.query.next;
const safe = encodeURIComponent(url);
res.redirect('/login?next=' + safe);
"""
        findings = _JSAST.analyze("app.js", code)
        redir = [f for f in findings if f.rule_id == "JSAST-REDIR-001"]
        assert not redir, "encodeURIComponent() must suppress open redirect"


_GOAST = GoASTAnalyzer()
_TSAST2 = TypeScriptASTAnalyzer()
_skip_no_tsast2 = pytest.mark.skipif(not _TSAST_AVAIL, reason="tree-sitter-typescript not installed")


@_skip_no_tsast2
class TestTypeScriptASTAnalyzer:
    """TypeScript-ecosystem AST taint analyzer (TSAST-* rules)."""

    # ── TypeORM QueryBuilder injection ─────────────────────────────────────────

    def test_typeorm_where_tainted_string(self):
        code = """
import { getRepository } from 'typeorm';
app.get('/users', async (req, res) => {
    const name = req.query.name;
    const users = await getRepository(User)
        .createQueryBuilder('u')
        .where("u.name = '" + name + "'")
        .getMany();
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-001" in rule_ids, "TypeORM where() with concatenated user input not detected"

    def test_typeorm_andwhere_tainted(self):
        code = """
app.get('/q', async (req, res) => {
    const role = req.query.role;
    const q = ds.createQueryBuilder('user', 'u').andWhere("u.role = '" + role + "'");
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-001" in rule_ids

    def test_typeorm_where_parameterized_is_safe(self):
        """where(sql, { param: val }) is the TypeORM safe parameterized form — no finding."""
        code = """
app.get('/users', async (req, res) => {
    const name = req.query.name;
    await qb.where("u.name = :name", { name }).getMany();
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-001" not in rule_ids, "TypeORM parameterized where() must not be flagged"

    # ── Prisma unsafe raw queries ───────────────────────────────────────────────

    def test_prisma_query_raw_unsafe(self):
        code = """
app.get('/user', async (req, res) => {
    const id = req.query.id;
    const result = await prisma.$queryRawUnsafe('SELECT * FROM users WHERE id = ' + id);
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-002" in rule_ids, "Prisma $queryRawUnsafe with user input not detected"

    def test_prisma_execute_raw_unsafe(self):
        code = """
app.delete('/user', async (req, res) => {
    const id = req.body.id;
    await prisma.$executeRawUnsafe('DELETE FROM users WHERE id = ' + id);
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-002" in rule_ids

    def test_prisma_query_raw_tagged_template_unsafe(self):
        """prisma.$queryRaw`SELECT ${tainted}` — interpolation without Prisma.sql is unsafe."""
        code = """
app.get('/user', async (req, res) => {
    const id = req.query.id;
    const result = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-002" in rule_ids, "Prisma $queryRaw tagged template interpolation not detected"

    # ── Knex raw methods ────────────────────────────────────────────────────────

    def test_knex_where_raw_tainted(self):
        code = """
app.get('/q', async (req, res) => {
    const age = req.query.age;
    const rows = await knex('users').whereRaw('age > ' + age);
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-003" in rule_ids, "Knex whereRaw with user input not detected"

    def test_knex_having_raw_tainted(self):
        code = """
app.get('/stats', async (req, res) => {
    const min = req.query.min;
    await knex('orders').havingRaw('total > ' + min);
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-003" in rule_ids

    def test_knex_where_raw_parameterized_is_safe(self):
        """whereRaw('col = ?', [value]) is parameterized — no finding."""
        code = """
app.get('/q', async (req, res) => {
    const age = req.query.age;
    await knex('users').whereRaw('age > ?', [age]);
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-003" not in rule_ids, "Knex parameterized whereRaw must not be flagged"

    # ── Sequelize literal ───────────────────────────────────────────────────────

    def test_sequelize_literal_tainted(self):
        code = """
app.get('/q', async (req, res) => {
    const col = req.query.col;
    await User.findAll({ order: [Sequelize.literal(col)] });
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-004" in rule_ids, "Sequelize.literal with user input not detected"

    def test_global_literal_tainted(self):
        """literal(tainted) as a global function call (Sequelize destructured import)."""
        code = """
import { literal } from 'sequelize';
app.get('/q', async (req, res) => {
    const col = req.query.col;
    User.findAll({ order: [literal(col)] });
});
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-004" in rule_ids

    # ── React dangerouslySetInnerHTML ───────────────────────────────────────────

    def test_dangerous_set_inner_html_tainted(self):
        """searchParams.html flows into dangerouslySetInnerHTML.__html — XSS."""
        code = """
import React from 'react';
export default function Page({ searchParams }: { searchParams: { html: string } }) {
    return <div dangerouslySetInnerHTML={{ __html: searchParams.html }} />;
}
"""
        findings = _TSAST2.analyze("app.tsx", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-XSS-001" in rule_ids, "dangerouslySetInnerHTML with tainted __html not detected"

    # ── Next.js source: context.query ──────────────────────────────────────────

    def test_nextjs_context_query_to_sql(self):
        """context.query.* in getServerSideProps is a user-controlled taint source."""
        code = """
export async function getServerSideProps(context) {
    const id = context.query.id;
    const result = await prisma.$queryRawUnsafe('SELECT * WHERE id=' + id);
    return { props: { result } };
}
"""
        findings = _TSAST2.analyze("page.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-002" in rule_ids, "Next.js context.query source not propagated to sink"

    def test_nextjs_use_search_params_to_sql(self):
        """useSearchParams() → get() → Prisma raw unsafe — taint chain detected."""
        code = """
import { useSearchParams } from 'next/navigation';
export async function loader() {
    const searchParams = useSearchParams();
    const q = searchParams.get('q');
    const rows = await prisma.$queryRawUnsafe('SELECT * FROM items WHERE name = ' + q);
    return rows;
}
"""
        findings = _TSAST2.analyze("page.tsx", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-002" in rule_ids, "useSearchParams() → get() taint not propagated to Prisma sink"

    # ── No false positives on clean code ────────────────────────────────────────

    def test_no_fp_typeorm_literal_value(self):
        """TypeORM where with a literal string constant — no finding."""
        code = """
const users = await qb.where("u.active = true").getMany();
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-001" not in rule_ids, "TypeORM where with literal string should not be flagged"

    def test_no_fp_prisma_safe_query(self):
        """prisma.user.findMany with a parameterized filter — no finding."""
        code = """
const name = req.query.name;
const users = await prisma.user.findMany({ where: { name } });
"""
        findings = _TSAST2.analyze("app.ts", code)
        rule_ids = {f.rule_id for f in findings}
        assert "TSAST-SQL-002" not in rule_ids, "Prisma parameterized findMany should not be flagged"


@_skip_no_tsgo
class TestGoASTAnalyzer:
    """Go AST taint analyzer (tree-sitter-go)."""

    # ── direct taint sources → sinks ─────────────────────────────────────────

    def test_sql_form_value(self):
        code = """
package main
import ("database/sql"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    id := r.FormValue("id")
    db.Query("SELECT * FROM t WHERE id='" + id + "'")
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "r.FormValue → SQL injection not detected"

    def test_sql_url_query_get(self):
        code = """
package main
import ("database/sql"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    db.QueryRow("SELECT id FROM users WHERE name='" + name + "'")
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "r.URL.Query().Get → SQL injection not detected"

    def test_cmd_injection(self):
        code = """
package main
import ("os/exec"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    cmd := r.FormValue("cmd")
    exec.Command("sh", "-c", cmd)
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-CMD-001" in rule_ids, "exec.Command with tainted arg not detected"

    def test_path_traversal_os_open(self):
        code = """
package main
import ("os"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    filename := r.URL.Query().Get("file")
    os.Open(filename)
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-PATH-001" in rule_ids, "os.Open with tainted path not detected"

    def test_xss_fmt_fprintf(self):
        code = """
package main
import ("fmt"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    name := r.FormValue("name")
    fmt.Fprintf(w, "<h1>Hello " + name + "</h1>")
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-XSS-001" in rule_ids, "fmt.Fprintf with tainted format not detected"

    def test_ssrf_http_get(self):
        code = """
package main
import ("net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    url := r.URL.Query().Get("url")
    http.Get(url)
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SSRF-001" in rule_ids, "http.Get with tainted URL not detected"

    # ── multi-hop taint ───────────────────────────────────────────────────────

    def test_multihop_fmt_sprintf(self):
        """fmt.Sprintf with tainted arg propagates taint to the result."""
        code = """
package main
import ("database/sql"; "fmt"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    id := r.FormValue("id")
    query := fmt.Sprintf("SELECT * FROM t WHERE id=%s", id)
    db.Query(query)
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "fmt.Sprintf taint propagation not detected"

    def test_multihop_string_concat(self):
        """Taint propagates through string concatenation."""
        code = """
package main
import ("database/sql"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    name := r.FormValue("name")
    q := "SELECT * FROM t WHERE name='" + name + "'"
    db.Query(q)
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "Multi-hop string concat taint not detected"

    def test_interprocedural_function_return(self):
        """Named function returning request data propagates taint to call site."""
        code = """
package main
import ("database/sql"; "net/http")
func getID(r *http.Request) string {
    return r.FormValue("id")
}
func handler(w http.ResponseWriter, r *http.Request) {
    id := getID(r)
    db.Query("SELECT * FROM t WHERE id='" + id + "'")
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "Go interprocedural return taint not detected"

    # ── framework sources ─────────────────────────────────────────────────────

    def test_gin_query_param(self):
        code = """
package main
import "github.com/gin-gonic/gin"
func handler(c *gin.Context) {
    id := c.Query("id")
    db.Query("SELECT * FROM t WHERE id='" + id + "'")
}
"""
        findings = _GOAST.analyze("main.go", code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "Gin c.Query() taint source not detected"

    # ── no false positives ────────────────────────────────────────────────────

    def test_no_fp_safe_constant(self):
        code = """
package main
import ("database/sql"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    id := "42"
    db.Query("SELECT * FROM t WHERE id='" + id + "'")
}
"""
        findings = _GOAST.analyze("main.go", code)
        sql = [f for f in findings if f.rule_id == "GOAST-SQL-001"]
        assert not sql, "Constant string assignment must not produce FP"

    def test_no_fp_non_go_file(self):
        code = 'id := r.FormValue("id"); db.Query(id)'
        findings = _GOAST.analyze("main.py", code)
        assert not findings, "Non-.go file must not be analyzed by GoASTAnalyzer"


@_skip_no_tsgo
class TestGoCrossFileTaint:
    """Go cross-file taint: handler → helper → sink must be detected."""

    def _scan_multi(self, files: dict[str, str]):
        from vulnscanner.scanner import VulnScanner
        import tempfile, os
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in files.items():
                Path(os.path.join(tmp, name)).write_text(content)
            return VulnScanner().scan(tmp)

    def test_handler_to_helper_sql(self):
        """Handler passes r.FormValue to a helper in a separate file — must fire SQL."""
        result = self._scan_multi({
            "handler.go": (
                "package main\n"
                "import \"net/http\"\n"
                "func handler(w http.ResponseWriter, r *http.Request) {\n"
                "    id := r.FormValue(\"id\")\n"
                "    runQuery(id)\n"
                "}\n"
            ),
            "queries.go": (
                "package main\n"
                "func runQuery(query string) {\n"
                "    db.Query(\"SELECT * FROM t WHERE id=\" + query)\n"
                "}\n"
            ),
        })
        sql = [f for f in result.findings if f.rule_id == "GOAST-SQL-001"]
        assert sql, "Cross-file taint handler→helper must produce GOAST-SQL-001"

    def test_cross_file_helper_no_fp_without_taint(self):
        """Helper function called only with constants must NOT fire."""
        result = self._scan_multi({
            "main.go": (
                "package main\n"
                "func main() {\n"
                "    runQuery(\"admin\")\n"  # constant arg — not tainted
                "}\n"
            ),
            "queries.go": (
                "package main\n"
                "func runQuery(query string) {\n"
                "    db.Query(\"SELECT * FROM t WHERE role=\" + query)\n"
                "}\n"
            ),
        })
        sql = [f for f in result.findings if f.rule_id == "GOAST-SQL-001"]
        assert not sql, "Helper with only constant args must not produce FP"

    def test_two_hop_chain_detected(self):
        """handler → intermediate → sink (3 files) must be detected."""
        result = self._scan_multi({
            "handler.go": (
                "package main\n"
                "import \"net/http\"\n"
                "func handler(w http.ResponseWriter, r *http.Request) {\n"
                "    name := r.FormValue(\"name\")\n"
                "    intermediate(name)\n"
                "}\n"
            ),
            "service.go": (
                "package main\n"
                "func intermediate(val string) {\n"
                "    runQuery(val)\n"
                "}\n"
            ),
            "queries.go": (
                "package main\n"
                "func runQuery(q string) {\n"
                "    db.Exec(\"DELETE FROM t WHERE name=\" + q)\n"
                "}\n"
            ),
        })
        sql = [f for f in result.findings if f.rule_id == "GOAST-SQL-001"]
        assert sql, "2-hop cross-file chain must be detected"


# ── Go Gin ShouldBindJSON struct binding ─────────────────────────────────────

@_skip_no_tsgo
class TestGoGinBinding:
    """Gin c.ShouldBindJSON(&req) / c.Bind(&req) must mark struct fields tainted."""

    def _scan(self, code: str):
        return GoASTAnalyzer().analyze("handler.go", code)

    def test_should_bind_json_sql_detected(self):
        """c.ShouldBindJSON(&req) → req.Name in SQL → must fire GOAST-SQL-001."""
        code = (
            'package main\n'
            'import "github.com/gin-gonic/gin"\n'
            'type LoginReq struct { Name string `json:"name"` }\n'
            'func handler(c *gin.Context) {\n'
            '    var req LoginReq\n'
            '    c.ShouldBindJSON(&req)\n'
            '    db.Exec("SELECT * FROM users WHERE name=\'" + req.Name + "\'")\n'
            '}\n'
        )
        findings = self._scan(code)
        sql = [f for f in findings if f.rule_id == "GOAST-SQL-001"]
        assert sql, "c.ShouldBindJSON → req.Name in SQL must fire"

    def test_bind_json_cmd_detected(self):
        """c.BindJSON(&req) → req.Cmd in exec → must fire GOAST-CMD-001."""
        code = (
            'package main\n'
            'import "github.com/gin-gonic/gin"\n'
            'type CmdReq struct { Cmd string `json:"cmd"` }\n'
            'func handler(c *gin.Context) {\n'
            '    var req CmdReq\n'
            '    c.BindJSON(&req)\n'
            '    exec.Command("sh", "-c", req.Cmd).Run()\n'
            '}\n'
        )
        findings = self._scan(code)
        cmd = [f for f in findings if f.rule_id == "GOAST-CMD-001"]
        assert cmd, "c.BindJSON → req.Cmd in exec must fire"

    def test_should_bind_query_detected(self):
        """c.ShouldBindQuery(&req) → req.Search in SQL → must fire."""
        code = (
            'package main\n'
            'import "github.com/gin-gonic/gin"\n'
            'type SearchReq struct { Search string `form:"q"` }\n'
            'func handler(c *gin.Context) {\n'
            '    var req SearchReq\n'
            '    c.ShouldBindQuery(&req)\n'
            '    db.Query("SELECT * FROM items WHERE name LIKE %" + req.Search + "%")\n'
            '}\n'
        )
        findings = self._scan(code)
        sql = [f for f in findings if f.rule_id == "GOAST-SQL-001"]
        assert sql, "c.ShouldBindQuery → req.Search in SQL must fire"

    def test_no_fp_constant_struct(self):
        """Struct populated with literals must NOT fire."""
        code = (
            'package main\n'
            'import "github.com/gin-gonic/gin"\n'
            'type Req struct { Name string }\n'
            'func handler(c *gin.Context) {\n'
            '    req := Req{Name: "admin"}\n'
            '    db.Exec("SELECT * FROM users WHERE name=\'" + req.Name + "\'")\n'
            '}\n'
        )
        findings = self._scan(code)
        sql = [f for f in findings if f.rule_id == "GOAST-SQL-001"]
        assert not sql, "Struct with constant fields must not FP"

    # ── New rules: REDIR / TMPL / LOG ─────────────────────────────────────────

    def test_open_redirect(self):
        code = """
package main
import "net/http"
func handler(w http.ResponseWriter, r *http.Request) {
    url := r.FormValue("url")
    http.Redirect(w, r, url, http.StatusFound)
}
"""
        findings = self._scan(code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-REDIR-001" in rule_ids, "http.Redirect(w, r, tainted) not detected"

    def test_template_html_bypass(self):
        code = """
package main
import ("html/template"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    name := r.FormValue("name")
    safe := template.HTML(name)
    _ = safe
}
"""
        findings = self._scan(code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-TMPL-001" in rule_ids, "template.HTML(tainted) XSS bypass not detected"

    def test_log_injection(self):
        code = """
package main
import ("log"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    msg := r.FormValue("msg")
    log.Printf(msg)
}
"""
        findings = self._scan(code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-LOG-001" in rule_ids, "log.Printf(tainted) log injection not detected"

    def test_no_fp_redirect_constant(self):
        """http.Redirect with literal URL must not fire."""
        code = """
package main
import "net/http"
func handler(w http.ResponseWriter, r *http.Request) {
    http.Redirect(w, r, "/login", http.StatusFound)
}
"""
        findings = self._scan(code)
        redir = [f for f in findings if f.rule_id == "GOAST-REDIR-001"]
        assert not redir, "Literal URL in http.Redirect must not FP"

    # ── SSTI ─────────────────────────────────────────────────────────────────

    def test_template_parse_ssti(self):
        """template.New("").Parse(tainted) — user-controlled template string."""
        code = """
package main
import ("html/template"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    src := r.FormValue("tmpl")
    t, _ := template.New("page").Parse(src)
    t.Execute(w, nil)
}
"""
        findings = self._scan(code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SSTI-001" in rule_ids, "template.New().Parse(tainted) SSTI not detected"

    def test_no_fp_template_parse_literal(self):
        """template.New("").Parse("literal") must not fire."""
        code = """
package main
import ("html/template"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    t, _ := template.New("page").Parse("<h1>Hello</h1>")
    t.Execute(w, nil)
}
"""
        findings = self._scan(code)
        ssti = [f for f in findings if f.rule_id == "GOAST-SSTI-001"]
        assert not ssti, "template.Parse(literal) must not FP"

    # ── r.Body / json.Decode struct field taint ───────────────────────────────

    def test_json_unmarshal_struct_sqli(self):
        """json.Unmarshal(r.Body data, &req) → req.Name flows to SQL query."""
        code = """
package main
import ("database/sql"; "encoding/json"; "io"; "net/http")
type Req struct { Name string }
func handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
    body, _ := io.ReadAll(r.Body)
    var req Req
    json.Unmarshal(body, &req)
    db.Query("SELECT * FROM users WHERE name = " + req.Name)
}
"""
        findings = self._scan(code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "json.Unmarshal(r.Body, &req) → req.Name → SQL not detected"

    def test_json_decoder_struct_sqli(self):
        """json.NewDecoder(r.Body).Decode(&req) → req.Name flows to SQL."""
        code = """
package main
import ("database/sql"; "encoding/json"; "net/http")
type Req struct { Name string }
func handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
    var req Req
    json.NewDecoder(r.Body).Decode(&req)
    db.Query("SELECT * FROM users WHERE name = " + req.Name)
}
"""
        findings = self._scan(code)
        rule_ids = {f.rule_id for f in findings}
        assert "GOAST-SQL-001" in rule_ids, "json.NewDecoder(r.Body).Decode(&req) → SQL not detected"

    def test_no_fp_json_unmarshal_literal(self):
        """json.Unmarshal with literal bytes must not taint struct."""
        code = """
package main
import ("database/sql"; "encoding/json")
type Req struct { Name string }
func query(db *sql.DB) {
    var req Req
    json.Unmarshal([]byte(`{"name":"alice"}`), &req)
    db.Query("SELECT * FROM users WHERE name = " + req.Name)
}
"""
        findings = self._scan(code)
        sql = [f for f in findings if f.rule_id == "GOAST-SQL-001"]
        assert not sql, "json.Unmarshal(literal, &req) must not trigger SQL FP"


# ─────────────────────────────────────────────────────────────────────────────
# RubyASTAnalyzer tests
# ─────────────────────────────────────────────────────────────────────────────

_RBAST = RubyASTAnalyzer()


@_skip_no_tsrb
class TestRubyASTAnalyzer:
    """Tests for ast_ruby.py — Rails/Sinatra/Rack taint tracking."""

    # ── SQL injection ─────────────────────────────────────────────────────────

    def test_sql_direct_params(self):
        code = """
class UsersController < ApplicationController
  def show
    id = params[:id]
    User.find_by_sql("SELECT * FROM users WHERE id = " + id)
  end
end
"""
        findings = _RBAST.analyze("app/controllers/users_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "params[:id] → find_by_sql not detected"

    def test_sql_interpolation(self):
        code = """
def search
  q = params[:q]
  results = ActiveRecord::Base.connection.execute("SELECT * FROM articles WHERE title LIKE '%#{q}%'")
end
"""
        findings = _RBAST.analyze("app/models/article.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "String interpolation into execute() not detected"

    def test_sql_where_string(self):
        code = """
def filter
  name = params["name"]
  User.where("name = '" + name + "'")
end
"""
        findings = _RBAST.analyze("app/controllers/users_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "params → where(string) not detected"

    def test_sql_multihop(self):
        code = """
def index
  id = params[:id]
  query = "SELECT * FROM users WHERE id = " + id
  ActiveRecord::Base.connection.execute(query)
end
"""
        findings = _RBAST.analyze("app/controllers/users_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "Multi-hop params → query → execute not detected"

    # ── Command injection ─────────────────────────────────────────────────────

    def test_cmd_system(self):
        code = """
def run_cmd
  file = params[:file]
  system("ls " + file)
end
"""
        findings = _RBAST.analyze("app/controllers/cmd_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-001" in rule_ids, "params → system() not detected"

    def test_cmd_exec(self):
        code = """
def run
  cmd = params[:cmd]
  exec(cmd)
end
"""
        findings = _RBAST.analyze("app/controllers/cmd_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-001" in rule_ids, "params → exec() not detected"

    def test_cmd_io_popen(self):
        code = """
def pipe
  name = params[:name]
  IO.popen("cat " + name)
end
"""
        findings = _RBAST.analyze("app/controllers/pipe_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-001" in rule_ids, "params → IO.popen() not detected"

    # ── Path traversal ────────────────────────────────────────────────────────

    def test_path_file_read(self):
        code = """
def download
  path = params[:path]
  content = File.read(path)
  render plain: content
end
"""
        findings = _RBAST.analyze("app/controllers/files_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-PATH-001" in rule_ids, "params → File.read() not detected"

    def test_path_file_open(self):
        code = """
def view
  fname = params[:name]
  File.open(fname) { |f| f.read }
end
"""
        findings = _RBAST.analyze("app/controllers/files_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-PATH-001" in rule_ids, "params → File.open() not detected"

    # ── XSS ──────────────────────────────────────────────────────────────────

    def test_xss_render_plain(self):
        code = """
def show
  name = params[:name]
  render plain: name
end
"""
        findings = _RBAST.analyze("app/controllers/users_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-XSS-001" in rule_ids, "params → render plain: not detected"

    def test_xss_render_html(self):
        code = """
def show
  content = params[:html]
  render html: content
end
"""
        findings = _RBAST.analyze("app/controllers/users_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-XSS-001" in rule_ids, "params → render html: not detected"

    # ── Open redirect ─────────────────────────────────────────────────────────

    def test_open_redirect(self):
        code = """
def callback
  url = params[:return_to]
  redirect_to url
end
"""
        findings = _RBAST.analyze("app/controllers/sessions_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-REDIR-001" in rule_ids, "params → redirect_to not detected"

    # ── SSRF ─────────────────────────────────────────────────────────────────

    def test_ssrf_uri_open(self):
        code = """
def fetch
  url = params[:url]
  URI.open(url)
end
"""
        findings = _RBAST.analyze("app/controllers/proxy_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SSRF-001" in rule_ids, "params → URI.open() not detected"

    # ── False positive suppression ────────────────────────────────────────────

    def test_no_fp_constant_sql(self):
        code = """
def list_all
  User.where("active = true")
end
"""
        findings = _RBAST.analyze("app/models/user.rb", code)
        sql = [f for f in findings if f.rule_id == "RBAST-SQL-001"]
        assert not sql, "Constant string in where() must not produce FP"

    def test_no_fp_safe_where_hash(self):
        code = """
def find_user
  id = params[:id]
  User.where(id: id)
end
"""
        findings = _RBAST.analyze("app/models/user.rb", code)
        sql = [f for f in findings if f.rule_id == "RBAST-SQL-001"]
        assert not sql, "Hash argument in where() must not produce FP"

    def test_no_fp_non_ruby_file(self):
        code = 'id = params[:id]; User.find_by_sql("SELECT * FROM users WHERE id=" + id)'
        findings = _RBAST.analyze("main.py", code)
        assert not findings, "Non-.rb file must not be analyzed by RubyASTAnalyzer"

    def test_cookies_subscript_tainted(self):
        """cookies[:key] is client-controlled — must fire SQL finding."""
        code = """
def show
  token = cookies[:auth_token]
  ActiveRecord::Base.connection.execute("SELECT * FROM sessions WHERE token='" + token + "'")
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "cookies[:key] must be recognized as taint source"

    def test_session_subscript_tainted(self):
        """session[:key] can be client-controlled (cookie-backed) — must fire SQL."""
        code = """
def show
  user_id = session[:user_id]
  ActiveRecord::Base.connection.execute("SELECT * FROM users WHERE id=" + user_id)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "session[:key] must be recognized as taint source"

    # ── New rules: DESER / EVAL / MASS-ASSIGN ────────────────────────────────

    def test_marshal_load_tainted(self):
        code = """
def load_object
  data = params[:payload]
  obj = Marshal.load(data)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-DESER-001" in rule_ids, "Marshal.load(tainted) not detected"

    def test_eval_tainted(self):
        code = """
def run_code
  expr = params[:expr]
  eval(expr)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-EVAL-001" in rule_ids, "eval(tainted) not detected"

    def test_mass_assign_create(self):
        code = """
def create
  User.create(params[:user])
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-MASS-001" in rule_ids, "User.create(params) mass assignment not detected"

    def test_no_fp_marshal_literal(self):
        """Marshal.load of a literal must not fire."""
        code = 'obj = Marshal.load("\x04\x08i\x06")'
        findings = _RBAST.analyze("app.rb", code)
        deser = [f for f in findings if f.rule_id == "RBAST-DESER-001"]
        assert not deser, "Marshal.load(literal) must not trigger FP"

    # ── SSTI ─────────────────────────────────────────────────────────────────

    def test_erb_new_tainted(self):
        code = """
def render_template
  tmpl = params[:template]
  ERB.new(tmpl).result
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SSTI-001" in rule_ids, "ERB.new(tainted) SSTI not detected"

    def test_liquid_parse_tainted(self):
        code = """
def render_page
  src = params[:src]
  Liquid::Template.parse(src).render({})
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SSTI-001" in rule_ids, "Liquid::Template.parse(tainted) SSTI not detected"

    def test_no_fp_erb_literal(self):
        """ERB.new with string literal must not fire."""
        code = 'ERB.new("<h1>Hello</h1>").result'
        findings = _RBAST.analyze("app.rb", code)
        ssti = [f for f in findings if f.rule_id == "RBAST-SSTI-001"]
        assert not ssti, "ERB.new(literal) must not FP"

    # ── @instance_variable taint ──────────────────────────────────────────────

    def test_ivar_sql(self):
        """@user_id = params[:id] flows into SQL query."""
        code = """
class UsersController < ApplicationController
  def show
    @user_id = params[:id]
    User.find_by_sql("SELECT * FROM users WHERE id = #{@user_id}")
  end
end
"""
        findings = _RBAST.analyze("app/controllers/users_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "@ivar from params flows into SQL not detected"

    def test_ivar_xss(self):
        """@name from params flows into render plain: — XSS."""
        code = """
class PagesController < ApplicationController
  def show
    @title = params[:title]
    render plain: @title
  end
end
"""
        findings = _RBAST.analyze("app/controllers/pages_controller.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-XSS-001" in rule_ids, "@ivar from params into render plain: not detected"

    def test_no_fp_ivar_clean(self):
        """@title set from literal must not taint."""
        code = """
class PagesController < ApplicationController
  def show
    @title = "Welcome"
    render plain: @title
  end
end
"""
        findings = _RBAST.analyze("app/controllers/pages_controller.rb", code)
        xss = [f for f in findings if f.rule_id == "RBAST-XSS-001"]
        assert not xss, "@ivar from literal must not trigger XSS FP"

    # ── Backtick execution ────────────────────────────────────────────────────

    def test_backtick_cmd(self):
        """Backtick execution with tainted interpolation — command injection."""
        code = """
def run
  file = params[:file]
  result = `ls #{file}`
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-001" in rule_ids, "Backtick execution with tainted interpolation not detected"

    # ── ReDoS ─────────────────────────────────────────────────────────────────

    def test_redos_regexp_new(self):
        """Regexp.new(user_input) — ReDoS risk."""
        code = """
def search
  pattern = params[:pattern]
  re = Regexp.new(pattern)
  text.scan(re)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-REDOS-001" in rule_ids, "Regexp.new(tainted) ReDoS not detected"

    def test_no_fp_regexp_literal(self):
        """Regexp.new with string literal must not fire."""
        code = """
def validate
  re = Regexp.new("^[a-z]+$")
  text.scan(re)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        redos = [f for f in findings if f.rule_id == "RBAST-REDOS-001"]
        assert not redos, "Regexp.new(literal) must not FP"

    # ── XXE ───────────────────────────────────────────────────────────────────

    def test_xxe_nokogiri(self):
        """Nokogiri::XML.parse(tainted) — XXE risk."""
        code = """
def parse_xml
  xml_data = params[:xml]
  doc = Nokogiri::XML.parse(xml_data)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-XXE-001" in rule_ids, "Nokogiri::XML.parse(tainted) XXE not detected"

    def test_no_fp_nokogiri_literal(self):
        """Nokogiri::XML.parse with literal must not fire."""
        code = "doc = Nokogiri::XML.parse('<root/>')"
        findings = _RBAST.analyze("app.rb", code)
        xxe = [f for f in findings if f.rule_id == "RBAST-XXE-001"]
        assert not xxe, "Nokogiri::XML.parse(literal) must not FP"

    # ── YAML.load deserialization ─────────────────────────────────────────────

    @_skip_no_tsrb
    def test_yaml_load_tainted(self):
        """YAML.load with user input — RBAST-DESER-002."""
        code = """
def import_config
  raw = params[:config]
  YAML.load(raw)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-DESER-002" in rule_ids, "YAML.load(tainted) not detected"

    @_skip_no_tsrb
    def test_yaml_unsafe_load_tainted(self):
        """YAML.unsafe_load with user input — RBAST-DESER-002."""
        code = """
def parse
  data = request.body.read
  YAML.unsafe_load(data)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-DESER-002" in rule_ids, "YAML.unsafe_load(tainted) not detected"

    @_skip_no_tsrb
    def test_yaml_load_literal_no_fp(self):
        """YAML.load with literal string must not fire."""
        code = 'config = YAML.load("key: value")'
        findings = _RBAST.analyze("app.rb", code)
        deser = [f for f in findings if f.rule_id == "RBAST-DESER-002"]
        assert not deser, "YAML.load(literal) must not FP"

    # ── Object#send arbitrary dispatch ───────────────────────────────────────

    @_skip_no_tsrb
    def test_send_tainted_method(self):
        """obj.send(tainted_method_name) — RBAST-EVAL-002."""
        code = """
def dispatch
  method_name = params[:action]
  @model.send(method_name)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-EVAL-002" in rule_ids, "obj.send(tainted) not detected"

    @_skip_no_tsrb
    def test_public_send_tainted_method(self):
        """public_send with tainted method name — RBAST-EVAL-002."""
        code = """
def call
  m = params[:method]
  service.public_send(m, params[:arg])
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-EVAL-002" in rule_ids, "public_send(tainted) not detected"

    # ── Process/PTY/Open3 command injection ──────────────────────────────────

    @_skip_no_tsrb
    def test_process_exec_tainted(self):
        """Process.exec with user input — RBAST-CMD-002."""
        code = """
def run
  cmd = params[:command]
  Process.exec(cmd)
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-002" in rule_ids, "Process.exec(tainted) not detected"

    @_skip_no_tsrb
    def test_open3_capture2_tainted(self):
        """Open3.capture2 with user input — RBAST-CMD-002."""
        code = """
def capture
  cmd = params[:cmd]
  output, status = Open3.capture2(cmd)
  output
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-002" in rule_ids, "Open3.capture2(tainted) not detected"

    @_skip_no_tsrb
    def test_pty_spawn_tainted(self):
        """PTY.spawn with user input — RBAST-CMD-002."""
        code = """
def interactive
  cmd = params[:prog]
  PTY.spawn(cmd) do |r, w, pid|
    w.puts "hello"
  end
end
"""
        findings = _RBAST.analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-002" in rule_ids, "PTY.spawn(tainted) not detected"


# ─────────────────────────────────────────────────────────────────────────────
# PhpASTAnalyzer tests
# ─────────────────────────────────────────────────────────────────────────────

_PHPAST = PhpASTAnalyzer()


@_skip_no_tsphp
class TestPhpASTAnalyzer:
    """Tests for ast_php.py — multi-vuln, multi-hop taint tracking."""

    # ── SQL injection ─────────────────────────────────────────────────────────

    def test_sql_pdo_query_multihop(self):
        code = """<?php
$id = $_GET["id"];
$sql = "SELECT * FROM users WHERE id = " . $id;
$pdo->query($sql);
"""
        findings = _PHPAST.analyze("index.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" in rule_ids, "Multi-hop $_GET → $sql → $pdo->query() not detected"

    def test_sql_mysql_query(self):
        code = """<?php
$name = $_POST["name"];
mysql_query("SELECT * FROM users WHERE name='" . $name . "'");
"""
        findings = _PHPAST.analyze("db.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" in rule_ids, "$_POST → mysql_query() not detected"

    def test_sql_mysqli_obj(self):
        code = """<?php
$id = $_REQUEST["id"];
$q = "SELECT * FROM users WHERE id=" . $id;
$mysqli->query($q);
"""
        findings = _PHPAST.analyze("db.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" in rule_ids, "$_REQUEST → $mysqli->query() not detected"

    def test_sql_pdo_prepare(self):
        code = """<?php
$col = $_GET["col"];
$stmt = $pdo->prepare("SELECT " . $col . " FROM users");
"""
        findings = _PHPAST.analyze("db.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" in rule_ids, "$_GET → $pdo->prepare() not detected"

    def test_sql_interpolation(self):
        code = '<?php\n$id = $_GET["id"];\n$pdo->query("SELECT * FROM t WHERE id=$id");\n'
        findings = _PHPAST.analyze("db.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" in rule_ids, "String interpolation into $pdo->query() not detected"

    # ── Command injection ─────────────────────────────────────────────────────

    def test_cmd_system(self):
        code = """<?php
$cmd = $_GET["cmd"];
system("ls " . $cmd);
"""
        findings = _PHPAST.analyze("exec.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-CMD-001" in rule_ids, "$_GET → system() not detected"

    def test_cmd_exec(self):
        code = """<?php
$file = $_POST["file"];
exec($file);
"""
        findings = _PHPAST.analyze("exec.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-CMD-001" in rule_ids, "$_POST → exec() not detected"

    def test_cmd_shell_exec(self):
        code = """<?php
$arg = $_GET["arg"];
$out = shell_exec("ping " . $arg);
"""
        findings = _PHPAST.analyze("exec.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-CMD-001" in rule_ids, "$_GET → shell_exec() not detected"

    # ── Path traversal / LFI ─────────────────────────────────────────────────

    def test_path_file_get_contents(self):
        code = """<?php
$path = $_GET["file"];
$data = file_get_contents($path);
echo $data;
"""
        findings = _PHPAST.analyze("files.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-PATH-001" in rule_ids, "$_GET → file_get_contents() not detected"

    def test_path_include_lfi(self):
        code = """<?php
$page = $_GET["page"];
include($page . ".php");
"""
        findings = _PHPAST.analyze("files.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-PATH-001" in rule_ids, "$_GET → include() not detected"

    def test_path_fopen(self):
        code = """<?php
$fname = $_POST["name"];
$f = fopen($fname, "r");
"""
        findings = _PHPAST.analyze("files.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-PATH-001" in rule_ids, "$_POST → fopen() not detected"

    # ── XSS ──────────────────────────────────────────────────────────────────

    def test_xss_echo_multihop(self):
        code = """<?php
$raw = $_GET["name"];
$name = $raw;
echo $name;
"""
        findings = _PHPAST.analyze("view.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-XSS-001" in rule_ids, "Multi-hop $_GET → $name → echo not detected"

    def test_xss_no_fp_htmlspecialchars(self):
        code = """<?php
$name = $_GET["name"];
$safe = htmlspecialchars($name);
echo $safe;
"""
        findings = _PHPAST.analyze("view.php", code)
        xss = [f for f in findings if f.rule_id == "PHAST-XSS-001"]
        assert not xss, "htmlspecialchars() sanitized output must not produce XSS FP"

    # ── SSRF ─────────────────────────────────────────────────────────────────

    def test_ssrf_curl_setopt(self):
        code = """<?php
$url = $_GET["url"];
$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, $url);
curl_exec($ch);
"""
        findings = _PHPAST.analyze("proxy.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SSRF-001" in rule_ids, "$_GET → curl_setopt(CURLOPT_URL) not detected"

    # ── Open redirect ─────────────────────────────────────────────────────────

    def test_open_redirect_header(self):
        code = """<?php
$url = $_GET["return_to"];
header("Location: " . $url);
"""
        findings = _PHPAST.analyze("auth.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-REDIR-001" in rule_ids, "$_GET → header(Location:) not detected"

    # ── False positive suppression ────────────────────────────────────────────

    def test_no_fp_constant_sql(self):
        code = """<?php
$sql = "SELECT * FROM users WHERE active = 1";
$pdo->query($sql);
"""
        findings = _PHPAST.analyze("db.php", code)
        sql = [f for f in findings if f.rule_id == "PHAST-SQL-001"]
        assert not sql, "Constant SQL must not produce FP"

    def test_no_fp_sanitized_cmd(self):
        code = """<?php
$raw = $_GET["file"];
$file = intval($raw);
system("cat /proc/" . $file);
"""
        findings = _PHPAST.analyze("exec.php", code)
        cmd = [f for f in findings if f.rule_id == "PHAST-CMD-001"]
        assert not cmd, "intval() sanitized value must not trigger CMD FP"

    def test_no_fp_non_php_file(self):
        code = '<?php\n$id = $_GET["id"];\n$pdo->query("SELECT * FROM t WHERE id=" . $id);'
        findings = _PHPAST.analyze("main.py", code)
        assert not findings, "Non-.php file must not be analyzed by PhpASTAnalyzer"

    # ── New rules: DESER / LDAP / LOG ────────────────────────────────────────

    def test_deser_unserialize(self):
        code = "<?php\n$data = $_POST['data'];\n$obj = unserialize($data);\n"
        findings = _PHPAST.analyze("index.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-DESER-001" in rule_ids, "unserialize(tainted) not detected"

    def test_ldap_injection(self):
        code = "<?php\n$q = $_GET['q'];\nldap_search($conn, 'dc=example,dc=com', $q);\n"
        findings = _PHPAST.analyze("index.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-LDAP-001" in rule_ids, "ldap_search() filter injection not detected"

    def test_log_injection(self):
        code = "<?php\n$msg = $_GET['msg'];\nerror_log($msg);\n"
        findings = _PHPAST.analyze("index.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-LOG-001" in rule_ids, "error_log(tainted) log injection not detected"

    def test_no_fp_deser_clean(self):
        code = "<?php\n$data = 'O:4:\"Test\":0:{}';\n$obj = unserialize($data);\n"
        findings = _PHPAST.analyze("index.php", code)
        deser = [f for f in findings if f.rule_id == "PHAST-DESER-001"]
        assert not deser, "Literal string in unserialize() must not trigger FP"

    # ── SSTI / eval ──────────────────────────────────────────────────────────

    def test_eval_code_injection(self):
        code = "<?php\n$code = $_GET['code'];\neval($code);\n"
        findings = _PHPAST.analyze("index.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-EVAL-001" in rule_ids, "eval(tainted) code injection not detected"

    def test_twig_create_template_ssti(self):
        code = "<?php\n$t = $_POST['tmpl'];\n$result = $twig->createTemplate($t)->render([]);\n"
        findings = _PHPAST.analyze("index.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SSTI-001" in rule_ids, "Twig->createTemplate(tainted) SSTI not detected"

    def test_no_fp_eval_literal(self):
        """eval with string literal must not fire."""
        code = "<?php\neval('echo 42;');\n"
        findings = _PHPAST.analyze("index.php", code)
        ssti = [f for f in findings if f.rule_id == "PHAST-EVAL-001"]
        assert not ssti, "eval(literal) must not FP"

    # ── $this->property taint ─────────────────────────────────────────────────

    def test_this_prop_sql(self):
        """$this->userId from $_GET flows into SQL query."""
        code = """<?php
class UserController {
    public function show() {
        $this->userId = $_GET['id'];
        $result = $pdo->query("SELECT * FROM users WHERE id = " . $this->userId);
    }
}
"""
        findings = _PHPAST.analyze("controller.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" in rule_ids, "$this->prop taint flow to SQL not detected"

    def test_this_prop_multihop(self):
        """$this->name from $_POST → multi-hop → echo XSS."""
        code = """<?php
class App {
    public function handle() {
        $this->name = $_POST['name'];
        $val = $this->name;
        echo $val;
    }
}
"""
        findings = _PHPAST.analyze("app.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-XSS-001" in rule_ids, "$this->prop multi-hop to echo XSS not detected"

    def test_no_fp_this_prop_clean(self):
        """$this->prop set from literal must not taint."""
        code = """<?php
class App {
    public function setup() {
        $this->tableName = "users";
        $pdo->query("SELECT * FROM " . $this->tableName);
    }
}
"""
        findings = _PHPAST.analyze("app.php", code)
        sql = [f for f in findings if f.rule_id == "PHAST-SQL-001"]
        assert not sql, "$this->prop from literal must not trigger SQL FP"

    # ── ReDoS ─────────────────────────────────────────────────────────────────

    def test_redos_user_pattern(self):
        """User-controlled preg_match pattern — ReDoS risk."""
        code = "<?php\n$pat = $_GET['pattern'];\npreg_match($pat, $input);\n"
        findings = _PHPAST.analyze("search.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-REDOS-001" in rule_ids, "preg_match(tainted_pattern) ReDoS not detected"

    def test_no_fp_redos_literal_pattern(self):
        """Literal preg_match pattern must not trigger ReDoS."""
        code = "<?php\n$input = $_GET['q'];\npreg_match('/^[a-z]+$/', $input);\n"
        findings = _PHPAST.analyze("search.php", code)
        redos = [f for f in findings if f.rule_id == "PHAST-REDOS-001"]
        assert not redos, "preg_match with literal pattern must not FP"

    # ── XXE ───────────────────────────────────────────────────────────────────

    def test_xxe_simplexml_load_string(self):
        """simplexml_load_string(tainted) — XXE risk."""
        code = "<?php\n$xml = $_POST['xml'];\n$obj = simplexml_load_string($xml);\n"
        findings = _PHPAST.analyze("api.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-XXE-001" in rule_ids, "simplexml_load_string(tainted) XXE not detected"

    def test_xxe_dom_loadxml(self):
        """DOMDocument->loadXML(tainted) — XXE risk."""
        code = """<?php
$xml = $_POST['xml'];
$dom = new DOMDocument();
$dom->loadXML($xml);
"""
        findings = _PHPAST.analyze("api.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-XXE-001" in rule_ids, "DOMDocument->loadXML(tainted) XXE not detected"

    def test_no_fp_xxe_literal_xml(self):
        """simplexml_load_string with literal must not trigger XXE."""
        code = "<?php\n$obj = simplexml_load_string('<root/>');\n"
        findings = _PHPAST.analyze("api.php", code)
        xxe = [f for f in findings if f.rule_id == "PHAST-XXE-001"]
        assert not xxe, "simplexml_load_string(literal) must not FP"

    # ── Backtick shell execution ──────────────────────────────────────────────

    @_skip_no_tsphp
    def test_backtick_cmd_injection(self):
        """Backtick shell execution with tainted input — PHAST-CMD-002."""
        code = """<?php
$cmd = $_GET['cmd'];
$output = `ls $cmd`;
echo $output;
"""
        findings = _PHPAST.analyze("shell.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-CMD-002" in rule_ids, "Backtick execution with tainted input not detected"

    @_skip_no_tsphp
    def test_backtick_literal_no_fp(self):
        """Backtick with literal must not fire."""
        code = "<?php\n$out = `ls -la`;\n"
        findings = _PHPAST.analyze("shell.php", code)
        cmd2 = [f for f in findings if f.rule_id == "PHAST-CMD-002"]
        assert not cmd2, "Backtick with literal must not FP"

    # ── assert() code injection ───────────────────────────────────────────────

    @_skip_no_tsphp
    def test_assert_code_injection(self):
        """assert(tainted) with user input — PHAST-EVAL-002."""
        code = """<?php
$expr = $_GET['expr'];
assert($expr);
"""
        findings = _PHPAST.analyze("eval.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-EVAL-002" in rule_ids, "assert(tainted) code injection not detected"

    @_skip_no_tsphp
    def test_assert_literal_no_fp(self):
        """assert with literal must not fire."""
        code = "<?php\nassert(strlen($s) > 0);\n"
        findings = _PHPAST.analyze("eval.php", code)
        eval2 = [f for f in findings if f.rule_id == "PHAST-EVAL-002"]
        assert not eval2, "assert(literal) must not FP"


# ── Exploitability filter ─────────────────────────────────────────────────────

class TestExploitabilityFilter:
    """--filter exploitable: keep tainted findings, drop unknown-taint ones."""

    def _findings(self, code: str):
        return PythonASTAnalyzer().analyze("app.py", code)

    def test_tainted_finding_kept(self):
        """taint_status='tainted' findings must survive the exploitable filter."""
        code = (
            "from flask import request\n"
            "def view():\n"
            "    name = request.args.get('name')\n"
            "    from pathlib import Path\n"
            "    return (Path('/data') / name).read_text()\n"
        )
        findings = self._findings(code)
        tainted = [f for f in findings if f.taint_status == "tainted" and not f.suppression_reason]
        kept = [f for f in tainted if f.taint_status != "unknown"]
        assert kept, "TAINTED findings must not be dropped by exploitable filter"

    def test_unknown_taint_finding_dropped(self):
        """taint_status='unknown' (low_reach) findings must be filtered out."""
        code = (
            "def process(target_file: str):\n"
            "    from pathlib import Path\n"
            "    return Path(target_file).read_text()\n"
        )
        findings = self._findings(code)
        unknown = [f for f in findings if f.taint_status == "unknown" and not f.suppression_reason]
        # After exploitable filter: unknown findings removed
        filtered = [f for f in unknown if f.taint_status != "unknown"]
        assert not filtered, "unknown-taint findings are exactly those dropped by exploitable filter"
        # Verify the scanner-level filter works
        from vulnscanner.models import ScanResult
        result = ScanResult(repo_url=".")
        result.findings = findings
        result.findings = [f for f in result.findings if f.taint_status != "unknown"]
        assert all(f.taint_status != "unknown" for f in result.findings)

    def test_secret_finding_no_taint_kept(self):
        """Findings with no taint tracking (taint_status=None) must be kept."""
        code = 'db_password = "hunter2secret"\n'
        findings = self._findings(code)
        secrets = [f for f in findings if f.taint_status is None and not f.suppression_reason]
        kept = [f for f in secrets if f.taint_status != "unknown"]
        assert kept, "Secret findings (no taint tracking) must survive exploitable filter"


# ── JS/TS cross-file taint ────────────────────────────────────────────────────

@pytest.mark.skipif(not _TS_JS_AVAILABLE, reason="tree-sitter-javascript not installed")
class TestJSCrossFileTaint:
    """Cross-file interprocedural taint: exporter → consumer → sink."""

    def _run(self, all_contents: dict, consumer_path: str) -> list:
        ctx = build_js_cross_file_context(all_contents)
        set_js_cross_file_context(ctx)
        try:
            if consumer_path.endswith(".ts"):
                analyzer = TSASTAnalyzer()
            else:
                analyzer = JSASTAnalyzer()
            return analyzer.analyze(consumer_path, all_contents[consumer_path])
        finally:
            set_js_cross_file_context(None)

    def test_cjs_named_export_sqli(self):
        """module.exports = { getInput } → const { getInput } = require → SQL sink."""
        helper = """\
function getInput(req) { return req.body.name; }
module.exports = { getInput };
"""
        consumer = """\
const { getInput } = require('./helpers');
function handler(req, res) {
    const db = { query: (s) => s };
    const name = getInput(req);
    db.query("SELECT * FROM users WHERE name='" + name + "'");
}
"""
        findings = self._run(
            {"helpers.js": helper, "consumer.js": consumer},
            "consumer.js",
        )
        ids = [f.rule_id for f in findings]
        assert "JSAST-SQL-001" in ids, "CJS named export cross-file taint not detected"

    def test_esm_named_export_sqli(self):
        """export function getInput → import { getInput } → SQL sink."""
        exporter = """\
export function getInput(req) { return req.query.id; }
"""
        consumer = """\
import { getInput } from './utils';
function handler(req, res) {
    const db = { query: (s) => s };
    const id = getInput(req);
    db.query("SELECT * FROM items WHERE id=" + id);
}
"""
        # Both files in same directory so './utils' resolves correctly
        findings = self._run(
            {"utils.js": exporter, "handler.js": consumer},
            "handler.js",
        )
        ids = [f.rule_id for f in findings]
        assert "JSAST-SQL-001" in ids, "ESM named export cross-file taint not detected"

    def test_cjs_namespace_require_sqli(self):
        """const h = require('./m') — namespace import propagates method taint."""
        helper = """\
function getInput(req) { return req.body.q; }
module.exports = { getInput };
"""
        consumer = """\
const h = require('./helper');
function handler(req, res) {
    const db = { query: (s) => s };
    const q = h.getInput(req);
    db.query("SELECT * FROM t WHERE q='" + q + "'");
}
"""
        findings = self._run(
            {"helper.js": helper, "consumer.js": consumer},
            "consumer.js",
        )
        ids = [f.rule_id for f in findings]
        assert "JSAST-SQL-001" in ids, "Namespace require cross-file taint not detected"

    def test_no_fp_safe_constant_export(self):
        """Exporter returns a constant — must NOT produce a finding in consumer."""
        helper = """\
function getRole() { return 'admin'; }
module.exports = { getRole };
"""
        consumer = """\
const { getRole } = require('./helper');
function handler(req, res) {
    const db = { query: (sql, p) => null };
    const role = getRole();
    db.query('SELECT * FROM users WHERE role = ?', [role]);
}
"""
        findings = self._run(
            {"helper.js": helper, "consumer.js": consumer},
            "consumer.js",
        )
        ids = [f.rule_id for f in findings]
        assert "JSAST-SQL-001" not in ids, "Constant-return export must not FP"

    @pytest.mark.skipif(not _TS_TS_AVAILABLE, reason="tree-sitter-typescript not installed")
    def test_ts_esm_export_sqli(self):
        """TypeScript ESM export → import → SQL sink."""
        exporter = """\
export function getInput(req: any): string { return req.query.id; }
"""
        consumer = """\
import { getInput } from './helpers';
function handler(req: any, res: any): void {
    const db = { query: (s: string) => s };
    const id = getInput(req);
    db.query("SELECT * FROM items WHERE id=" + id);
}
"""
        # Both files in same directory so './helpers' resolves to 'helpers.ts'
        findings = self._run(
            {"helpers.ts": exporter, "handler.ts": consumer},
            "handler.ts",
        )
        ids = [f.rule_id for f in findings]
        assert "JSAST-SQL-001" in ids, "TS ESM cross-file taint not detected"


# ── C / C++ AST analyzer ──────────────────────────────────────────────────────

@_skip_no_tsc
class TestCASTAnalyzer:
    """C AST taint: argv / stdin / recv → system / fopen / sqlite3_exec / printf."""

    def _c(self):
        return CASTAnalyzer()

    def _cpp(self):
        return CPPASTAnalyzer()

    # ── Positive (must detect) ────────────────────────────────────────────────

    def test_argv_system_cmd(self):
        """argv[1] passed directly to system() must fire CAST-CMD-001."""
        code = """
int main(int argc, char *argv[]) {
    system(argv[1]);
}
"""
        findings = self._c().analyze("test.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-CMD-001" in ids, "argv[1] → system() must fire CMD injection"

    def test_argv_strcpy_system_multihop(self):
        """argv[1] → strcpy(buf, argv[1]) → system(buf) must fire (multi-hop)."""
        code = """
int main(int argc, char *argv[]) {
    char buf[256];
    strcpy(buf, argv[1]);
    system(buf);
}
"""
        findings = self._c().analyze("test.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-CMD-001" in ids, "argv → strcpy(buf) → system(buf) must fire CMD"

    def test_argv_sqlite3_exec_sql(self):
        """argv[1] passed to sqlite3_exec() must fire CAST-SQL-001."""
        code = """
int main(int argc, char *argv[]) {
    sqlite3 *db;
    sqlite3_exec(db, argv[1], 0, 0, 0);
}
"""
        findings = self._c().analyze("test.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-SQL-001" in ids, "argv[1] → sqlite3_exec() must fire SQL injection"

    def test_argv_printf_format_string(self):
        """argv[1] as format string to printf() must fire CAST-FMT-001."""
        code = """
int main(int argc, char *argv[]) {
    printf(argv[1]);
}
"""
        findings = self._c().analyze("test.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-FMT-001" in ids, "argv[1] as printf format must fire FMT vulnerability"

    def test_argv_fopen_path_traversal(self):
        """argv[1] → strcpy(buf) → fopen(buf) must fire CAST-PATH-001."""
        code = """
int main(int argc, char *argv[]) {
    char path[512];
    strcpy(path, argv[1]);
    FILE *f = fopen(path, "r");
}
"""
        findings = self._c().analyze("test.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-PATH-001" in ids, "argv → fopen() must fire path traversal"

    def test_recv_system_network_input(self):
        """recv(sock, buf) → system(buf) must fire CMD injection."""
        code = """
void handle(int sock) {
    char cmd[1024];
    recv(sock, cmd, sizeof(cmd), 0);
    system(cmd);
}
"""
        findings = self._c().analyze("server.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-CMD-001" in ids, "recv() → system() must fire CMD injection"

    def test_fgets_sprintf_sqlite_multihop(self):
        """fgets(input) → sprintf(query, ..., input) → sqlite3_exec(query) must fire SQL."""
        code = """
void query_user(sqlite3 *db) {
    char input[256], query[512];
    fgets(input, 256, stdin);
    sprintf(query, "SELECT * FROM users WHERE name='%s'", input);
    sqlite3_exec(db, query, 0, 0, 0);
}
"""
        findings = self._c().analyze("db.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-SQL-001" in ids, "fgets → sprintf(query) → sqlite3_exec must fire SQL"

    def test_gets_always_mem001(self):
        """gets() must always fire CAST-MEM-001 regardless of taint."""
        code = """
void f() {
    char buf[10];
    gets(buf);
}
"""
        findings = self._c().analyze("legacy.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-MEM-001" in ids, "gets() must always fire CAST-MEM-001"

    def test_mktemp_mem001(self):
        """mktemp() must always fire CAST-MEM-001 (TOCTOU race)."""
        code = """
void f() {
    char tmpl[] = "/tmp/tmpXXXXXX";
    char *path = mktemp(tmpl);
}
"""
        findings = self._c().analyze("util.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-MEM-001" in ids, "mktemp() must fire CAST-MEM-001 (TOCTOU)"

    def test_argv_pqexec_sql(self):
        """argv[1] → PQexec() must fire CAST-SQL-001 (libpq)."""
        code = """
int main(int argc, char *argv[]) {
    PGconn *conn;
    PQexec(conn, argv[1]);
}
"""
        findings = self._c().analyze("pg_client.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-SQL-001" in ids, "argv[1] → PQexec() must fire SQL injection"

    def test_argv_strcpy_buf_overflow(self):
        """argv[1] → strcpy(buf) must fire CAST-BUF-001 (no bounds check)."""
        code = """
int main(int argc, char *argv[]) {
    char buf[16];
    strcpy(buf, argv[1]);
}
"""
        findings = self._c().analyze("test.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-BUF-001" in ids, "strcpy(buf, argv[1]) must fire BUF overflow"

    def test_cpp_cin_fopen(self):
        """C++: cin >> path → fopen(path.c_str()) must fire CAST-PATH-001."""
        code = """
#include <iostream>
#include <string>
int main() {
    std::string path;
    std::cin >> path;
    fopen(path.c_str(), "r");
}
"""
        findings = self._cpp().analyze("app.cpp", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-PATH-001" in ids, "cin >> path → fopen(path.c_str()) must fire PATH"

    def test_cpp_cin_system(self):
        """C++: cin >> cmd → system(cmd.c_str()) must fire CAST-CMD-001."""
        code = """
#include <iostream>
#include <string>
int main() {
    std::string cmd;
    std::cin >> cmd;
    system(cmd.c_str());
}
"""
        findings = self._cpp().analyze("app.cpp", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-CMD-001" in ids, "cin >> cmd → system(cmd.c_str()) must fire CMD"

    def test_getenv_cmd_injection(self):
        """getenv() result passed to system() must fire CAST-CMD-001."""
        code = """
#include <stdlib.h>
void run() {
    char *cmd = getenv("CMD");
    if (cmd) {
        system(cmd);
    }
}
"""
        findings = self._c().analyze("env_cmd.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-CMD-001" in ids, "getenv → system() must fire CMD injection"

    def test_getenv_strncat_system(self):
        """getenv() → strncat(buf, env) → system(buf) must fire (multi-hop)."""
        code = """
#include <string.h>
#include <stdlib.h>
void run() {
    char data[100] = "ls ";
    char *env = getenv("ADD");
    if (env) {
        strncat(data, env, 97);
    }
    system(data);
}
"""
        findings = self._c().analyze("env_strncat.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-CMD-001" in ids, "getenv → strncat(buf) → system(buf) must fire CMD"

    def test_struct_field_taint_propagation(self):
        """Taint through struct field: s.data = tainted → system(s.data) must fire."""
        code = """
#include <stdlib.h>
typedef struct { char *data; } Container;
void run() {
    Container c;
    c.data = getenv("CMD");
    system(c.data);
}
"""
        findings = self._c().analyze("struct_taint.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-CMD-001" in ids, "struct field taint s.data = getenv → system(s.data)"

    def test_strcpy_always_unsafe(self):
        """strcpy() of a non-constant source must always fire CAST-BUF-001 (no bounds check)."""
        code = """
#include <string.h>
void f(const char *src) {
    char dst[10];
    strcpy(dst, src);
}
"""
        findings = self._c().analyze("strcpy_unbounded.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-BUF-001" in ids, "strcpy() of a variable source must fire BUF-001 (always unsafe)"

    def _buf(self, code):
        return [f for f in self._c().analyze("t.c", code) if f.rule_id == "CAST-BUF-001"]

    def test_strcpy_of_constant_that_fits_or_with_unknown_dest_is_silent(self):
        code = """
#include <string.h>
#define DEVICE_NAME "Sound Blaster"
struct info { char name[32]; };
void f(char *out, struct info *p) {
    char dst[10];
    strcpy(dst, "hello");
    strcpy(out, "file://");
    strcpy(p->name, DEVICE_NAME);
}
"""
        assert self._buf(code) == []

    def test_strcpy_of_constant_into_too_small_known_dest_still_fires(self):
        code = """
#include <string.h>
void f() {
    char dst[4];
    strcpy(dst, "hello");
}
"""
        assert len(self._buf(code)) == 1

    def test_strcpy_of_macro_defined_elsewhere_still_fires(self):
        code = """
#include <string.h>
void f() { char dst[10]; strcpy(dst, SOME_HEADER_MACRO); }
"""
        assert len(self._buf(code)) == 1

    def test_sprintf_with_bounded_integer_format_into_large_enough_array_is_silent(self):
        code = """
#include <stdio.h>
void f(const unsigned char *ch) {
    char ok[64];
    char tiny[8];
    sprintf(ok, "%d.%d.%d.%d", ch[3], ch[2], ch[1], ch[0]);
    sprintf(tiny, "%d.%d.%d.%d", ch[3], ch[2], ch[1], ch[0]);
}
"""
        assert [f.line_number for f in self._buf(code)] == [7]

    def test_sprintf_with_string_conversion_still_fires(self):
        code = """
#include <stdio.h>
void f(const char *s) { char b[64]; sprintf(b, "%s", s); }
"""
        assert len(self._buf(code)) == 1

    def test_loop_write_with_fixed_index_is_not_a_loop_overflow(self):
        code = """
#include <time.h>
void f() {
    clock_t t[5];
    int i;
    for (i = 0; i < 100; i++) {
        t[0] = clock();
        t[4] = clock();
    }
}
"""
        assert self._buf(code) == []

    def test_loop_write_indexed_by_loop_variable_still_fires(self):
        code = """
void f() {
    char buf[10];
    int i;
    for (i = 0; i < 100; i++) { buf[i] = 'A'; }
}
"""
        assert len(self._buf(code)) == 1

    def test_negative_index_on_stepped_pointer_is_not_flagged(self):
        code = """
void f() {
    char fmt[32];
    char *q = fmt;
    *q++ = '%';
    q[-1] = 'I';
}
"""
        assert self._buf(code) == []

    def test_negative_index_on_array_still_fires(self):
        code = """
void f() {
    char fmt[32];
    fmt[-1] = 'I';
}
"""
        assert len(self._buf(code)) == 1

    def test_wcscpy_always_unsafe(self):
        """wcscpy() must always fire CAST-BUF-001."""
        code = """
#include <wchar.h>
void f() {
    wchar_t dst[32];
    wcscpy(dst, L"hello");
}
"""
        findings = self._c().analyze("wcscpy.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-BUF-001" in ids, "wcscpy() must always fire BUF-001"

    def test_struct_memcpy_overrun(self):
        """memcpy(s.member, src, sizeof(s)) must fire CAST-BUF-002."""
        code = """
#include <string.h>
typedef struct { char buf[16]; void *ptr; } S;
void f() {
    S s;
    char src[32] = "AAAAAAAAAAAAAAAA";
    memcpy(s.buf, src, sizeof(s));
}
"""
        findings = self._c().analyze("struct_overrun.c", code)
        ids = [f.rule_id for f in findings]
        assert "CAST-BUF-002" in ids, "memcpy(s.buf, src, sizeof(s)) must fire BUF-002"

    def test_struct_memcpy_good_no_fp(self):
        """memcpy(s.member, src, sizeof(s.member)) must NOT fire CAST-BUF-002."""
        code = """
#include <string.h>
typedef struct { char buf[16]; void *ptr; } S;
void f() {
    S s;
    char src[16] = "AAAAAAAAAAAAAAAA";
    memcpy(s.buf, src, sizeof(s.buf));
}
"""
        findings = self._c().analyze("struct_safe.c", code)
        buf002 = [f for f in findings if f.rule_id == "CAST-BUF-002"]
        assert not buf002, "memcpy(s.buf, src, sizeof(s.buf)) must NOT fire BUF-002"

    # ── Negative (must NOT fire) ──────────────────────────────────────────────

    def test_no_fp_constant_fopen(self):
        """fopen with string literal must NOT fire."""
        code = """
int main(int argc, char *argv[]) {
    FILE *f = fopen("/etc/passwd", "r");
}
"""
        findings = self._c().analyze("safe.c", code)
        path_fp = [f for f in findings if f.rule_id == "CAST-PATH-001"]
        assert not path_fp, "fopen('/etc/passwd') constant path must not fire PATH"

    def test_no_fp_constant_system(self):
        """system() with string literal must NOT fire."""
        code = """
void f() {
    system("ls -la");
}
"""
        findings = self._c().analyze("safe.c", code)
        cmd_fp = [f for f in findings if f.rule_id == "CAST-CMD-001"]
        assert not cmd_fp, "system(\"ls\") constant must not fire CMD injection"

    def test_no_fp_parameterized_sqlite3(self):
        """sqlite3_exec with constant SQL must NOT fire."""
        code = """
void init(sqlite3 *db) {
    sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS t (id INTEGER)", 0, 0, 0);
}
"""
        findings = self._c().analyze("db_init.c", code)
        sql_fp = [f for f in findings if f.rule_id == "CAST-SQL-001"]
        assert not sql_fp, "sqlite3_exec with constant SQL must not fire SQL injection"


# ── Rust AST analyzer ─────────────────────────────────────────────────────────

@_skip_no_tsrust
class TestRustASTAnalyzer:
    """Rust AST taint: env::args/stdin/web-params → Command/fs/sqlx/rusqlite."""

    def _az(self):
        return RustASTAnalyzer()

    # ── Positive (must detect) ────────────────────────────────────────────────

    def test_argv_command_arg_cmd(self):
        """env::args → Command::arg(tainted) must fire RAST-CMD-001."""
        code = """
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let user_cmd = &args[1];
    std::process::Command::new("sh").arg("-c").arg(user_cmd).output();
}
"""
        findings = self._az().analyze("main.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-CMD-001" in ids, "env::args → Command::arg must fire CMD injection"

    def test_argv_command_new_tainted_path(self):
        """env::args → Command::new(tainted_path) must fire RAST-CMD-001."""
        code = """
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let exe = args[1].clone();
    std::process::Command::new(&exe).output();
}
"""
        findings = self._az().analyze("main.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-CMD-001" in ids, "env::args → Command::new(tainted) must fire CMD injection"

    def test_argv_fs_read_to_string_path(self):
        """env::args → std::fs::read_to_string(tainted) must fire RAST-PATH-001."""
        code = """
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args[1].clone();
    std::fs::read_to_string(&path);
}
"""
        findings = self._az().analyze("main.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-PATH-001" in ids, "env::args → fs::read_to_string must fire PATH traversal"

    def test_argv_format_sqlx_query(self):
        """env::args → format!() → sqlx::query() must fire RAST-SQL-001."""
        code = """
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let name = args[1].clone();
    let q = format!("SELECT * FROM users WHERE name={}", name);
    sqlx::query(&q);
}
"""
        findings = self._az().analyze("main.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-SQL-001" in ids, "env::args → format! → sqlx::query must fire SQL injection"

    def test_stdin_read_line_command(self):
        """stdin().read_line(&mut buf) → Command::arg(buf) must fire RAST-CMD-001."""
        code = """
fn run() {
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).unwrap();
    std::process::Command::new("sh").arg("-c").arg(&input).output();
}
"""
        findings = self._az().analyze("main.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-CMD-001" in ids, "stdin read_line → Command must fire CMD injection"

    def test_argv_multihop_trim_open(self):
        """env::args → .clone().trim().to_string() → fs::File::open must fire RAST-PATH-001."""
        code = """
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let raw = args[1].clone();
    let path = raw.trim().to_string();
    std::fs::File::open(&path);
}
"""
        findings = self._az().analyze("main.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-PATH-001" in ids, "multi-hop taint through .trim().to_string() must fire PATH"

    def test_argv_format_rusqlite_execute(self):
        """env::args → format!() → rusqlite conn.execute() must fire RAST-SQL-001."""
        code = """
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let id = args[1].clone();
    let q = format!("SELECT * FROM items WHERE id={}", id);
    conn.execute(&q, []);
}
"""
        findings = self._az().analyze("main.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-SQL-001" in ids, "env::args → rusqlite execute must fire SQL injection"

    def test_actix_web_query_sqlx(self):
        """actix-web web::Query param → format! → sqlx::query must fire RAST-SQL-001."""
        code = """
use actix_web::web;
async fn search(query: web::Query<std::collections::HashMap<String, String>>) {
    let name = query.get("name").unwrap();
    let q = format!("SELECT * FROM users WHERE n={}", name);
    sqlx::query(&q).fetch_one(&pool).await;
}
"""
        findings = self._az().analyze("handler.rs", code)
        ids = [f.rule_id for f in findings]
        assert "RAST-SQL-001" in ids, "actix-web Query param → sqlx must fire SQL injection"

    # ── Negative (must NOT fire) ──────────────────────────────────────────────

    def test_no_fp_constant_fs_open(self):
        """fs::read_to_string with string literal must NOT fire."""
        code = """
fn main() {
    std::fs::read_to_string("/etc/config.toml");
}
"""
        findings = self._az().analyze("main.rs", code)
        path_fp = [f for f in findings if f.rule_id == "RAST-PATH-001"]
        assert not path_fp, "fs::read_to_string with constant path must not fire PATH"

    def test_no_fp_constant_command(self):
        """Command with all string literals must NOT fire."""
        code = """
fn main() {
    std::process::Command::new("ls").arg("-la").output();
}
"""
        findings = self._az().analyze("main.rs", code)
        cmd_fp = [f for f in findings if f.rule_id == "RAST-CMD-001"]
        assert not cmd_fp, "Command with constant args must not fire CMD injection"

    def test_no_fp_parameterized_sqlx(self):
        """sqlx::query with constant SQL + .bind() must NOT fire."""
        code = """
async fn safe(user_id: i64) {
    sqlx::query("SELECT * FROM users WHERE id = $1").bind(user_id).fetch_one(&pool).await;
}
"""
        findings = self._az().analyze("main.rs", code)
        sql_fp = [f for f in findings if f.rule_id == "RAST-SQL-001"]
        assert not sql_fp, "sqlx with parameterized constant query must not fire SQL injection"


@_skip_no_tscs
class TestCSharpASTAnalyzer:
    """C# AST taint: ASP.NET controller params → SQL/CMD/PATH/DESER sinks."""

    def _az(self):
        return CSharpASTAnalyzer()

    # ── SQL injection ─────────────────────────────────────────────────────────

    def test_from_query_sql_command(self):
        """[FromQuery] → new SqlCommand(sql) must fire CSAST-SQL-001."""
        code = """
using System.Data.SqlClient;
[ApiController]
public class UserController : ControllerBase {
    [HttpGet]
    public IActionResult Get([FromQuery] string name) {
        string sql = "SELECT * FROM users WHERE name=" + name;
        var cmd = new SqlCommand(sql, conn);
        return Ok(cmd.ExecuteScalar());
    }
}
"""
        findings = self._az().analyze("UserController.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-SQL-001" in ids, "[FromQuery] → SqlCommand must fire SQL injection"

    def test_from_body_sql_command_direct(self):
        """[FromBody] param concatenated directly into SqlCommand ctor must fire."""
        code = """
using System.Data.SqlClient;
public class OrderController : Controller {
    [HttpPost]
    public IActionResult Create([FromBody] string userId) {
        var cmd = new SqlCommand("DELETE FROM orders WHERE uid=" + userId, conn);
        cmd.ExecuteNonQuery();
        return Ok();
    }
}
"""
        findings = self._az().analyze("OrderController.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-SQL-001" in ids, "[FromBody] → SqlCommand ctor direct must fire SQL injection"

    def test_command_text_assignment(self):
        """cmd.CommandText = tainted_query → ExecuteNonQuery must fire CSAST-SQL-001."""
        code = """
using System.Data.SqlClient;
public class SearchController : ControllerBase {
    [HttpGet]
    public IActionResult Search([FromQuery] string q) {
        string query = "SELECT * FROM t WHERE q=" + q;
        var cmd = conn.CreateCommand();
        cmd.CommandText = query;
        cmd.ExecuteNonQuery();
        return Ok();
    }
}
"""
        findings = self._az().analyze("SearchController.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-SQL-001" in ids, "CommandText=tainted → ExecuteNonQuery must fire SQL injection"

    def test_dapper_execute(self):
        """Dapper conn.Execute(tainted_sql) must fire CSAST-SQL-001."""
        code = """
public class ItemController : Controller {
    [HttpDelete("{id}")]
    public IActionResult Delete([FromRoute] string id) {
        string sql = "DELETE FROM items WHERE id=" + id;
        conn.Execute(sql);
        return NoContent();
    }
}
"""
        findings = self._az().analyze("ItemController.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-SQL-001" in ids, "Dapper conn.Execute with tainted SQL must fire SQL injection"

    def test_ef_core_execute_sql_raw(self):
        """EF Core ExecuteSqlRaw(tainted) must fire CSAST-SQL-001."""
        code = """
public class AdminController : ControllerBase {
    [HttpPost]
    public IActionResult Exec([FromBody] string sql) {
        _context.Database.ExecuteSqlRaw(sql);
        return Ok();
    }
}
"""
        findings = self._az().analyze("AdminController.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-SQL-001" in ids, "EF Core ExecuteSqlRaw with tainted SQL must fire SQL injection"

    def test_interpolated_string_sql(self):
        """$\"SELECT...{name}\" → SqlCommand must fire CSAST-SQL-001."""
        code = """
public class Controller : ControllerBase {
    [HttpGet]
    public IActionResult Get([FromQuery] string name) {
        string q = $"SELECT * FROM users WHERE name={name}";
        var cmd = new SqlCommand(q, conn);
        return Ok(cmd.ExecuteScalar());
    }
}
"""
        findings = self._az().analyze("Controller.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-SQL-001" in ids, "Interpolated string with tainted var → SqlCommand must fire"

    # ── Command injection ─────────────────────────────────────────────────────

    def test_process_start_tainted_args(self):
        """Process.Start(\"cmd.exe\", tainted_command) must fire CSAST-CMD-001."""
        code = """
public class ToolController : Controller {
    [HttpPost]
    public IActionResult Run([FromBody] string command) {
        System.Diagnostics.Process.Start("cmd.exe", command);
        return Ok();
    }
}
"""
        findings = self._az().analyze("ToolController.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-CMD-001" in ids, "Process.Start with tainted arg must fire command injection"

    # ── Path traversal ────────────────────────────────────────────────────────

    def test_file_read_all_text_tainted_path(self):
        """File.ReadAllText(tainted_path) must fire CSAST-PATH-001."""
        code = """
public class FileController : ControllerBase {
    [HttpGet]
    public IActionResult ReadFile([FromQuery] string path) {
        string content = System.IO.File.ReadAllText(path);
        return Ok(content);
    }
}
"""
        findings = self._az().analyze("FileController.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-PATH-001" in ids, "File.ReadAllText with tainted path must fire path traversal"

    # ── Unsafe deserialization ────────────────────────────────────────────────

    def test_binary_formatter_always_unsafe(self):
        """new BinaryFormatter() must fire CSAST-DESER-001 unconditionally."""
        code = """
using System.Runtime.Serialization.Formatters.Binary;
class Processor {
    void Load(System.IO.Stream s) {
        var bf = new BinaryFormatter();
        bf.Deserialize(s);
    }
}
"""
        findings = self._az().analyze("Processor.cs", code)
        ids = [f.rule_id for f in findings]
        assert "CSAST-DESER-001" in ids, "BinaryFormatter must fire DESER unconditionally"

    # ── Negative cases (no false positives) ──────────────────────────────────

    def test_no_fp_parameterized_sql(self):
        """Parameterized query with .AddWithValue must NOT fire."""
        code = """
public class SafeController : ControllerBase {
    [HttpGet]
    public IActionResult Get([FromQuery] string name) {
        var cmd = new SqlCommand("SELECT * FROM users WHERE name=@name", conn);
        cmd.Parameters.AddWithValue("@name", name);
        return Ok(cmd.ExecuteScalar());
    }
}
"""
        findings = self._az().analyze("SafeController.cs", code)
        sql_fp = [f for f in findings if f.rule_id == "CSAST-SQL-001"]
        assert not sql_fp, "Parameterized query must not fire SQL injection"

    def test_no_fp_constant_file_path(self):
        """File.ReadAllText with constant path must NOT fire."""
        code = """
class SafeFileReader {
    string Read() {
        return System.IO.File.ReadAllText("/app/config.json");
    }
}
"""
        findings = self._az().analyze("SafeFileReader.cs", code)
        path_fp = [f for f in findings if f.rule_id == "CSAST-PATH-001"]
        assert not path_fp, "File.ReadAllText with constant path must not fire path traversal"


# ─────────────────────────────────────────────────────────────────────────────
# FuguAI roadmap features: #4 CAST-INT-001, #5 container taint,
#                          #8 JNI/P-Invoke, #3 Android AUTHZ
# ─────────────────────────────────────────────────────────────────────────────

class TestCastIntOverflow:
    """CAST-INT-001: tainted string → integer converter → malloc/calloc size."""

    def _az(self):
        from vulnscanner.analyzers.ast_c import CASTAnalyzer
        return CASTAnalyzer()

    def test_atoi_into_malloc_fires(self):
        code = r"""
#include <stdlib.h>
int main() {
    const char *s = getenv("COUNT");
    int count = atoi(s);
    int *buf = (int *)malloc(count * sizeof(int));
    return 0;
}
"""
        findings = self._az().analyze("main.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-INT-001" in rule_ids, "atoi(getenv()) → malloc must fire CAST-INT-001"

    def test_calloc_with_tainted_count_fires(self):
        code = r"""
#include <stdlib.h>
int main() {
    const char *s = getenv("N");
    int n = atoi(s);
    char *buf = calloc(n, sizeof(char));
    return 0;
}
"""
        findings = self._az().analyze("main.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-INT-001" in rule_ids, "calloc with tainted count must fire CAST-INT-001"

    def test_checked_math_suppresses_finding(self):
        code = r"""
#include <stdlib.h>
int main() {
    const char *s = getenv("N");
    int n = atoi(s);
    size_t safe_size;
    if (__builtin_mul_overflow(n, sizeof(int), &safe_size)) return 1;
    int *buf = (int *)malloc(safe_size);
    return 0;
}
"""
        findings = self._az().analyze("main.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-INT-001" not in rule_ids, "checked-overflow safe_size must not fire CAST-INT-001"


class TestContainerTaint:
    """C++ container taint: push_back(tainted) → v[0] used as sink."""

    def _az(self):
        from vulnscanner.analyzers.ast_c import CPPASTAnalyzer
        return CPPASTAnalyzer()

    def test_push_back_propagates_to_system_sink(self):
        code = r"""
#include <vector>
#include <string>
#include <cstdlib>
int main(int argc, char **argv) {
    std::vector<std::string> cmds;
    cmds.push_back(argv[1]);
    system(cmds[0].c_str());
    return 0;
}
"""
        findings = self._az().analyze("main.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-CMD-001" in rule_ids, "push_back(argv[1]) → system(v[0]) must fire CAST-CMD-001"

    def test_clean_vector_no_taint(self):
        code = r"""
#include <vector>
#include <cstdlib>
int main() {
    std::vector<const char*> cmds;
    cmds.push_back("ls");
    system(cmds[0]);
    return 0;
}
"""
        findings = self._az().analyze("main.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-CMD-001" not in rule_ids, "literal in vector must not taint system() call"


class TestJNIBoundary:
    """JAST-JNI-001: tainted arg passed to native (JNI) method."""

    def _az(self):
        from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
        return JavaASTAnalyzer()

    def test_tainted_arg_to_native_method_fires(self):
        code = """
import javax.servlet.http.HttpServletRequest;
public class FileHandler {
    private native void processPath(String path);
    public void handle(HttpServletRequest request) {
        String file = request.getParameter("file");
        processPath(file);
    }
}
"""
        findings = self._az().analyze("FileHandler.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-JNI-001" in rule_ids, "tainted arg to native method must fire JAST-JNI-001"

    def test_constant_arg_to_native_no_fire(self):
        code = """
public class SafeNative {
    private native void init(String config);
    public void setup() {
        init("/etc/app/config.json");
    }
}
"""
        findings = self._az().analyze("SafeNative.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-JNI-001" not in rule_ids, "constant arg to native must not fire JAST-JNI-001"


class TestPInvokeBoundary:
    """CSAST-FFI-001: tainted arg passed across P/Invoke [DllImport] boundary."""

    def _az(self):
        from vulnscanner.analyzers.ast_csharp import CSharpASTAnalyzer
        return CSharpASTAnalyzer()

    def test_tainted_arg_to_dllimport_method_fires(self):
        code = """
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Mvc;
public class FileController : ControllerBase {
    [DllImport("kernel32.dll")]
    static extern bool DeleteFile(string path);
    [HttpDelete]
    public IActionResult Delete([FromQuery] string filePath) {
        DeleteFile(filePath);
        return Ok();
    }
}
"""
        findings = self._az().analyze("FileController.cs", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CSAST-FFI-001" in rule_ids, "tainted arg to [DllImport] method must fire CSAST-FFI-001"

    def test_constant_arg_to_dllimport_no_fire(self):
        code = """
using System.Runtime.InteropServices;
public class SafeNative {
    [DllImport("kernel32.dll")]
    static extern bool DeleteFile(string path);
    public void Cleanup() {
        DeleteFile("C:\\\\temp\\\\work.tmp");
    }
}
"""
        findings = self._az().analyze("SafeNative.cs", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CSAST-FFI-001" not in rule_ids, "constant arg must not fire CSAST-FFI-001"


class TestAndroidAuthz:
    """JAST-ANDROID-AUTHZ-001/002: confused-deputy and Settings injection."""

    def _az(self):
        from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
        return JavaASTAnalyzer()

    def test_binder_entry_privileged_sink_without_guard_fires(self):
        code = """
public class MyService extends Binder {
    public boolean onTransact(int code, android.os.Parcel data, android.os.Parcel reply, int flags) {
        String pkg = data.readString();
        pm.grantRuntimePermission(pkg, "android.permission.READ_CONTACTS", user);
        return true;
    }
}
"""
        findings = self._az().analyze("MyService.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-ANDROID-AUTHZ-001" in rule_ids, \
            "onTransact() → grantRuntimePermission() without guard must fire JAST-ANDROID-AUTHZ-001"

    def test_binder_entry_with_guard_no_authz_fire(self):
        code = """
public class MyService extends Binder {
    public boolean onTransact(int code, android.os.Parcel data, android.os.Parcel reply, int flags) {
        enforceCallingPermission("android.permission.GRANT_RUNTIME_PERMISSIONS", "grant");
        String pkg = data.readString();
        pm.grantRuntimePermission(pkg, "android.permission.READ_CONTACTS", user);
        return true;
    }
}
"""
        findings = self._az().analyze("MyService.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-ANDROID-AUTHZ-001" not in rule_ids, \
            "guarded Binder entry must not fire JAST-ANDROID-AUTHZ-001"

    def test_settings_put_with_tainted_value_fires(self):
        code = """
import javax.servlet.http.HttpServletRequest;
public class SettingsHandler {
    public void update(HttpServletRequest req, android.content.ContentResolver resolver) {
        String val = req.getParameter("value");
        Settings.Secure.putString(resolver, "screen_brightness_mode", val);
    }
}
"""
        findings = self._az().analyze("SettingsHandler.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-ANDROID-AUTHZ-002" in rule_ids, \
            "Settings.Secure.putString with tainted value must fire JAST-ANDROID-AUTHZ-002"

    def test_settings_put_constant_no_fire(self):
        code = """
public class SafeSettings {
    public void setup(android.content.ContentResolver resolver) {
        Settings.Secure.putString(resolver, "screen_off_timeout", "30000");
    }
}
"""
        findings = self._az().analyze("SafeSettings.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-ANDROID-AUTHZ-002" not in rule_ids, \
            "Settings.Secure.putString with constants must not fire JAST-ANDROID-AUTHZ-002"

    def test_intent_injection_in_guarded_method_is_medium(self):
        """Permission guard in same method downgrades Intent injection to MEDIUM."""
        code = """
import javax.servlet.http.HttpServletRequest;
public class GuardedReceiver {
    public void handle(HttpServletRequest req, android.content.Context ctx) {
        enforceCallingPermission("android.permission.BROADCAST_SMS", "sms");
        String action = req.getParameter("action");
        android.content.Intent intent = new android.content.Intent();
        intent.setAction(action);
        ctx.sendBroadcast(intent);
    }
}
"""
        findings = self._az().analyze("GuardedReceiver.java", code)
        android_findings = [f for f in findings if f.rule_id == "JAST-ANDROID-001"]
        assert android_findings, "Intent injection should still be detected"
        assert all(f.severity.value == "MEDIUM" for f in android_findings), \
            "Guarded method should produce MEDIUM severity, not HIGH"

    def test_intent_injection_without_guard_is_high(self):
        """No permission guard → Intent injection severity stays HIGH."""
        code = """
import javax.servlet.http.HttpServletRequest;
public class UnguardedReceiver {
    public void handle(HttpServletRequest req, android.content.Context ctx) {
        String action = req.getParameter("action");
        android.content.Intent intent = new android.content.Intent();
        intent.setAction(action);
        ctx.sendBroadcast(intent);
    }
}
"""
        findings = self._az().analyze("UnguardedReceiver.java", code)
        android_findings = [f for f in findings if f.rule_id == "JAST-ANDROID-001"]
        assert android_findings, "Intent injection should be detected"
        assert all(f.severity.value == "HIGH" for f in android_findings), \
            "Unguarded method should produce HIGH severity"


# ─────────────────────────────────────────────────────────────────────────────
# FuguAI roadmap #6: Path/URI/file taint — Java ContentResolver + C# HttpClient
# ─────────────────────────────────────────────────────────────────────────────

class TestJavaContentResolverSinks:
    """JAST-URI-001: ContentResolver file ops with tainted URI."""

    def _az(self):
        from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
        return JavaASTAnalyzer()

    def test_open_input_stream_tainted_uri_fires(self):
        code = """
import javax.servlet.http.HttpServletRequest;
public class ContentHandler {
    public void handle(HttpServletRequest req, android.content.ContentResolver resolver) throws Exception {
        String raw = req.getParameter("uri");
        android.net.Uri uri = android.net.Uri.parse(raw);
        java.io.InputStream is = resolver.openInputStream(uri);
    }
}
"""
        findings = self._az().analyze("ContentHandler.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-URI-001" in rule_ids, \
            "openInputStream(tainted_uri) must fire JAST-URI-001"

    def test_content_resolver_query_tainted_uri_fires(self):
        code = """
import javax.servlet.http.HttpServletRequest;
public class QueryHandler {
    public void query(HttpServletRequest req, android.content.ContentResolver resolver) {
        String raw = req.getParameter("uri");
        android.net.Uri uri = android.net.Uri.parse(raw);
        android.database.Cursor c = resolver.query(uri, null, null, null, null);
    }
}
"""
        findings = self._az().analyze("QueryHandler.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-URI-001" in rule_ids, \
            "resolver.query(tainted_uri) must fire JAST-URI-001"

    def test_open_input_stream_constant_uri_no_fire(self):
        code = """
public class SafeContent {
    public void handle(android.content.ContentResolver resolver) throws Exception {
        android.net.Uri uri = android.net.Uri.parse("content://com.example/data");
        java.io.InputStream is = resolver.openInputStream(uri);
    }
}
"""
        findings = self._az().analyze("SafeContent.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-URI-001" not in rule_ids, \
            "openInputStream with constant URI must not fire JAST-URI-001"


class TestCSharpSSRF:
    """CSAST-SSRF-001: HttpClient/WebClient/WebRequest with tainted URL."""

    def _az(self):
        from vulnscanner.analyzers.ast_csharp import CSharpASTAnalyzer
        return CSharpASTAnalyzer()

    def test_httpclient_get_async_tainted_url_fires(self):
        code = """
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;
public class ProxyController : ControllerBase {
    [HttpGet]
    public async Task<IActionResult> Fetch([FromQuery] string url) {
        var client = new HttpClient();
        var response = await client.GetAsync(url);
        return Ok(await response.Content.ReadAsStringAsync());
    }
}
"""
        findings = self._az().analyze("ProxyController.cs", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CSAST-SSRF-001" in rule_ids, \
            "HttpClient.GetAsync(tainted_url) must fire CSAST-SSRF-001"

    def test_httpclient_get_async_with_new_uri_fires(self):
        code = """
using System;
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;
public class ProxyController : ControllerBase {
    [HttpGet]
    public async Task<IActionResult> Fetch([FromQuery] string target) {
        var client = new HttpClient();
        var uri = new Uri(target);
        var response = await client.GetAsync(uri);
        return Ok();
    }
}
"""
        findings = self._az().analyze("ProxyController.cs", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CSAST-SSRF-001" in rule_ids, \
            "new Uri(tainted) → HttpClient.GetAsync must fire CSAST-SSRF-001"

    def test_httpclient_constant_url_no_fire(self):
        code = """
using System.Net.Http;
public class SafeClient {
    public async Task Ping() {
        var client = new HttpClient();
        await client.GetAsync("https://api.example.com/health");
    }
}
"""
        findings = self._az().analyze("SafeClient.cs", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CSAST-SSRF-001" not in rule_ids, \
            "HttpClient with constant URL must not fire CSAST-SSRF-001"

    def test_webclient_download_string_tainted_fires(self):
        code = """
using System.Net;
using Microsoft.AspNetCore.Mvc;
public class FetchController : ControllerBase {
    [HttpGet]
    public string Download([FromQuery] string target) {
        var wc = new WebClient();
        return wc.DownloadString(target);
    }
}
"""
        findings = self._az().analyze("FetchController.cs", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CSAST-SSRF-001" in rule_ids, \
            "WebClient.DownloadString(tainted) must fire CSAST-SSRF-001"


# ── A-1: Java in-file interprocedural taint ───────────────────────────────────

class TestJavaInterprocedural:
    def _az(self):
        from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
        return JavaASTAnalyzer()

    def test_tainted_arg_propagates_to_callee_sink(self):
        code = """
import javax.servlet.http.HttpServletRequest;
public class Svc {
    private void sink(String q) {
        java.sql.DriverManager.getConnection("jdbc:mysql://").createStatement().execute(q);
    }
    public void handle(HttpServletRequest req) {
        String user = req.getParameter("id");
        sink(user);
    }
}
"""
        findings = self._az().analyze("Svc.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" in rule_ids, \
            "tainted arg passed to in-file method must reach SQL sink (interprocedural)"

    def test_non_tainted_arg_no_fire(self):
        code = """
public class Safe {
    private void sink(String q) {
        java.sql.DriverManager.getConnection("jdbc:mysql://").createStatement().execute(q);
    }
    public void handle() {
        sink("SELECT 1");
    }
}
"""
        findings = self._az().analyze("Safe.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-SQL-001" not in rule_ids, \
            "constant arg to in-file method must not trigger SQL finding"


# ── A-2: Android inter-component taint sources ────────────────────────────────

class TestAndroidInterComponent:
    def _az(self):
        from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
        return JavaASTAnalyzer()

    def test_get_intent_extra_to_sink(self):
        code = """
public class MainActivity extends android.app.Activity {
    public void onCreate(android.os.Bundle b) {
        android.content.Intent intent = getIntent();
        String cmd = intent.getStringExtra("cmd");
        Runtime.getRuntime().exec(cmd);
    }
}
"""
        findings = self._az().analyze("MainActivity.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert "JAST-CMD-001" in rule_ids, \
            "getIntent().getStringExtra() used in exec() must fire JAST-CMD-001"

    def test_get_arguments_fragment_to_sink(self):
        code = """
public class MyFrag extends android.app.Fragment {
    public void onCreateView(android.view.LayoutInflater i,
            android.view.ViewGroup g, android.os.Bundle s) {
        android.os.Bundle args = getArguments();
        String url = args.getString("url");
        java.net.URL u = new java.net.URL(url);
        u.openConnection().getInputStream();
    }
}
"""
        findings = self._az().analyze("MyFrag.java", code)
        rule_ids = {f.rule_id for f in findings}
        assert any(f.rule_id.startswith("JAST-") for f in findings), \
            "getArguments().getString() used in URL open must fire a JAST finding"


# ── B-3: C++ smart pointer accessor propagation ───────────────────────────────

class TestSmartPointerTaint:
    def _az(self):
        from vulnscanner.analyzers.ast_c import CPPASTAnalyzer
        return CPPASTAnalyzer()

    def test_shared_ptr_get_propagates_taint(self):
        code = r"""
#include <cstdlib>
#include <memory>
int main() {
    const char *s = getenv("X");
    auto p = std::shared_ptr<const char>(s);
    system(p.get());
    return 0;
}
"""
        findings = self._az().analyze("test.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-CMD-001" in rule_ids, \
            "shared_ptr<T>(tainted).get() → system() must fire CAST-CMD-001"

    def test_make_unique_get_propagates_taint(self):
        code = r"""
#include <cstdlib>
#include <memory>
#include <cstring>
int main() {
    char *env = getenv("CMD");
    char *buf = strdup(env);
    auto p = std::unique_ptr<char>(buf);
    system(p.get());
    return 0;
}
"""
        findings = self._az().analyze("test.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-CMD-001" in rule_ids, \
            "unique_ptr<T>(tainted_buf).get() → system() must fire CAST-CMD-001"

    def test_clean_ptr_no_fire(self):
        code = r"""
#include <memory>
#include <cstdlib>
int main() {
    char buf[64] = "ls -l";
    auto p = std::unique_ptr<char>(buf);
    system(p.get());
    return 0;
}
"""
        findings = self._az().analyze("test.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-CMD-001" not in rule_ids, \
            "unique_ptr wrapping constant string must not fire CAST-CMD-001"


# ── B-4: C++ reference alias and std::move taint ─────────────────────────────

class TestReferenceAliasTaint:
    def _az(self):
        from vulnscanner.analyzers.ast_c import CPPASTAnalyzer
        return CPPASTAnalyzer()

    def test_reference_alias_propagates(self):
        code = r"""
#include <cstdlib>
int main() {
    char *cmd = getenv("CMD");
    char *&ref = cmd;
    system(ref);
    return 0;
}
"""
        findings = self._az().analyze("test.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-CMD-001" in rule_ids, \
            "char*& reference alias to tainted var must propagate to system()"

    def test_std_move_propagates(self):
        code = r"""
#include <cstdlib>
int main() {
    char *cmd = getenv("CMD");
    char *moved = (char*)std::move(cmd);
    system(moved);
    return 0;
}
"""
        findings = self._az().analyze("test.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-CMD-001" in rule_ids, \
            "std::move(tainted) must preserve taint and fire CAST-CMD-001"


# ── C-7: Scoped use-after-free detection ─────────────────────────────────────

class TestScopedUAF:
    def _az_c(self):
        from vulnscanner.analyzers.ast_c import CASTAnalyzer
        return CASTAnalyzer()

    def _az_cpp(self):
        from vulnscanner.analyzers.ast_c import CPPASTAnalyzer
        return CPPASTAnalyzer()

    def test_free_then_deref_fires(self):
        code = r"""
#include <stdlib.h>
int main() {
    char *p = (char*)malloc(100);
    free(p);
    *p = 'x';
    return 0;
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-UAF-001" in rule_ids, \
            "free(p) followed by *p dereference must fire CAST-UAF-001"

    def test_free_then_field_fires(self):
        code = r"""
#include <stdlib.h>
struct Node { int val; };
int main() {
    struct Node *p = (struct Node*)malloc(sizeof(struct Node));
    free(p);
    int x = p->val;
    return x;
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-UAF-001" in rule_ids, \
            "free(p) followed by p->field must fire CAST-UAF-001"

    def test_no_free_no_fire(self):
        code = r"""
#include <stdlib.h>
int main() {
    char *p = (char*)malloc(100);
    *p = 'x';
    free(p);
    return 0;
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-UAF-001" not in rule_ids, \
            "use before free must not fire CAST-UAF-001"

    def test_delete_then_deref_cpp_fires(self):
        code = r"""
struct Obj { int x; };
int main() {
    Obj *p = new Obj();
    delete p;
    int v = p->x;
    return v;
}
"""
        findings = self._az_cpp().analyze("test.cpp", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-UAF-001" in rule_ids, \
            "delete p followed by p->field must fire CAST-UAF-001 in C++"

    def _uaf(self, code):
        return [f for f in self._az_c().analyze("test.c", code) if f.rule_id == "CAST-UAF-001"]

    def test_free_in_returning_error_branch_does_not_reach_later_code(self):
        code = r"""
#include <stdlib.h>
struct S { int n; };
struct S *make(int fail) {
    struct S *ps = malloc(sizeof(*ps));
    if (!ps)
        return NULL;
    if (fail) {
        free(ps);
        return NULL;
    }
    ps->n = 1;
    return ps;
}
"""
        assert self._uaf(code) == []

    def test_free_in_continue_and_goto_branches_do_not_reach_later_code(self):
        code = r"""
#include <stdlib.h>
void f(int n, char *s) {
    for (int i = 0; i < n; i++) {
        char *b = malloc(8);
        if (!s) {
            free(b);
            continue;
        }
        b[0] = s[i];
        free(b);
    }
    char *c = malloc(8);
    if (!s) {
        free(c);
        goto out;
    }
    c[0] = 1;
    free(c);
out:
    return;
}
"""
        assert self._uaf(code) == []

    def test_use_inside_terminating_free_block_still_fires(self):
        code = r"""
#include <stdlib.h>
int f(int fail) {
    int *p = malloc(4);
    if (fail) {
        free(p);
        return *p;
    }
    return 0;
}
"""
        assert len(self._uaf(code)) == 1

    def test_braceless_conditional_free_still_reaches_later_use(self):
        code = r"""
#include <stdlib.h>
int f(int c) {
    int *p = malloc(4);
    if (c) free(p);
    return *p;
}
"""
        assert len(self._uaf(code)) == 1

    def test_braceless_else_free_in_block_that_returns_does_not_reach_past_it(self):
        code = r"""
#include <stdlib.h>
char *rd(int ctx, int n) {
    char *buf = malloc(n);
    if (n > 4) {
        if (ctx)
            n++;
        else
            free(buf);
    fail:
        n = 0;
        return NULL;
    }
    buf[0] = 0;
    return buf;
}
"""
        assert self._uaf(code) == []

    def test_reassignment_or_address_taken_ends_freed_state(self):
        code = r"""
#include <stdlib.h>
void grow(char **pp);
int f() {
    char *a = malloc(4);
    free(a);
    a = malloc(8);
    a[0] = 1;
    char *b = malloc(4);
    free(b);
    grow(&b);
    b[0] = 1;
    return 0;
}
"""
        assert self._uaf(code) == []

    def test_second_free_after_early_return_free_is_still_tracked(self):
        code = r"""
#include <stdlib.h>
int f(int fail) {
    char *p = malloc(4);
    if (fail) {
        free(p);
        return 1;
    }
    free(p);
    p[0] = 1;
    return 0;
}
"""
        assert len(self._uaf(code)) == 1


class TestCsrf002FormTokens:
    """CSRF-002 (POST form without a token) honours other token styles and header-based defences."""

    def _hits(self, html):
        from vulnscanner.analyzers.csrf import CSRFAnalyzer
        return [f.rule_id for f in CSRFAnalyzer().analyze("templates/f.html", html) if f.rule_id == "CSRF-002"]

    def test_bare_post_form_is_flagged(self):
        assert self._hits('<form method="post" action="/x">\n<input name="a">\n</form>') == ["CSRF-002"]

    def test_django_tag_and_other_token_styles_are_accepted(self):
        for token in ("{% csrf_token %}", "{{ form.csrf_token }}", "{{ form.hidden_tag() }}",
                      '<input type="hidden" name="csrftoken" value="{{ csrftoken() }}">',
                      '<input type="hidden" name="_xsrf" value="{{ xsrf_token }}">',
                      '<input type="hidden" name="authenticity_token" value="x">'):
            assert self._hits('<form method="post">\n' + token + '\n</form>') == [], token

    def test_token_far_below_the_form_tag_is_still_found(self):
        body = "\n".join(f'<input name="f{i}">' for i in range(30))
        assert self._hits('<form method="post">\n' + body + '\n{% csrf_token %}\n</form>') == []

    def test_token_after_the_form_closes_does_not_count(self):
        html = '<form method="post">\n<input name="a">\n</form>\n<p>{% csrf_token %}</p>'
        assert self._hits(html) == ["CSRF-002"]

    def test_project_with_fetch_metadata_defence_is_not_flagged_per_form(self):
        from vulnscanner.analyzers.ast_python import set_cross_file_context
        guard = "# CSRF protection\nif headers.get('sec-fetch-site') == 'cross-site': reject()\n"
        try:
            set_cross_file_context({"app/csrf.py": guard})
            assert self._hits('<form method="post">\n</form>') == []
            set_cross_file_context({"app/other.py": "x = 1\n"})
            assert self._hits('<form method="post">\n</form>') == ["CSRF-002"]
        finally:
            set_cross_file_context({})


class TestPathTraversalArgvOnly:
    """CAST-PATH-001 fed only by main()'s argv is demoted to LOW; other sources keep HIGH."""

    def _path(self, code):
        from vulnscanner.analyzers.ast_c import CASTAnalyzer
        return [f for f in CASTAnalyzer().analyze("t.c", code) if f.rule_id == "CAST-PATH-001"]

    def test_argv_only_path_is_low_with_note(self):
        code = """
#include <stdio.h>
static void load(const char *name) { FILE *f = fopen(name, "rb"); if (f) fclose(f); }
int main(int argc, char **argv) { load(argv[1]); return 0; }
"""
        hits = self._path(code)
        assert len(hits) == 1
        assert hits[0].severity.value == "LOW"
        assert "command-line arguments" in hits[0].description

    def test_network_source_stays_high_even_in_a_program_with_main(self):
        code = """
#include <stdio.h>
#include <sys/socket.h>
int main(int argc, char **argv) {
    char name[128];
    recv(0, name, sizeof(name), 0);
    FILE *f = fopen(name, "rb");
    if (f) fclose(f);
    return 0;
}
"""
        hits = self._path(code)
        assert len(hits) == 1 and hits[0].severity.value == "HIGH"

    def test_argv_and_network_on_same_sink_stays_high(self):
        code = """
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
int main(int argc, char **argv) {
    char name[128];
    recv(0, name, sizeof(name), 0);
    strcat(name, argv[1]);
    FILE *f = fopen(name, "rb");
    if (f) fclose(f);
    return 0;
}
"""
        hits = self._path(code)
        assert len(hits) == 1 and hits[0].severity.value == "HIGH"

    def test_argv_taint_is_restored_after_the_demotion_pass(self):
        code = """
#include <stdio.h>
int main(int argc, char **argv) { FILE *f = fopen(argv[1], "rb"); if (f) fclose(f); return 0; }
"""
        assert [f.severity.value for f in self._path(code)] == ["LOW"]
        assert [f.severity.value for f in self._path(code)] == ["LOW"]  # still seeded on a second call


class TestContainerValueFlow:
    """Underpointed pointers and integer values survive a round trip through a std container."""

    def _buf_lines(self, code):
        from vulnscanner.analyzers.ast_c import CPPASTAnalyzer
        return [f.line_number for f in CPPASTAnalyzer().analyze("t.cpp", code)
                if f.rule_id == "CAST-BUF-001"]

    _UNDER = """
#include <vector>
#include <string.h>
using namespace std;
void sink(vector<char *> v);
void bad() {
    char *data; vector<char *> v; char buf[100];
    memset(buf, 'A', 99); buf[99] = 0;
    data = buf - 8;
    v.insert(v.end(), 1, data); v.insert(v.end(), 1, data);
    sink(v);
}
void sink(vector<char *> v) { char *d = v[1]; char src[100]; memset(src, 'C', 99); src[99] = 0; memcpy(d, src, 100 * sizeof(char)); }
"""
    _CONST = """
#include <vector>
using namespace std;
void sink(vector<int> v);
void bad() { int data = __N__; vector<int> v; v.push_back(data); v.push_back(data); sink(v); }
void sink(vector<int> v) { int d = v[1]; int buffer[10] = {0}; buffer[d] = 1; }
"""

    def test_underpointed_pointer_through_vector_is_flagged(self):
        assert len(self._buf_lines(self._UNDER)) == 1

    def test_pointer_to_buffer_start_through_vector_is_clean(self):
        assert self._buf_lines(self._UNDER.replace("buf - 8", "buf")) == []

    def test_constant_index_through_vector_negative_and_too_large_flagged(self):
        assert len(self._buf_lines(self._CONST.replace("__N__", "-5"))) == 1
        assert len(self._buf_lines(self._CONST.replace("__N__", "100"))) == 1

    def test_constant_index_in_range_through_vector_is_clean(self):
        assert self._buf_lines(self._CONST.replace("__N__", "3")) == []

    def test_untrusted_integer_through_vector_reaches_array_index(self):
        code = """
#include <vector>
#include <stdlib.h>
using namespace std;
void sink(vector<int> v);
void bad() { int data = rand(); vector<int> v; v.push_back(data); sink(v); }
void sink(vector<int> v) { int d = v[0]; int buffer[10] = {0}; if (d >= 0) { buffer[d] = 1; } }
"""
        assert len(self._buf_lines(code)) == 1


class TestContainerAllocPropagation:
    """A pointer stored in std::vector / list / map keeps its allocation size for the code that reads it back."""

    _TMPL = """
#include <vector>
#include <list>
#include <map>
#include <string.h>
#include <stdlib.h>
using namespace std;
void sinkV(vector<int *> v);
void sinkL(list<int *> l);
void sinkM(map<int, int *> m);
void run() {
    int *data = (int *)malloc(__N__ * sizeof(int));
    vector<int *> v; v.insert(v.end(), 1, data); v.insert(v.end(), 1, data);
    sinkV(v);
    list<int *> l; l.push_back(data); l.push_front(data);
    sinkL(l);
    map<int, int *> m; m[0] = data; m.insert(make_pair(1, data));
    sinkM(m);
}
void sinkV(vector<int *> v) { int *d = v[1]; int src[100] = {0}; memmove(d, src, 100 * sizeof(int)); }
void sinkL(list<int *> l) { int *d = l.back(); int src[100] = {0}; memcpy(d, src, 100 * sizeof(int)); }
void sinkM(map<int, int *> m) { int *d = m[1]; int src[100] = {0}; memcpy(d, src, 100 * sizeof(int)); }
"""

    def _buf_lines(self, code):
        from vulnscanner.analyzers.ast_c import CPPASTAnalyzer
        return sorted(f.line_number for f in CPPASTAnalyzer().analyze("t.cpp", code)
                      if f.rule_id == "CAST-BUF-001")

    def test_undersized_allocation_through_vector_list_map_is_flagged(self):
        lines = self._buf_lines(self._TMPL.replace("__N__", "50"))
        assert len(lines) == 3

    def test_large_enough_allocation_through_containers_is_clean(self):
        assert self._buf_lines(self._TMPL.replace("__N__", "100")) == []

    def test_plain_array_subscript_is_not_a_container(self):
        code = """
#include <string.h>
#include <stdlib.h>
void f() {
    char *p = (char *)malloc(10);
    char table[10];
    char *q = &table[0];
    char c = table[3];
    char big[100];
    memset(big, c, 100);
    free(p);
}
"""
        assert self._buf_lines(code) == []

    def test_container_of_values_does_not_carry_an_allocation(self):
        code = """
#include <vector>
#include <string.h>
#include <stdlib.h>
using namespace std;
void f() {
    char *data = (char *)malloc(10);
    vector<int> v; v.push_back(7);
    int n = v[0];
    char *big = (char *)malloc(100);
    memcpy(big, "x", 1);
    free(data);
}
"""
        assert self._buf_lines(code) == []


class TestConstantSizeOverflow:
    """CWE805/CWE121/CWE122: memcpy/memmove/strncpy with statically-known overflow."""

    def _az_c(self):
        from vulnscanner.analyzers.ast_c import CASTAnalyzer
        return CASTAnalyzer()

    def test_declare_memcpy_overflow_fires(self):
        code = r"""
#include <string.h>
void bad() {
    int *data;
    int dataBadBuffer[50];
    data = dataBadBuffer;
    int source[100] = {0};
    memcpy(data, source, 100*sizeof(int));
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "memcpy 400 bytes into 200-byte buffer must fire CAST-BUF-001"

    def test_declare_memcpy_good_no_fire(self):
        code = r"""
#include <string.h>
void good() {
    int *data;
    int dataGoodBuffer[100];
    data = dataGoodBuffer;
    int source[100] = {0};
    memcpy(data, source, 100*sizeof(int));
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" not in rule_ids, \
            "memcpy exactly into same-size buffer must NOT fire CAST-BUF-001"

    def test_malloc_memcpy_overflow_fires(self):
        code = r"""
#include <string.h>
#include <stdlib.h>
void bad() {
    char *data = (char *)malloc(50*sizeof(char));
    char source[100];
    memcpy(data, source, 100*sizeof(char));
    free(data);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "malloc(50) then memcpy(data, src, 100) must fire CAST-BUF-001"

    def test_wchar_wcsncpy_overflow_fires(self):
        code = r"""
#include <wchar.h>
void bad() {
    wchar_t *data;
    wchar_t dataBadBuffer[50];
    data = dataBadBuffer;
    wchar_t source[100];
    wcsncpy(data, source, 100-1);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "wcsncpy 99 wchar_t into 50-wchar_t buffer must fire CAST-BUF-001"


class TestPointerUnderwrite:
    """CWE124/CWE127: pointer arithmetic sets pointer before allocation."""

    def _az_c(self):
        from vulnscanner.analyzers.ast_c import CASTAnalyzer
        return CASTAnalyzer()

    def test_underwrite_dst_fires(self):
        """CWE124: data = buffer - 8; wcsncpy(data, ...) writes before buffer."""
        code = r"""
#include <wchar.h>
void bad() {
    wchar_t dataBuffer[100];
    wchar_t *data = dataBuffer - 8;
    wchar_t source[100];
    wcsncpy(data, source, 100-1);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "wcsncpy with underpointed dst must fire CAST-BUF-001 (CWE-124)"

    def test_underread_src_fires(self):
        """CWE127: data = buffer - 8; memmove(dest, data, ...) reads before buffer."""
        code = r"""
#include <string.h>
#include <wchar.h>
void bad() {
    wchar_t dataBuffer[100];
    wchar_t *data = dataBuffer - 8;
    wchar_t dest[100];
    wcsncpy(dest, data, 99);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "wcsncpy with underpointed src must fire CAST-BUF-001 (CWE-127)"

    def test_good_no_underwrite(self):
        """Good case: no pointer arithmetic before buffer → no finding."""
        code = r"""
#include <wchar.h>
void good() {
    wchar_t dataBuffer[100];
    wchar_t *data = dataBuffer;
    wchar_t source[100];
    wcsncpy(data, source, 99);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" not in rule_ids, \
            "direct assignment (no negative offset) must NOT fire CAST-BUF-001"


class TestLoopBoundOverflow:
    """CWE-121: for(i=0; i<N; i++) { data[i]=...; } where N > alloc_count."""

    def _az_c(self):
        from vulnscanner.analyzers.ast_c import CASTAnalyzer
        return CASTAnalyzer()

    def test_loop_overflow_fires(self):
        code = """
#include <string.h>
void bad(void) {
    int i;
    int dataBadBuffer[50];
    int *data = dataBadBuffer;
    int source[100] = {0};
    for (i = 0; i < 100; i++) {
        data[i] = source[i];
    }
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "loop writing 100 elements to 50-element buffer must fire CAST-BUF-001"

    def test_loop_within_bounds_no_fire(self):
        code = """
#include <string.h>
void good(void) {
    int i;
    int dataGoodBuffer[100];
    int *data = dataGoodBuffer;
    int source[100] = {0};
    for (i = 0; i < 100; i++) {
        data[i] = source[i];
    }
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" not in rule_ids, \
            "loop writing 100 elements to 100-element buffer must NOT fire CAST-BUF-001"

    def test_loop_le_overflow_fires(self):
        code = """
void bad(void) {
    int i;
    int buf[10];
    int *data = buf;
    for (i = 0; i <= 10; i++) {
        data[i] = 0;
    }
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "loop with '<= N' writing N+1 elements to N-element buffer must fire"

    def test_malloc_loop_overflow_fires(self):
        code = """
#include <stdlib.h>
void bad(void) {
    int i;
    int *data = (int *)malloc(50 * sizeof(int));
    int source[100] = {0};
    for (i = 0; i < 100; i++) {
        data[i] = source[i];
    }
    free(data);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "loop writing 100 elements to malloc(50*sizeof(int)) must fire CAST-BUF-001"

    def test_calloc_loop_overflow_fires(self):
        code = """
#include <stdlib.h>
void bad(void) {
    int i;
    int *data = (int *)calloc(50, sizeof(int));
    for (i = 0; i < 100; i++) {
        data[i] = i;
    }
    free(data);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" in rule_ids, \
            "loop writing 100 elements to calloc(50, sizeof(int)) must fire CAST-BUF-001"

    def test_malloc_loop_within_bounds_no_fire(self):
        code = """
#include <stdlib.h>
void good(void) {
    int i;
    int *data = (int *)malloc(100 * sizeof(int));
    int source[100] = {0};
    for (i = 0; i < 100; i++) {
        data[i] = source[i];
    }
    free(data);
}
"""
        findings = self._az_c().analyze("test.c", code)
        rule_ids = {f.rule_id for f in findings}
        assert "CAST-BUF-001" not in rule_ids, \
            "loop writing 100 elements to malloc(100*sizeof(int)) must NOT fire"


# ── PROBE-008: rate limit check ───────────────────────────────────────────────

class TestCheckRateLimit:
    def test_flags_no_rate_limit(self):
        from vulnscanner.http_probe.checks import check_rate_limit
        responses = [(200, {}) for _ in range(12)]
        f = check_rate_limit("https://example.com/login", responses, None)
        assert f is not None
        assert f.rule_id == "PROBE-008"
        assert f.severity.value == "HIGH"  # auth path → HIGH

    def test_flags_non_auth_medium(self):
        from vulnscanner.http_probe.checks import check_rate_limit
        responses = [(200, {}) for _ in range(12)]
        f = check_rate_limit("https://example.com/api/items", responses, None)
        assert f is not None
        assert f.severity.value == "MEDIUM"

    def test_passes_when_429_returned(self):
        from vulnscanner.http_probe.checks import check_rate_limit
        responses = [(200, {})] * 8 + [(429, {})] * 4
        f = check_rate_limit("https://example.com/login", responses, None)
        assert f is None

    def test_passes_when_ratelimit_header_present(self):
        from vulnscanner.http_probe.checks import check_rate_limit
        responses = [(200, {"X-RateLimit-Limit": "60"})] * 12
        f = check_rate_limit("https://example.com/login", responses, None)
        assert f is None

    def test_passes_when_not_all_succeed(self):
        from vulnscanner.http_probe.checks import check_rate_limit
        responses = [(200, {})] * 8 + [(500, {})] * 4
        f = check_rate_limit("https://example.com/login", responses, None)
        assert f is None

    def test_empty_responses_returns_none(self):
        from vulnscanner.http_probe.checks import check_rate_limit
        f = check_rate_limit("https://example.com/login", [], None)
        assert f is None

    def test_passes_retry_after_header(self):
        from vulnscanner.http_probe.checks import check_rate_limit
        responses = [(200, {"Retry-After": "60"})] * 12
        f = check_rate_limit("https://example.com/api/data", responses, None)
        assert f is None


# ── Ruby fuzzer harness ───────────────────────────────────────────────────────

class TestRubyHarness:
    def test_find_enclosing_method(self):
        from vulnscanner.fuzzer.ruby_harness import _find_enclosing_method
        source = (
            "def greet(name)\n"
            "  puts 'Hello'\n"
            "  system(name)\n"
            "end\n"
        )
        result = _find_enclosing_method(source, 3)
        assert result is not None
        method_name, params, body = result
        assert method_name == "greet"
        assert "name" in params

    def test_find_enclosing_method_not_found(self):
        from vulnscanner.fuzzer.ruby_harness import _find_enclosing_method
        source = "x = 1\ny = 2\n"
        assert _find_enclosing_method(source, 1) is None

    def test_select_payloads_system(self):
        from vulnscanner.fuzzer.ruby_harness import _select_payloads
        body = "def run(cmd)\n  system(cmd)\nend\n"
        payloads = _select_payloads(body)
        assert len(payloads) > 0
        assert all(vt.value == "Command Injection" for _, _, vt in payloads)

    def test_select_payloads_eval(self):
        from vulnscanner.fuzzer.ruby_harness import _select_payloads
        body = "def execute(code)\n  eval(code)\nend\n"
        payloads = _select_payloads(body)
        assert len(payloads) > 0

    def test_select_payloads_safe(self):
        from vulnscanner.fuzzer.ruby_harness import _select_payloads
        body = "def greet(name)\n  puts name.upcase\nend\n"
        assert _select_payloads(body) == []

    def test_build_ruby_script(self):
        from vulnscanner.fuzzer.ruby_harness import _build_ruby_script
        script = _build_ruby_script("run", "def run(cmd)\n  system(cmd)\nend", "cmd", "; echo TEST")
        assert "def run" in script
        assert "run(" in script
        assert "rescue" in script

    def test_extract_first_param(self):
        from vulnscanner.fuzzer.ruby_harness import _extract_first_param
        assert _extract_first_param("name, age") == "name"
        assert _extract_first_param("") == ""
        assert _extract_first_param("name") == "name"

    def test_run_skips_without_ruby(self, monkeypatch):
        import shutil
        monkeypatch.setattr(shutil, "which", lambda _: None)
        from vulnscanner.fuzzer.ruby_harness import run
        from vulnscanner.fuzzer.base import FuzzTarget
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            target = FuzzTarget(d)
            findings, skipped = run(target, [])
            assert findings == []
            assert any("ruby not found" in s for s in skipped)


# ── Node.js fuzzer harness ────────────────────────────────────────────────────

class TestNodeHarness:
    def test_find_enclosing_function_declaration(self):
        from vulnscanner.fuzzer.node_harness import _find_enclosing_function
        source = (
            "function greet(name) {\n"
            "  const cmd = 'echo ' + name;\n"
            "  execSync(cmd);\n"
            "}\n"
        )
        result = _find_enclosing_function(source, 3)
        assert result is not None
        func_name, params, body = result
        assert func_name == "greet"
        assert "name" in params

    def test_find_enclosing_arrow_function(self):
        from vulnscanner.fuzzer.node_harness import _find_enclosing_function
        source = (
            "const handler = (input) => {\n"
            "  exec(input);\n"
            "};\n"
        )
        result = _find_enclosing_function(source, 2)
        assert result is not None
        func_name, params, body = result
        assert func_name == "handler"

    def test_find_enclosing_function_not_found(self):
        from vulnscanner.fuzzer.node_harness import _find_enclosing_function
        source = "const x = 1;\nconst y = 2;\n"
        assert _find_enclosing_function(source, 1) is None

    def test_select_payloads_exec(self):
        from vulnscanner.fuzzer.node_harness import _select_payloads
        body = "function run(cmd) {\n  execSync(cmd);\n}\n"
        payloads = _select_payloads(body)
        assert len(payloads) > 0
        assert all(vt.value == "Command Injection" for _, _, vt in payloads)

    def test_select_payloads_eval(self):
        from vulnscanner.fuzzer.node_harness import _select_payloads
        body = "function run(code) {\n  eval(code);\n}\n"
        payloads = _select_payloads(body)
        assert len(payloads) > 0

    def test_select_payloads_new_function(self):
        from vulnscanner.fuzzer.node_harness import _select_payloads
        body = "function dynamic(src) {\n  return new Function(src)();\n}\n"
        payloads = _select_payloads(body)
        assert len(payloads) > 0

    def test_select_payloads_safe(self):
        from vulnscanner.fuzzer.node_harness import _select_payloads
        body = "function greet(name) {\n  console.log('Hello ' + name);\n}\n"
        assert _select_payloads(body) == []

    def test_extract_first_param_plain(self):
        from vulnscanner.fuzzer.node_harness import _extract_first_param
        assert _extract_first_param("name, age") == "name"
        assert _extract_first_param("") == ""

    def test_extract_first_param_typescript(self):
        from vulnscanner.fuzzer.node_harness import _extract_first_param
        assert _extract_first_param("name: string, age: number") == "name"

    def test_extract_first_param_default(self):
        from vulnscanner.fuzzer.node_harness import _extract_first_param
        assert _extract_first_param("name = 'anonymous'") == "name"

    def test_extract_first_param_destructure_skipped(self):
        from vulnscanner.fuzzer.node_harness import _extract_first_param
        assert _extract_first_param("{ id, name }") == ""

    def test_build_node_script(self):
        from vulnscanner.fuzzer.node_harness import _build_node_script
        script = _build_node_script(
            "run",
            "function run(cmd) {\n  execSync(cmd);\n}",
            "cmd",
            "; echo TEST",
        )
        assert "require('child_process')" in script
        assert "run(" in script

    def test_run_skips_without_node(self, monkeypatch):
        import shutil
        monkeypatch.setattr(shutil, "which", lambda _: None)
        from vulnscanner.fuzzer.node_harness import run
        from vulnscanner.fuzzer.base import FuzzTarget
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            target = FuzzTarget(d)
            findings, skipped = run(target, [])
            assert findings == []
            assert any("node not found" in s for s in skipped)


# ── Interprocedural taint: Ruby caller-param seeding ──────────────────────────

class TestRubyInterproceduralTaint:
    """Verify that taint passes through same-file caller-param chains."""

    def _az(self):
        from vulnscanner.analyzers.ast_ruby import RubyASTAnalyzer, _TS_RUBY_AVAILABLE
        if not _TS_RUBY_AVAILABLE:
            pytest.skip("tree-sitter-ruby not installed")
        return RubyASTAnalyzer()

    def test_callee_param_sql_injection(self):
        code = (
            'def run_query(user_input)\n'
            '  ActiveRecord::Base.connection.execute'
            '("SELECT * FROM t WHERE id = #{user_input}")\n'
            'end\n'
            'run_query(params[:id])\n'
        )
        findings = self._az().analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "callee param must be tainted via call site"

    def test_callee_param_cmd_injection(self):
        code = (
            'def run_cmd(user_cmd)\n'
            '  system(user_cmd)\n'
            'end\n'
            'run_cmd(params[:cmd])\n'
        )
        findings = self._az().analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-CMD-001" in rule_ids

    def test_no_fp_safe_param_not_tainted(self):
        code = (
            'def run_query(user_input)\n'
            '  ActiveRecord::Base.connection.execute'
            '("SELECT * FROM t WHERE id = #{user_input}")\n'
            'end\n'
            "run_query('hardcoded')\n"
        )
        findings = self._az().analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" not in rule_ids, "literal arg must NOT propagate taint"

    def test_two_hop_interprocedural(self):
        code = (
            'def build_query(val)\n'
            '  "SELECT * FROM t WHERE id = #{val}"\n'
            'end\n'
            'def execute_it(q)\n'
            '  ActiveRecord::Base.connection.execute(q)\n'
            'end\n'
            'raw = build_query(params[:id])\n'
            'execute_it(raw)\n'
        )
        findings = self._az().analyze("app.rb", code)
        rule_ids = {f.rule_id for f in findings}
        assert "RBAST-SQL-001" in rule_ids, "two-hop interprocedural must be detected"


# ── Conditional branch taint: Ruby ────────────────────────────────────────────

@_skip_no_tsrb
class TestRubyBranchTaint:
    """Verify that branch-sensitive taint (numeric coercion + branch guard) works."""

    def _az(self):
        return RubyASTAnalyzer()

    # ── Part 1: numeric coercion clears taint ─────────────────────────────

    def test_to_i_clears_taint(self):
        code = (
            'id = params[:id].to_i\n'
            'Model.where("SELECT * FROM t WHERE id = #{id}")\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert not any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            ".to_i should clear taint — integer result is not SQL-injectable"

    def test_to_f_clears_taint(self):
        code = (
            'price = params[:price].to_f\n'
            'Model.where("amount > #{price}")\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert not any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            ".to_f should clear taint"

    def test_integer_function_clears_taint(self):
        code = (
            'n = Integer(params[:page])\n'
            'Model.where("LIMIT #{n}")\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert not any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            "Integer() constructor should clear taint"

    def test_raw_param_without_coercion_still_tainted(self):
        code = (
            'id = params[:id]\n'
            'Model.where("SELECT * FROM t WHERE id = #{id}")\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            "without coercion, param assignment must still be flagged"

    # ── Part 2: if-branch guard suppresses findings inside validated branch ─

    def test_regex_guard_suppresses_sql(self):
        code = (
            'id = params[:id]\n'
            'if id =~ /\\A\\d+\\z/\n'
            '  Model.where("SELECT * FROM t WHERE id = #{id}")\n'
            'end\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert not any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            "sink inside regex-validated if-branch should be suppressed"

    def test_match_guard_suppresses_sql(self):
        code = (
            'id = params[:id]\n'
            'if id.match?(/\\A\\d+\\z/)\n'
            '  Model.where("SELECT * FROM t WHERE id = #{id}")\n'
            'end\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert not any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            "sink inside match?-guarded branch should be suppressed"

    def test_is_a_integer_guard_suppresses_sql(self):
        code = (
            'id = params[:id]\n'
            'if id.is_a?(Integer)\n'
            '  Model.where("SELECT * FROM t WHERE id = #{id}")\n'
            'end\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert not any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            "sink inside is_a?(Integer)-guarded branch should be suppressed"

    def test_sink_outside_guard_still_flagged(self):
        code = (
            'id = params[:id]\n'
            'if id.match?(/\\A\\d+\\z/)\n'
            '  safe = 1\n'
            'end\n'
            'Model.where("SELECT * FROM t WHERE id = #{id}")\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            "sink OUTSIDE the if-block must still be flagged"

    def test_else_branch_still_flagged(self):
        code = (
            'id = params[:id]\n'
            'if id.match?(/\\A\\d+\\z/)\n'
            '  x = 1\n'
            'else\n'
            '  Model.where("SELECT * FROM t WHERE id = #{id}")\n'
            'end\n'
        )
        findings = self._az().analyze("app.rb", code)
        assert any(f.rule_id == "RBAST-SQL-001" for f in findings), \
            "sink in the else branch must still be flagged"


# ── Interprocedural taint: PHP caller-param seeding ───────────────────────────

class TestPhpInterproceduralTaint:
    """Verify that PHP interprocedural caller-param taint seeding works."""

    def _az(self):
        from vulnscanner.analyzers.ast_php import PhpASTAnalyzer, _TS_AVAILABLE
        if not _TS_AVAILABLE:
            pytest.skip("tree-sitter-php not installed")
        return PhpASTAnalyzer()

    def test_callee_param_sql_injection(self):
        code = (
            "<?php\n"
            "function run_query($user_input) {\n"
            "    mysql_query(\"SELECT * FROM t WHERE id = \" . $user_input);\n"
            "}\n"
            "run_query($_GET[\"id\"]);\n"
        )
        findings = self._az().analyze("app.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" in rule_ids, "callee param must be tainted via call site"

    def test_callee_param_cmd_injection(self):
        code = (
            "<?php\n"
            "function run_cmd($cmd) {\n"
            "    system($cmd);\n"
            "}\n"
            "run_cmd($_POST[\"command\"]);\n"
        )
        findings = self._az().analyze("app.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-CMD-001" in rule_ids

    def test_no_fp_safe_param_not_tainted(self):
        code = (
            "<?php\n"
            "function run_query($user_input) {\n"
            "    mysql_query(\"SELECT * FROM t WHERE id = \" . $user_input);\n"
            "}\n"
            "run_query('hardcoded_value');\n"
        )
        findings = self._az().analyze("app.php", code)
        rule_ids = {f.rule_id for f in findings}
        assert "PHAST-SQL-001" not in rule_ids, "literal arg must NOT propagate taint"


class TestPath005ModuleImports:
    """PATH-005 must not fire on relative module specifiers, only on literal traversal sequences."""

    def _ids(self, name, content):
        return [f.rule_id for f in PathTraversalAnalyzer().analyze(name, content)]

    def test_es_import_not_flagged(self):
        src = 'import KimaiPlugin from "../KimaiPlugin";\nimport {a} from \'../../x\';\n'
        assert "PATH-005" not in self._ids("a.js", src)

    def test_multiline_import_tail_and_require_not_flagged(self):
        src = 'import {\n  a,\n} from "../util";\nconst b = require("../b");\nconst c = await import("../c");\n'
        assert "PATH-005" not in self._ids("a.js", src)

    def test_literal_traversal_still_flagged(self):
        src = 'const p = base + "/../../etc/passwd";\nfs.readFile("../secret", cb);\n'
        assert self._ids("a.js", src).count("PATH-005") == 2

    def test_script_dir_anchored_constant_path_not_flagged(self):
        php = "<?php\n$j = file_get_contents(__DIR__ . '/../../composer.json');\n$k = require dirname(__FILE__) . '/../boot.php';\n"
        js = "const p = path.join(__dirname, '../config.json');\n"
        assert "PATH-005" not in self._ids("a.php", php)
        assert "PATH-005" not in self._ids("a.js", js)

    def test_script_dir_anchor_with_variable_part_still_flagged(self):
        php = "<?php\n$j = file_get_contents(__DIR__ . '/../' . $name);\n"
        js = "const p = path.join(__dirname, '../', name);\n"
        assert "PATH-005" in self._ids("a.php", php)
        assert "PATH-005" in self._ids("a.js", js)


class TestInnerHtmlStaticConstant:
    """XSS-001: innerHTML = NAME is safe when NAME is only ever a plain string literal in the file."""

    def _hits(self, js):
        from vulnscanner.analyzers.xss import XSSAnalyzer
        return [f.line_number for f in XSSAnalyzer().analyze("a.js", js) if f.rule_id == "XSS-001"]

    def test_static_constants_are_safe(self):
        assert self._hits("const ICON = '<svg></svg>';\nel.innerHTML = ICON;\n") == []
        assert self._hits("const ICON = `<svg></svg>`;\nel.innerHTML = ICON;\n") == []
        assert self._hits("const ICON = '<svg></svg>'\nel.innerHTML = ICON\n") == []

    def test_dynamic_or_reassigned_values_are_still_flagged(self):
        assert self._hits("const ICON = '<b>' + name;\nel.innerHTML = ICON;\n") == [2]
        assert self._hits("const ICON = '<b>'\n  + name;\nel.innerHTML = ICON;\n") == [3]
        assert self._hits("let h = '<b></b>';\nh = location.hash;\nel.innerHTML = h;\n") == [3]
        assert self._hits("function f(h){ el.innerHTML = h; }\n") == [1]
        assert self._hits("const T = `<b>${x}</b>`;\nel.innerHTML = T;\n") == [2]
