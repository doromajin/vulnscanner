"""AST-SEC-001 / AST-SSTI-003 false positives found on mealie, with TP counterparts."""
import pytest

from vulnscanner.analyzers.ast_python import PythonASTAnalyzer
from vulnscanner.analyzers.file_context import is_fixture_path, is_test_path


def _ids(src, path="app/settings.py"):
    return [f.rule_id for f in PythonASTAnalyzer().analyze(path, src)]


@pytest.mark.parametrize("line", [
    'REVERSE_PROXY_AUTH_SECRET_HEADER: str = "X-App-Reverse-Proxy-Secret"',
    'OIDC_ID_TOKEN_COOKIE_NAME = "app.oidc_id_token"',
    'token_type: str = "bearer"',
    'secrets_dir = "/run/secrets"',
    'PASSWORD_RESET_URL = "reset-link-page"',
])
def test_names_that_locate_a_credential_are_not_secrets(line):
    assert "AST-SEC-001" not in _ids(line + "\n")


@pytest.mark.parametrize("line", [
    'POSTGRES_PASSWORD: str = "hunter2hunter2"',
    'API_SECRET = "Zq8d7f3a91bcXk"',
    'auth_token = "Zq8d7f3a91bcXk"',
])
def test_credential_defaults_are_still_reported(line):
    assert "AST-SEC-001" in _ids(line + "\n")


def test_template_from_project_file_is_not_ssti():
    src = "from jinja2 import Template\ndef f(template):\n    return Template(template.read_text(autoescape=True))\n"
    assert "AST-SSTI-003" not in _ids(src)


def test_template_from_request_is_still_ssti():
    src = ("from flask import request\nfrom jinja2 import Template\n"
           "def f():\n    return Template(request.args['t'])\n")
    assert "AST-SSTI-003" in _ids(src)


def test_template_read_from_tainted_file_is_still_ssti():
    src = ("from flask import request\nfrom jinja2 import Template\nfrom pathlib import Path\n"
           "def f():\n    return Template(Path(request.args['p']).read_text())\n")
    assert "AST-SSTI-003" in _ids(src)


def test_semgrep_rule_tests_are_fixtures():
    assert is_fixture_path(".semgrep/xss.py") or is_test_path(".semgrep/xss.py")
