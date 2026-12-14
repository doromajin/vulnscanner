"""CRITICAL false-positive types found on unseen OSS (YOURLS, huginn). Each has a TP counterpart."""
import json

from vulnscanner.analyzers.command_injection import CommandInjectionAnalyzer
from vulnscanner.analyzers.dependencies import DependencyAnalyzer
from vulnscanner.analyzers.hardcoded_secrets import HardcodedSecretsAnalyzer
from vulnscanner.analyzers.ssti import SSTIAnalyzer


def _ids(analyzer, path, src):
    return [(f.rule_id, f.severity.value) for f in analyzer.analyze(path, src)]


# ---- PHP-ENV-001: composer.lock platform is a minimum requirement, not the runtime ---------------
def test_composer_lock_platform_is_low():
    lock = json.dumps({"platform": {"php": "8.1.0"}, "packages": []})
    assert _ids(DependencyAnalyzer(), "composer.lock", lock) == [("PHP-ENV-001", "LOW")]


def test_php_version_file_stays_critical():
    assert _ids(DependencyAnalyzer(), ".php-version", "8.1.0\n") == [("PHP-ENV-001", "CRITICAL")]


# ---- SEC-009: PEM placeholder vs real key body ---------------------------------------------------
_PLACEHOLDER = '        "private_key": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\\n",\n'
_REAL = ('{"private_key": "-----BEGIN PRIVATE KEY-----\\n'
         'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\\n-----END PRIVATE KEY-----\\n"}\n')


def test_placeholder_private_key_is_not_reported():
    ids = [r for r, _ in _ids(HardcodedSecretsAnalyzer(), "agent.rb", _PLACEHOLDER)]
    assert "SEC-009" not in ids


def test_real_private_key_is_still_reported():
    ids = [r for r, _ in _ids(HardcodedSecretsAnalyzer(), "creds.json", _REAL)]
    assert "SEC-009" in ids


# ---- SSTI-005: ERB template read from a project file ---------------------------------------------
def _ssti005(src):
    return [f for f in SSTIAnalyzer().analyze("lib/tasks/sync.rb", src) if f.rule_id == "SSTI-005"]


def test_erb_of_file_read_variable_is_not_reported():
    src = "local_config = File.read('config/database.yml')\ndb = YAML::load(ERB.new(local_config).result)\n"
    assert _ssti005(src) == []


def test_erb_of_inline_file_read_is_not_reported():
    assert _ssti005("t = ERB.new(File.read(path)).result\n") == []


def test_erb_of_request_template_is_still_reported():
    assert len(_ssti005("t = ERB.new(params[:template]).result\n")) == 1


def test_erb_of_request_body_read_is_still_reported():
    assert len(_ssti005("t = ERB.new(request.body.read).result\n")) == 1


def test_erb_variable_with_mixed_assignments_is_still_reported():
    src = "tpl = File.read('a.erb')\ntpl = params[:t]\nt = ERB.new(tpl).result\n"
    assert len(_ssti005(src)) == 1


# ---- CMD-004 (Ruby): self re-exec --------------------------------------------------------------
def _cmd004(src):
    return [f for f in CommandInjectionAnalyzer().analyze("lib/master.rb", src) if f.rule_id == "CMD-004"]


def test_ruby_self_reexec_is_not_reported():
    assert _cmd004("exec(*([$0] + ARGV)) if @watchdog_restart\n") == []


def test_ruby_exec_of_request_data_is_still_reported():
    assert len(_cmd004("exec(params[:cmd])\n")) == 1


def test_erb_of_capistrano_remote_config_is_not_reported():
    src = 'remote_config = capture("cat #{current_path}/config/database.yml")\ndb = YAML::load(ERB.new(remote_config).result)\n'
    assert _ssti005(src) == []
