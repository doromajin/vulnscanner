"""Rust parameter-source tier (pub fn String/&str/Path params) and bare Request accessors."""
import pytest

from vulnscanner.analyzers.ast_rust import RustASTAnalyzer, _TS_RUST_AVAILABLE

pytestmark = pytest.mark.skipif(not _TS_RUST_AVAILABLE, reason="tree-sitter-rust not installed")


def _scan(src: str, path: str = "src/lib.rs"):
    return RustASTAnalyzer().analyze(path, src)


def _rules(src: str, path: str = "src/lib.rs"):
    return {f.rule_id for f in _scan(src, path)}


# ── TP ────────────────────────────────────────────────────────────────────────

def test_pub_fn_str_param_to_shell_chain():
    src = '''
use std::process::Command;
pub fn run(tpl: &str, name: &str) -> std::io::Result<()> {
    let command = format!("{tpl} {name}");
    Command::new("sh").arg("-c").arg(command).output()?;
    Ok(())
}
'''
    fs = [f for f in _scan(src) if f.rule_id == "RAST-CMD-001"]
    assert fs and fs[0].severity.name == "MEDIUM"
    assert fs[0].confidence < 1.0
    assert "parameter source" in fs[0].description


def test_pub_async_fn_url_param_to_http_client():
    src = '''
pub struct F { client: reqwest::Client }
impl F {
    pub async fn fetch(&self, raw_url: &str) -> Result<String, reqwest::Error> {
        let r = self.client.get(raw_url).send().await?;
        r.text().await
    }
}
'''
    fs = [f for f in _scan(src) if f.rule_id == "RAST-SSRF-001"]
    assert fs and fs[0].severity.name == "MEDIUM"


def test_pub_fn_param_to_fs_write():
    src = '''
use std::fs;
pub fn save(name: &str, data: &[u8]) -> std::io::Result<()> {
    fs::write(name, data)
}
'''
    assert "RAST-PATH-001" in _rules(src)


def test_pub_fn_param_sql_string_building():
    src = '''
pub fn find(conn: &Db, user: &str) {
    let q = format!("SELECT id FROM users WHERE name = '{}'", user);
    conn.run(&q);
}
'''
    fs = [f for f in _scan(src) if f.rule_id == "RAST-SQL-002"]
    assert fs and fs[0].severity.name == "MEDIUM"


def test_private_helper_reports_at_sink_in_helper():
    src = '''
use std::process::Command;
pub fn entry(cmdline: String) {
    helper(&cmdline);
}
fn helper(c: &str) {
    Command::new("sh").arg("-c").arg(c).status().unwrap();
}
'''
    fs = [f for f in _scan(src) if f.rule_id == "RAST-CMD-001"]
    assert len(fs) == 1
    assert fs[0].line_number == 7


def test_bare_request_accessor_is_source():
    src = '''
pub fn handle(app: &App, req: &Request) -> Response {
    let user = req.query_get("u").unwrap_or("");
    let q = format!("SELECT id FROM users WHERE name = '{}'", user);
    app.db.run(&q)
}
'''
    assert "RAST-SQL-002" in _rules(src)


# ── FP ────────────────────────────────────────────────────────────────────────

def test_private_fn_not_a_source():
    src = '''
use std::process::Command;
fn run(name: &str) {
    Command::new("sh").arg("-c").arg(name).status().unwrap();
}
'''
    assert "RAST-CMD-001" not in _rules(src)


def test_numeric_param_not_a_source():
    src = '''
use std::fs;
pub fn trim(path: u32) { let _ = fs::remove_file(format!("/tmp/{}", path)); }
'''
    assert not _rules(src)


def test_validated_param_skipped():
    src = '''
use std::process::Command;
pub fn run(name: &str) {
    if !name.chars().all(|c| c.is_ascii_alphanumeric()) { return; }
    Command::new("sh").arg("-c").arg(name).status().unwrap();
}
'''
    assert "RAST-CMD-001" not in _rules(src)


def test_policy_checked_fetch_skipped():
    src = '''
pub async fn fetch_checked(&self, raw_url: &str) -> Result<String, E> {
    let url = self.policy.validate(raw_url)?;
    self.client.get(url).send().await
}
'''
    assert "RAST-SSRF-001" not in _rules(src)


def test_non_shell_command_arg_not_reported_for_param():
    src = '''
use std::process::Command;
pub fn run(&self, name: &str) {
    Command::new(&self.program).args(&self.args).arg(name).output().unwrap();
}
'''
    assert "RAST-CMD-001" not in _rules(src)


def test_param_file_read_not_reported():
    src = '''
use std::fs;
pub fn load(path: &str) -> String { fs::read_to_string(path).unwrap() }
'''
    assert not _rules(src)


def test_test_code_skipped():
    src = '''
#[cfg(test)]
mod tests {
    use std::fs;
    pub fn t(name: &str) { fs::write(name, b"x").unwrap(); }
}
'''
    assert not _rules(src)


def test_request_method_not_a_source():
    src = '''
pub fn handle(req: &Request) {
    let m = req.method();
    std::fs::remove_file(m).ok();
}
'''
    assert "RAST-PATH-001" not in _rules(src)


def test_local_canonicalize_helper_not_fs():
    src = '''
pub fn handle(req: &Request) -> bool {
    let raw = req.query_get("p").unwrap_or("/");
    let c = canonicalize(raw);
    c.starts_with("/admin")
}
'''
    assert "RAST-PATH-001" not in _rules(src)


# ── FN guard: strong sources keep their full severity ─────────────────────────

def test_web_extractor_keeps_critical():
    src = '''
use std::process::Command;
async fn h(Query(q): Query<Args>) {
    Command::new("sh").arg("-c").arg(q.cmd).output().unwrap();
}
'''
    fs = [f for f in _scan(src) if f.rule_id == "RAST-CMD-001"]
    assert fs and fs[0].severity.name == "CRITICAL"


# ── Cross-file seeding ────────────────────────────────────────────────────────

_API = '''
async fn post_process(Json(request): Json<Req>) {
    runner.run_vulnerable(&request.artifact_name).unwrap();
}
'''
_LIB = '''
use std::process::Command;
impl Runner {
    pub fn run_vulnerable(&self, artifact_name: &str) -> std::io::Result<()> {
        Command::new("sh").arg("-c").arg(artifact_name).output()?;
        Ok(())
    }
    pub fn run_listed(&self, artifact_name: &str) -> std::io::Result<()> {
        Command::new(&self.prog).arg(artifact_name).output()?;
        Ok(())
    }
}
'''


@pytest.fixture
def cross_file():
    from vulnscanner.analyzers import ast_python, ast_rust
    contents = {"api/main.rs": _API, "lib/lib.rs": _LIB}
    ast_python.set_cross_file_context(contents)
    ast_rust._rust_cf_cache["key"] = None
    yield contents
    ast_python.set_cross_file_context({})
    ast_rust._rust_cf_cache["key"] = None


def test_cross_file_tainted_arg_seeds_pub_callee(cross_file):
    fs = [f for f in _scan(_LIB, "lib/lib.rs") if f.rule_id == "RAST-CMD-001"]
    assert [f.severity.name for f in fs] == ["CRITICAL"]
    assert fs[0].line_number == 5


def test_cross_file_not_seeded_without_caller():
    from vulnscanner.analyzers import ast_python, ast_rust
    ast_python.set_cross_file_context({"lib/lib.rs": _LIB})
    ast_rust._rust_cf_cache["key"] = None
    try:
        fs = [f for f in _scan(_LIB, "lib/lib.rs") if f.severity.name == "CRITICAL"]
        assert not fs
    finally:
        ast_python.set_cross_file_context({})
        ast_rust._rust_cf_cache["key"] = None


def test_cross_file_non_shell_arg_not_critical(cross_file):
    # run_listed is never called with tainted data and does not use a shell
    fs = [f for f in _scan(_LIB, "lib/lib.rs") if f.line_number == 9]
    assert not fs
