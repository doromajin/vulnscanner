"""Taint-free Go sinks (gosec G107 / G201 / G202 / G204 equivalents)."""
from vulnscanner.analyzers.ast_go import GoASTAnalyzer

_HEAD = ('package main\nimport ("database/sql"; "fmt"; "net/http"; "os/exec")\n'
         'var db *sql.DB\n')


def _rules(code):
    return sorted((f.rule_id, f.line_number) for f in GoASTAnalyzer().analyze("app/x.go", _HEAD + code)
                  if f.rule_id.endswith("-002"))


# ── TP ───────────────────────────────────────────────────────────────────────
def test_tp_shell_dash_c_with_variable_script():
    assert _rules('func f(s string) {\n    exec.Command("sh", "-c", s).Run()\n}\n') == [("GOAST-CMD-002", 5)]


def test_tp_shell_dash_c_context_variant():
    code = 'func f(ctx Ctx, s string) {\n    exec.CommandContext(ctx, "bash", "-c", "ls " + s).Run()\n}\n'
    assert _rules(code) == [("GOAST-CMD-002", 5)]


def test_tp_sql_sprintf_built_query_through_variable():
    code = 'func f(n string) {\n    q := fmt.Sprintf("SELECT * FROM t WHERE n=\'%s\'", n)\n    db.Exec(q)\n}\n'
    assert _rules(code) == [("GOAST-SQL-002", 6)]


def test_tp_sql_concatenated_query_with_context_method_on_tx():
    code = 'func f(tx *sql.Tx, n string) {\n    tx.QueryContext(ctx, "DELETE FROM t WHERE n=" + n)\n}\n'
    assert _rules(code) == [("GOAST-SQL-002", 5)]


def test_tp_http_get_non_constant_url():
    assert _rules('func f(u string) {\n    http.Get(u)\n}\n') == [("GOAST-SSRF-002", 5)]


def test_tp_http_new_request_with_variable_host():
    code = 'func f(h string) {\n    http.NewRequest("GET", "http://" + h + "/x", nil)\n}\n'
    assert _rules(code) == [("GOAST-SSRF-002", 5)]


# ── FP ───────────────────────────────────────────────────────────────────────
def test_fp_literal_shell_script_and_non_shell_program():
    code = ('func f(s string) {\n    exec.Command("sh", "-c", "ls -l").Run()\n'
            '    exec.Command("git", "log", s).Run()\n}\n')
    assert _rules(code) == []


def test_fp_parameterised_and_literal_queries():
    code = ('func f(n string) {\n    db.Query("SELECT * FROM t WHERE n=?", n)\n'
            '    db.Exec("DELETE FROM t")\n}\n')
    assert _rules(code) == []


def test_fp_non_sql_concat_and_non_db_receiver():
    code = 'func f(n string) {\n    c.Query("name=" + n)\n    db.Exec("hello " + n)\n}\n'
    assert _rules(code) == []


def test_fp_fixed_host_url_and_constant_url():
    code = ('const base = "http://svc.internal/x"\nfunc f(id string) {\n    http.Get(base)\n'
            '    http.Get("http://svc.internal/item/" + id)\n'
            '    http.Get(fmt.Sprintf("https://api.example.test/v1/%s", id))\n}\n')
    assert _rules(code) == []


# ── FN guard: same-named variable in another function stays scoped ────────────
def test_fn_guard_built_query_is_scoped_per_function():
    code = ('func a(n string) {\n    q := fmt.Sprintf("SELECT %s", n)\n    _ = q\n}\n'
            'func b() {\n    q := "SELECT 1"\n    db.Exec(q)\n}\n')
    assert _rules(code) == []


def test_fp_dynamic_statement_with_bind_arguments():
    code = ('func f(tx *sql.Tx, cols string, args []any) {\n'
            '    tx.ExecContext(ctx, "UPDATE t SET "+cols+" WHERE id = ?", args...)\n}\n')
    assert _rules(code) == []


def test_fp_literal_only_local_script_is_not_reported():
    assert _rules('func f() {\n    cmd := "ls"\n    exec.Command("sh", "-c", cmd).Run()\n}\n') == []


def test_tp_local_named_like_external_input_is_reported_even_when_literal_assigned():
    code = 'func f() {\n    userInput := "ls"\n    exec.Command("sh", "-c", userInput).Run()\n}\n'
    assert _rules(code) == [("GOAST-CMD-002", 6)]


def test_taint_confirmed_finding_suppresses_the_structural_duplicate():
    code = ('func f(w http.ResponseWriter, r *http.Request) {\n    s := r.FormValue("c")\n'
            '    exec.Command("sh", "-c", s).Run()\n}\n')
    found = {f.rule_id for f in GoASTAnalyzer().analyze("app/x.go", _HEAD + code)}
    assert "GOAST-CMD-001" in found and "GOAST-CMD-002" not in found
