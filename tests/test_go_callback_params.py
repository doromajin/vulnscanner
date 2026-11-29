"""String parameters of functions registered in callback tables are request data."""
from vulnscanner.analyzers.ast_go import GoASTAnalyzer

_HEAD = ('package main\nimport ("os"; "os/exec"; "net/http"; "github.com/gin-gonic/gin")\n'
         'type Sink struct { Handler func(string) string; Wrapper func(any, string) string; Check func(string) bool }\n')


def _rules(code, rule=None):
    return sorted((f.rule_id, f.line_number) for f in GoASTAnalyzer().analyze("app/x.go", _HEAD + code)
                  if f.rule_id.endswith("-001") and (rule is None or f.rule_id == rule))


# TP
def test_tp_named_function_registered_as_handler():
    code = ('func run(in string) string {\n    exec.Command("sh", "-c", in).Run()\n    return ""\n}\n'
            'var s = Sink{Handler: run}\n')
    assert _rules(code) == [("GOAST-CMD-001", 5)]


def test_tp_method_value_registered_as_handler():
    code = ('type T struct{}\nfunc (t T) run(mode int, in string) string {\n    os.ReadFile(in)\n    return ""\n}\n'
            'var s = Sink{Handler: T{}.run}\n')
    assert _rules(code) == [("GOAST-PATH-001", 6)]


def test_tp_func_literal_in_callback_table():
    code = ('var s = Sink{Wrapper: func(o any, payload string) string {\n    os.Open(payload)\n    return ""\n}}\n')
    assert _rules(code) == [("GOAST-PATH-001", 5)]


def test_tp_gin_context_file_and_redirect_sinks():
    code = ('func h(c *gin.Context) {\n    p := c.Query("p")\n    c.File(p)\n    c.Redirect(302, p)\n}\n')
    assert _rules(code) == [("GOAST-PATH-001", 6), ("GOAST-REDIR-001", 7)]


# FP
def test_fp_callback_table_entry_with_literal_only_sink():
    code = ('func run(in string) string {\n    exec.Command("sh", "-c", "ls").Run()\n    os.ReadFile("/etc/x")\n    return in\n}\n'
            'var s = Sink{Handler: run}\n')
    assert _rules(code) == []


def test_fp_key_that_is_not_a_callback_slot():
    code = ('func run(in string) bool {\n    os.ReadFile(in)\n    return true\n}\n'
            'var s = Sink{Check: run}\n')
    assert _rules(code) == []


def test_fp_gin_file_with_literal_path():
    assert _rules('func h(c *gin.Context) {\n    c.File("static/index.html")\n}\n') == []


# FN guard: an unregistered function with the same parameter name stays clean
def test_fn_guard_unregistered_function_is_not_seeded():
    code = ('func other(in string) {\n    os.ReadFile(in)\n}\n'
            'func run(in string) string {\n    return in\n}\nvar s = Sink{Handler: run}\n')
    assert _rules(code) == []
