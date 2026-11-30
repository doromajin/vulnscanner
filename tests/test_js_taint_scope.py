"""JS taint is per function scope (closures / module scope stay visible)."""
from vulnscanner.analyzers.ast_js import JSASTAnalyzer


def _lines(src, rule_prefix=None):
    fs = JSASTAnalyzer().analyze("a.js", src)
    return {f.line_number for f in fs}


def test_tp_same_function_still_flagged():
    src = "const cp = require('child_process');\nfunction a(req, res) {\n  const cmd = req.query.c;\n  cp.exec(cmd);\n}\n"
    assert 4 in _lines(src)


def test_tp_module_level_taint_visible_in_function():
    src = ("const cp = require('child_process');\nconst cmd = process.argv[2] + require('url').parse(x).query;\n")
    src = ("const cp = require('child_process');\nlet cmd;\n"
           "function a(req, res) {\n  cmd = req.query.c;\n}\n"
           "function b() {\n  cp.exec(cmd);\n}\n")
    assert 7 in _lines(src)


def test_tp_arrow_handler_sees_enclosing_taint():
    src = ("const cp = require('child_process');\napp.get('/x', (req, res) => {\n"
           "  const cmd = req.query.c;\n  [1].forEach(() => {\n    cp.exec(cmd);\n  });\n});\n")
    assert 5 in _lines(src)


def test_fp_sibling_function_literal_not_flagged():
    src = ("const cp = require('child_process');\nfunction a(req, res) {\n  const cmd = req.query.c;\n  cp.exec(cmd);\n}\n"
           "function b() {\n  const cmd = 'ls';\n  cp.exec(cmd);\n}\n")
    assert 8 not in _lines(src)


def test_fp_shadowing_in_inner_function_not_flagged():
    src = ("const cp = require('child_process');\nfunction a(req, res) {\n  const cmd = req.query.c;\n"
           "  function inner() {\n    const cmd = 'ls';\n    cp.exec(cmd);\n  }\n}\n")
    assert 6 not in _lines(src)


def test_fp_promise_callback_param_does_not_leak():
    src = ("const cp = require('child_process');\nfunction a(req) {\n  Promise.resolve(req.query.c).then(data => {\n    cp.exec(data);\n  });\n}\n"
           "function b(data) {\n  cp.exec('ls');\n}\n")
    assert 8 not in _lines(src)


def test_fn_closure_assignment_reaches_outer_variable():
    src = ("const cp = require('child_process');\nfunction a(req, res) {\n  let cmd = 'ls';\n"
           "  [1].forEach(() => { cmd = req.query.c; });\n  cp.exec(cmd);\n}\n")
    assert 5 in _lines(src)


def test_large_file_is_fast():
    import time
    body = "".join(f"function f{i}(req, res) {{\n  const v = req.query.a{i};\n  const w = 'x' + v;\n  res.send(w);\n}}\n" for i in range(200))
    t = time.time()
    JSASTAnalyzer().analyze("a.js", body)
    assert time.time() - t < 10
