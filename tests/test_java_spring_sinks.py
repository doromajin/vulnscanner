"""Spring response-body XSS through ResponseEntity, redirects and further Java sink gaps.  TP / FP / FN per item."""
from vulnscanner.analyzers.ast_java import JavaASTAnalyzer

_H = ("import org.springframework.web.bind.annotation.*;\nimport org.springframework.http.*;\n"
      "import org.springframework.web.util.HtmlUtils;\nimport java.util.*;\n")


def _rules(body: str, cls: str = "@RestController") -> list:
    src = f"{_H}{cls}\npublic class C {{\n{body}\n}}\n"
    return [f.rule_id for f in JavaASTAnalyzer().analyze("A.java", src)]


def _re(stmts: str, params: str = "@RequestParam String name", mname: str = "h") -> str:
    return (f"  @GetMapping(\"/x\")\n  public ResponseEntity<String> {mname}({params}) {{\n    "
            + stmts.replace(";;", ";\n    ") + "\n  }")


# ── 1. ResponseEntity body XSS ───────────────────────────────────────────────
def test_response_entity_xss_tp():
    assert "JAST-XSS-REST" in _rules(_re('String p = String.format("<b>%s</b>", name);;return new ResponseEntity<>(p, HttpStatus.OK);'))
    assert "JAST-XSS-REST" in _rules(_re('return ResponseEntity.ok("<b>" + name + "</b>");'))
    assert "JAST-XSS-REST" in _rules(_re('return ResponseEntity.status(HttpStatus.OK).body("<i>" + name);'))
    assert "JAST-XSS-REST" in _rules(_re(
        'StringBuilder sb = new StringBuilder();;sb.append(String.format("<i>%s</i>", name));;'
        'return new ResponseEntity<>(sb.toString(), HttpStatus.OK);'))
    assert "JAST-XSS-REST" in _rules(_re(
        'StringBuilder sb = new StringBuilder();;for (Map.Entry<String, String> e : q.entrySet()) {;;'
        'sb.append(String.format("<div>%s</div>", e.getValue()));;};;return new ResponseEntity<>(sb.toString(), HttpStatus.OK);',
        params="@RequestParam Map<String, String> q"))
    # composed mapping annotation on a non-annotated class
    assert "JAST-XSS-REST" in _rules(
        '  @MyRequestMapping("/x")\n  public ResponseEntity<String> h(@RequestParam String name) {\n'
        '    return ResponseEntity.ok("<b>" + name);\n  }', cls="")


def test_response_entity_xss_fp():
    assert "JAST-XSS-REST" not in _rules(_re('String p = String.format("<b>%s</b>", HtmlUtils.htmlEscape(name));;return new ResponseEntity<>(p, HttpStatus.OK);'))
    assert "JAST-XSS-REST" not in _rules(_re('return ResponseEntity.ok("fixed");'))
    assert "JAST-XSS-REST" not in _rules(_re('return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body("x" + name);'))
    assert "JAST-XSS-REST" not in _rules(_re('return new ResponseEntity<>(HttpStatus.BAD_REQUEST);'))
    # not a String body
    assert "JAST-XSS-REST" not in _rules(
        '  @GetMapping("/x")\n  public ResponseEntity<Map<String, String>> h(@RequestParam String name) {\n'
        '    return ResponseEntity.ok(Map.of("a", name));\n  }')


def test_response_entity_xss_no_cross_method_taint_leak():
    """A variable name tainted in another handler must not taint a sanitized same-named local."""
    a = _re(mname="h1", stmts='String payload = String.format("<i>%s</i>", name);;return new ResponseEntity<>(payload, HttpStatus.OK);')
    b = _re(mname="h2", stmts='String payload = String.format("<i>%s</i>", HtmlUtils.htmlEscape(name));;return new ResponseEntity<>(payload, HttpStatus.OK);')
    assert _rules(a + "\n" + b).count("JAST-XSS-REST") == 1
