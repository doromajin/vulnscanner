"""Defensive Java code (validators, sanitizers, guards) must not be reported as a sink, while the
vulnerable look-alikes still are.  TP / FP / FN style groups with generic synthetic snippets."""
from vulnscanner.analyzers.ast_java import (
    JavaASTAnalyzer, build_java_cross_file_context, set_java_cross_file_context)

_H = ("import javax.servlet.http.*;\nimport java.io.*;\nimport java.net.*;\nimport java.util.regex.*;\n"
      "import org.slf4j.*;\nimport org.springframework.web.bind.annotation.*;\npublic class A {\n"
      "  private static final Logger logger = LoggerFactory.getLogger(A.class);\n"
      "  private static final Pattern OK = Pattern.compile(\"[a-z0-9]+\");\n")


def _rules_multi(files: dict, target: str) -> "list[tuple[str, int]]":
    set_java_cross_file_context(build_java_cross_file_context(files))
    try:
        return [(f.rule_id, f.line_number) for f in JavaASTAnalyzer().analyze(target, files[target])]
    finally:
        set_java_cross_file_context(None)


def _one(body: str) -> "list[tuple[str, int]]":
    src = _H + body + "}\n"
    return _rules_multi({"A.java": src}, "A.java")


def _ids(res) -> set:
    return {r for r, _ in res}


# ── 1. validator internals (cross-file seeding of a checker's parameters) ─────

_CHECKER = (
    "public class Checker {\n"
    "  private static final org.slf4j.Logger logger = org.slf4j.LoggerFactory.getLogger(Checker.class);\n"
    "  public static boolean isInternalHost(String url) {\n"
    "    String host = hostOf(url);\n"
    "    logger.error(\"blocked host: \" + url);\n"
    "    return host.startsWith(\"10.\");\n"
    "  }\n"
    "  private static String hostOf(String url) {\n"
    "    try { java.net.URI u = new java.net.URI(url); return u.getHost(); } catch (Exception e) { return \"\"; }\n"
    "  }\n"
    "  public static String relay(String url) throws Exception {\n"
    "    java.net.URL u = new java.net.URL(url);\n"
    "    return u.getHost();\n"
    "  }\n"
    "}\n")

_CTRL = (
    "import javax.servlet.http.*;\nimport org.springframework.web.bind.annotation.*;\n"
    "public class Ctrl {\n"
    "  @GetMapping(\"/a\")\n"
    "  public String a(String url) throws Exception {\n"
    "    if (Checker.isInternalHost(url)) { return \"no\"; }\n"
    "    return \"ok\";\n"
    "  }\n"
    "  @GetMapping(\"/b\")\n"
    "  public String b(String url) throws Exception {\n"
    "    return Checker.relay(url);\n"
    "  }\n"
    "}\n")


def test_validator_internals_not_reported_but_relay_is():
    res = _rules_multi({"Checker.java": _CHECKER, "Ctrl.java": _CTRL}, "Checker.java")
    lines = {ln for _, ln in res}
    # logger / URI inside isInternalHost + its helper hostOf: no report
    assert 5 not in lines and 9 not in lines
    # relay() is a plain pass-through that opens a URL from a request value: still reported (TP)
    assert ("JAST-SSRF-001", 12) in res


def test_validator_param_logging_not_log_injection_but_handler_is():
    body = ("  @GetMapping(\"/h\")\n  public String h(String name) {\n"
            "    logger.info(\"hello \" + name);\n    return \"\";\n  }\n")
    assert "JAST-LOG-001" in _ids(_one(body))
    files = {
        "V.java": ("import org.slf4j.*;\npublic class V {\n"
                   "  private static final Logger logger = LoggerFactory.getLogger(V.class);\n"
                   "  public static boolean isBad(String s) {\n"
                   "    logger.error(\"rejected: \" + s);\n    return s.isEmpty();\n  }\n}\n"),
        "C.java": ("import org.springframework.web.bind.annotation.*;\npublic class C {\n"
                   "  @GetMapping(\"/c\")\n  public String c(String q) {\n"
                   "    if (V.isBad(q)) { return \"x\"; }\n    return \"y\";\n  }\n}\n"),
    }
    assert "JAST-LOG-001" not in _ids(_rules_multi(files, "V.java"))


def test_handler_named_check_with_mapping_is_still_a_handler():
    body = ("  @GetMapping(\"/chk\")\n  public boolean checkIt(String name) {\n"
            "    logger.info(\"hello \" + name);\n    return true;\n  }\n")
    assert "JAST-LOG-001" in _ids(_one(body))


# ── 2. validate-and-return helper: its result is clean ─────────────────────────

_SAN = (
    "public class San {\n"
    "  private static final java.util.regex.Pattern P = java.util.regex.Pattern.compile(\"[a-z0-9]+\");\n"
    "  public static String pick(String input) {\n"
    "    if (!P.matcher(input).matches()) { return null; }\n"
    "    return input;\n"
    "  }\n"
    "  public static String passthrough(String input) {\n"
    "    return input.trim();\n"
    "  }\n"
    "}\n")


def _ctrl(call: str) -> str:
    return ("import java.io.*;\nimport org.springframework.web.bind.annotation.*;\n"
            "public class K {\n  @GetMapping(\"/k\")\n"
            "  public String k(String p) throws Exception {\n"
            f"    String v = San.{call}(p);\n"
            "    if (v == null) { return \"bad\"; }\n"
            "    String[] cmd = new String[]{\"sh\", \"-c\", \"ls \" + v};\n"
            "    ProcessBuilder b = new ProcessBuilder(cmd);\n"
            "    b.start();\n    return \"\";\n  }\n}\n")


def test_validate_and_return_result_is_clean():
    res = _rules_multi({"San.java": _SAN, "K.java": _ctrl("pick")}, "K.java")
    assert "JAST-CMD-002" not in _ids(res)


def test_plain_passthrough_result_stays_tainted():
    res = _rules_multi({"San.java": _SAN, "K.java": _ctrl("passthrough")}, "K.java")
    assert "JAST-CMD-002" in _ids(res)


def test_same_name_with_unvalidated_overload_is_not_trusted():
    other = ("public class Other {\n  public static String pick(String s) { return s.trim(); }\n}\n")
    res = _rules_multi({"San.java": _SAN, "Other.java": other, "K.java": _ctrl("pick")}, "K.java")
    assert "JAST-CMD-002" in _ids(res)


# ── 3. a globally tainted name rebuilt from untainted values is clean in that method ──

def test_reused_array_name_with_untainted_parts_is_clean():
    body = ("  @GetMapping(\"/p\")\n  public String p(String q) throws Exception {\n"
            "    String[] cmd = new String[]{\"sh\", \"-c\", \"ls \" + q};\n"
            "    new ProcessBuilder(cmd).start();\n    return \"\";\n  }\n"
            "  @GetMapping(\"/s\")\n  public String s() throws Exception {\n"
            "    String fixed = \"/tmp\";\n"
            "    String[] cmd = new String[]{\"sh\", \"-c\", \"ls \" + fixed};\n"
            "    new ProcessBuilder(cmd).start();\n    return \"\";\n  }\n")
    res = _one(body)
    cmd_lines = sorted(ln for r, ln in res if r == "JAST-CMD-002")
    assert len(cmd_lines) == 1  # only the vulnerable handler


def test_null_initialised_variable_assigned_from_request_stays_tainted():
    body = ("  @GetMapping(\"/n\")\n  public String n(HttpServletRequest req) {\n"
            "    String nick = null;\n"
            "    if (req.getParameter(\"a\") != null) {\n"
            "      nick = req.getParameter(\"a\");\n"
            "    }\n"
            "    logger.info(\"nick \" + nick);\n    return \"\";\n  }\n")
    assert "JAST-LOG-001" in _ids(_one(body))
