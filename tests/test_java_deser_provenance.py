"""Java deserialization severity depends on where the bytes can come from: CRITICAL when the file shows
request/network/stream-parameter input, a needs_review MEDIUM when it only reads back data the
application stored itself.  TP / FP / FN style groups with generic synthetic snippets."""
from vulnscanner.analyzers.ast_java import (
    JavaASTAnalyzer, build_java_cross_file_context, set_java_cross_file_context)
from vulnscanner.analyzers.deserialization import DeserializationAnalyzer
from vulnscanner.models import Severity

_STORE_READBACK = (
    "import java.io.*;\nimport java.util.Map;\n"
    "public class IndexReader {\n"
    "  Map<String, String> load(Row row) throws Exception {\n"
    "    var raw = row.getBinaryValue(\"annotations\");\n"
    "    try (var bais = new ByteArrayInputStream(raw.bytes);\n"
    "         var ois = new ObjectInputStream(bais)) {\n"
    "      return (Map<String, String>) ois.readObject();\n"
    "    }\n  }\n}\n")

_FROM_REQUEST = (
    "import java.io.*;\nimport javax.servlet.http.HttpServletRequest;\n"
    "public class Endpoint {\n"
    "  Object read(HttpServletRequest req) throws Exception {\n"
    "    var ois = new ObjectInputStream(req.getInputStream());\n"
    "    return ois.readObject();\n  }\n}\n")

_FROM_PARAMETER = (
    "import java.io.*;\npublic class Codec {\n"
    "  public Object decode(byte[] data) throws Exception {\n"
    "    var ois = new ObjectInputStream(new ByteArrayInputStream(data));\n"
    "    return ois.readObject();\n  }\n}\n")


def _ast(src: str) -> "dict[str, Severity]":
    set_java_cross_file_context(build_java_cross_file_context({"A.java": src}))
    try:
        return {f.rule_id: f.severity for f in JavaASTAnalyzer().analyze("A.java", src)
                if f.rule_id == "JAST-DESER-001"}
    finally:
        set_java_cross_file_context(None)


def _regex(src: str) -> "list[Severity]":
    return [f.severity for f in DeserializationAnalyzer().analyze("src/main/java/A.java", src)
            if f.rule_id == "DESER-005"]


def test_store_readback_is_needs_review_medium_in_ast_rule():
    assert _ast(_STORE_READBACK).get("JAST-DESER-001") == Severity.MEDIUM


def test_store_readback_is_needs_review_medium_in_regex_rule():
    sev = _regex(_STORE_READBACK)
    assert sev and all(s == Severity.MEDIUM for s in sev)


def test_request_input_stays_critical():
    assert _ast(_FROM_REQUEST).get("JAST-DESER-001") == Severity.CRITICAL
    assert _regex(_FROM_REQUEST) and all(s == Severity.CRITICAL for s in _regex(_FROM_REQUEST))


def test_byte_array_parameter_stays_critical():
    """FN guard: a helper whose bytes come from the caller must not be downgraded."""
    assert _ast(_FROM_PARAMETER).get("JAST-DESER-001") == Severity.CRITICAL
    assert _regex(_FROM_PARAMETER) and all(s == Severity.CRITICAL for s in _regex(_FROM_PARAMETER))
