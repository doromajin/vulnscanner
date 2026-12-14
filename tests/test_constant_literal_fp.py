"""FP types found on unseen OSS (shopizer / wiki / netbox): constant SQL text, key constants,
non-Intent setData(), Django test settings. Each has a TP counterpart so the fix stays narrow."""
from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
from vulnscanner.analyzers.file_context import is_test_path
from vulnscanner.analyzers.hardcoded_secrets import HardcodedSecretsAnalyzer
from vulnscanner.analyzers.sql_injection import SQLInjectionAnalyzer


def _sql001(path, src):
    return [f for f in SQLInjectionAnalyzer().analyze(path, src) if f.rule_id == "SQL-001"]


def _sec001(path, src):
    return [f for f in HardcodedSecretsAnalyzer().analyze(path, src) if f.rule_id == "SEC-001"]


# ---- SQL-001: literal-only concatenation -------------------------------------------------------
def test_split_literal_query_annotation_is_not_sql_injection():
    src = ('public interface R extends JpaRepository<P, Long> {\n'
           '\t@Query("select p from P p " + "left join fetch p.d pd "\n'
           '\t\t\t+ "where p.id = ?1")\n    P find(Long id);\n}\n')
    assert _sql001("R.java", src) == []


def test_plus_inside_sql_text_is_not_concatenation():
    assert _sql001("db.ts", "await db.execute('SELECT 1 + 1;')\n") == []


def test_variable_concatenation_is_still_sql_injection():
    assert len(_sql001("a.js", "db.query('select * from t where a=' + id)\n")) == 1


def test_variable_on_continuation_line_is_still_sql_injection():
    src = 'jdbc.query("select * from t where a=" +\n    userId)\n'
    assert len(_sql001("A.java", src)) == 1



# ---- SEC-001: constant whose value is its own name ---------------------------------------------
def test_key_constant_named_like_its_value_is_not_a_secret():
    src = 'public static final String EMAIL_ADMIN_PASSWORD = "EMAIL_ADMIN_PASSWORD";\n'
    assert _sec001("EmailConstants.java", src) == []


def test_real_password_constant_is_still_a_secret():
    src = 'public static final String ADMIN_PASSWORD = "Zq8d7f3a91bc";\n'
    assert len(_sec001("Config.java", src)) == 1


# ---- JAST-ANDROID-001: setData on a non-Intent --------------------------------------------------
_DTO = ("package a;\nimport java.util.List;\npublic class S {\n"
        "  void f(javax.servlet.http.HttpServletRequest request, Dto list) {\n"
        "    String q = request.getParameter(\"q\");\n    list.setData(q);\n  }\n}\n")


def _android(src):
    return [f for f in JavaASTAnalyzer().analyze("S.java", src) if f.rule_id == "JAST-ANDROID-001"]


def test_dto_set_data_is_not_intent_injection():
    assert _android(_DTO) == []


def test_intent_set_data_with_android_import_is_reported():
    src = _DTO.replace("import java.util.List;", "import android.content.Intent;").replace("Dto list", "Intent list")
    assert len(_android(src)) == 1


# ---- file_context: Django test settings ---------------------------------------------------------
def test_test_settings_files_are_test_paths():
    for p in ("netbox/netbox/configuration_testing.py", "app/settings_test.py", "app/settings/test.py"):
        assert is_test_path(p), p


def test_regular_settings_are_not_test_paths():
    for p in ("netbox/netbox/configuration.py", "app/settings.py", "app/settings/base.py"):
        assert not is_test_path(p), p
