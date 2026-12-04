from vulnscanner.analyzers.command_injection import CommandInjectionAnalyzer
from vulnscanner.analyzers.file_context import is_vendor_file


def _cmd004(src: str, path: str = "A.java"):
    return [f for f in CommandInjectionAnalyzer().analyze(path, src) if f.rule_id == "CMD-004"]


def test_java_interface_eval_declaration_is_not_reported():
    src = ("public interface Ctx {\n"
           "    public Result eval(Integer patientId, String token) throws LogicException;\n"
           "    Map<String, Result> eval(Cohort who, List<Criteria> c);\n"
           "}\n")
    assert _cmd004(src) == []


def test_java_eval_call_with_variable_is_still_reported():
    src = "class A { Object f(String s) { return eval(s); } }\n"
    assert len(_cmd004(src)) == 1


def test_java_eval_assignment_call_is_still_reported():
    src = "class A { void f(String s) { Object o = eval(s); } }\n"
    assert len(_cmd004(src)) == 1


def test_composer_lib_dir_is_vendor():
    assert is_vendor_file("lib/phpmailer/phpmailer/src/PHPMailer.php")
    assert is_vendor_file("lib/simplepie/simplepie/compat/dom-polyfill.php")


def test_app_php_under_lib_is_not_vendor():
    assert not is_vendor_file("lib/helpers.php")
    assert not is_vendor_file("app/lib/Service/Mailer.php")
