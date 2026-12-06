from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
from vulnscanner.analyzers.ast_python import PythonASTAnalyzer


def _java(src: str):
    return [f.rule_id for f in JavaASTAnalyzer().analyze("Eval.java", src)]


def _py(src: str):
    return [f.rule_id for f in PythonASTAnalyzer().analyze("run.py", src)]


def test_script_engine_with_parameter_text_is_reported():
    src = """
import javax.script.ScriptEngine;
public class Eval {
    private static ScriptEngine engine;
    public static Object run(String script) throws Exception {
        return engine.eval(script);
    }
}
"""
    assert "JAST-SCRIPT-002" in _java(src)


def test_script_engine_with_literal_text_is_not_reported():
    src = """
import javax.script.ScriptEngine;
public class Eval {
    private static ScriptEngine engine;
    public static Object run() throws Exception {
        return engine.eval("1 + " + "2");
    }
}
"""
    assert "JAST-SCRIPT-002" not in _java(src)


def test_from_subprocess_import_popen_shell_true_is_reported():
    src = """
from subprocess import Popen
def go(args):
    Popen("tool {}".format(args), shell=True)
"""
    assert "AST-CMD-002" in _py(src)


def test_aliased_subprocess_import_shell_true_is_reported():
    src = """
from subprocess import run as sh
def go(args):
    sh("tool " + args, shell=True)
"""
    assert "AST-CMD-002" in _py(src)


def test_unrelated_popen_name_is_not_a_subprocess_call():
    src = """
from mylib import Popen
def go(args):
    Popen("tool {}".format(args), shell=True)
"""
    assert "AST-CMD-002" not in _py(src)
