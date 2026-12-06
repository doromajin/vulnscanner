"""FP guards from the 2026-12-03 unseen-OSS scan: Criteria API queries, nonce CSRF tokens, *_only auth."""
from vulnscanner.analyzers.ast_java import JavaASTAnalyzer
from vulnscanner.analyzers.csrf import CSRFAnalyzer
from vulnscanner.analyzers.missing_auth import MissingAuthAnalyzer


def _jpa(body: str, params: str = "HttpServletRequest request") -> list:
    src = (
        "import javax.servlet.http.*; import javax.persistence.*; import javax.persistence.criteria.*;\n"
        "public class D {\n"
        f"  public Object find(EntityManager em, {params}) {{\n"
        f"{body}\n"
        "  }\n}\n"
    )
    return [f for f in JavaASTAnalyzer().analyze("D.java", src) if f.rule_id == "JAST-SQL-002"]


def test_jpa_string_query_with_request_input_is_flagged():
    body = '    String q = "from User u where u.name=\'" + request.getParameter("n") + "\'";\n    return em.createQuery(q).getResultList();'
    assert _jpa(body)


def test_criteria_query_object_is_not_flagged():
    body = (
        '    String n = request.getParameter("n");\n'
        "    CriteriaBuilder cb = em.getCriteriaBuilder();\n"
        "    CriteriaQuery<User> query = cb.createQuery(User.class);\n"
        "    Root<User> root = query.from(User.class);\n"
        '    query.where(cb.equal(root.get("name"), n));\n'
        "    return em.createQuery(query).getResultList();"
    )
    assert not _jpa(body)


def test_same_name_as_string_in_this_method_is_still_flagged():
    src = (
        "import javax.servlet.http.*; import javax.persistence.*; import javax.persistence.criteria.*;\n"
        "public class D {\n"
        "  Object a(EntityManager em, CriteriaBuilder cb) {\n"
        "    CriteriaQuery<User> query = cb.createQuery(User.class);\n"
        "    return em.createQuery(query).getResultList();\n"
        "  }\n"
        "  Object b(EntityManager em, HttpServletRequest request) {\n"
        '    String query = "from User u where u.name=\'" + request.getParameter("n") + "\'";\n'
        "    return em.createQuery(query).getResultList();\n"
        "  }\n}\n"
    )
    hits = [f for f in JavaASTAnalyzer().analyze("D.java", src) if f.rule_id == "JAST-SQL-002"]
    assert [f.line_number for f in hits] == [9]


_FORM = '<form method="post">\n  {tok}\n  <input name="x">\n</form>\n'


def test_form_without_any_token_is_flagged():
    assert [f for f in CSRFAnalyzer().analyze("t.html", _FORM.format(tok=""), "") if f.rule_id == "CSRF-002"]


def test_form_with_nonce_field_is_not_flagged():
    assert not [f for f in CSRFAnalyzer().analyze("t.html", _FORM.format(tok="{{ form.nonce() }}"), "")
                if f.rule_id == "CSRF-002"]


def _auth(dec: str) -> list:
    src = f'@bp.route("/x", methods=["POST"])\n{dec}def update():\n    return "ok"\n'
    return [f for f in MissingAuthAnalyzer().analyze("v.py", src, "") if f.rule_id == "AUTH-001"]


def test_state_changing_route_without_auth_is_flagged():
    assert _auth("")


def test_authed_only_decorator_counts_as_auth():
    assert not _auth("@authed_only\n")
    assert not _auth("@admins_only\n")


def test_session_token_check_hook_is_recognised_only_when_it_compares_a_token():
    from vulnscanner.analyzers.csrf import _SESSION_TOKEN_CHECK_RE as r
    assert r.search('if session["nonce"] != request.form.get("nonce"):')
    assert r.search('if session["nonce"] != request.headers.get("CSRF-Token"):')
    assert not r.search('if session["user"] != request.form.get("u"):')


def test_flask_principal_permission_require_decorator_is_auth():
    from vulnscanner.analyzers.missing_auth import MissingAuthAnalyzer
    src = (
        "@api.route('/profiles/<id>', methods=['DELETE'])\n"
        "@Permissions.SETTINGS.require(403)\n"
        "def profiles_delete(id):\n"
        "    return delete(id)\n"
    )
    assert [f for f in MissingAuthAnalyzer().analyze("api.py", src) if f.rule_id == "AUTH-001"] == []


def test_unprotected_state_changing_route_is_still_reported():
    from vulnscanner.analyzers.missing_auth import MissingAuthAnalyzer
    src = (
        "@api.route('/profiles/<id>', methods=['DELETE'])\n"
        "def profiles_delete(id):\n"
        "    return delete(id)\n"
    )
    assert [f for f in MissingAuthAnalyzer().analyze("api.py", src) if f.rule_id == "AUTH-001"]
