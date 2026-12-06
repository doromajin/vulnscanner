from vulnscanner.analyzers.ast_java import JavaASTAnalyzer


def _scan(src: str):
    return JavaASTAnalyzer().analyze("Svc.java", src)


def test_unqualified_inherited_update_is_not_jdbc_sink():
    src = """
public class CategoryServiceImpl extends SalesManagerEntityServiceImpl<Long, Category> {
    public void add(HttpServletRequest request, Category category) {
        String name = request.getParameter("n");
        category.setName(name);
        update(category);
    }
}
"""
    assert [f for f in _scan(src) if f.rule_id == "JAST-SQL-001"] == []


def test_jdbc_template_update_with_tainted_sql_is_still_reported():
    src = """
public class Dao {
    private JdbcTemplate jdbcTemplate;
    public void run(HttpServletRequest request) {
        String sql = "delete from t where id=" + request.getParameter("id");
        jdbcTemplate.update(sql);
    }
}
"""
    assert [f for f in _scan(src) if f.rule_id == "JAST-SQL-001"]


def test_class_extending_jdbc_template_unqualified_update_is_reported():
    src = """
public class MyDao extends JdbcTemplate {
    public void run(HttpServletRequest request) {
        String sql = "delete from t where id=" + request.getParameter("id");
        update(sql);
    }
}
"""
    assert [f for f in _scan(src) if f.rule_id == "JAST-SQL-001"]


def test_polymorphic_method_name_does_not_snowball_across_classes():
    from vulnscanner.analyzers.ast_java import build_java_cross_file_context
    files = {
        "FM.java": "public class FM { public void addImage(String p) { new java.io.File(p); } }",
        "S0.java": "public class S0 { FM fm; public void create(String p) { fm.addImage(p); } }",
        "Caller.java": "public class Caller { Object svc; public void run(String x) { svc.create(x); } }",
    }
    for i in range(1, 12):  # many unrelated classes also define create()
        files[f"S{i}.java"] = f"public class S{i} {{ public void create(String p) {{ }} }}"
    ctx = build_java_cross_file_context(files)
    assert ("S0", "create") in ctx.sink_registry
    assert ("Caller", "run") not in ctx.sink_registry


def test_unique_method_name_still_propagates():
    from vulnscanner.analyzers.ast_java import build_java_cross_file_context
    files = {
        "FM.java": "public class FM { public void addImage(String p) { new java.io.File(p); } }",
        "S0.java": "public class S0 { FM fm; public void create(String p) { fm.addImage(p); } }",
        "Caller.java": "public class Caller { Object svc; public void run(String x) { svc.create(x); } }",
    }
    ctx = build_java_cross_file_context(files)
    assert ("Caller", "run") in ctx.sink_registry


def test_json_parameter_method_is_not_a_jsonp_sink():
    src = """
public class Dao {
    public void run(HttpServletRequest request, Query q) {
        String id = request.getParameter("id");
        q.addJsonParameter(id);
    }
}
"""
    assert [f for f in _scan(src) if f.rule_id == "JAST-JSONP-001"] == []


def test_jsonp_callback_name_is_still_a_sink():
    src = """
public class Ctl {
    public Object run(HttpServletRequest request) {
        String cb = request.getParameter("callback");
        return new MappingJacksonValue(x).setJsonpFunction(cb);
    }
}
"""
    assert [f for f in _scan(src) if f.rule_id == "JAST-JSONP-001"]
