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


# ── 2. Open redirect through a 3xx status + Location header ──────────────────
def _redir(stmts: str, params: str = "@RequestParam String to") -> list:
    return _rules(f"  @GetMapping(\"/r\")\n  public ResponseEntity<?> r({params}) {{\n    "
                  + stmts.replace(";;", ";\n    ") + "\n  }")


def test_3xx_location_open_redirect_tp():
    assert "JAST-REDIRECT-002" in _redir('HttpHeaders h = new HttpHeaders();;h.add("Location", to);;return new ResponseEntity<>(h, HttpStatus.FOUND);')
    assert "JAST-REDIRECT-002" in _redir('return ResponseEntity.status(HttpStatus.SEE_OTHER).header(HttpHeaders.LOCATION, to).build();')
    assert "JAST-REDIRECT-002" in _redir('HttpHeaders h = new HttpHeaders();;h.setLocation(URI.create(to));;return new ResponseEntity<>(h, HttpStatus.MOVED_PERMANENTLY);')
    assert "JAST-REDIRECT-002" in _redir('MultiValueMap<String, String> h = new HttpHeaders();;h.put("Location", new ArrayList<>());;'
                                         'h.get("Location").add(to);;return new ResponseEntity<>(h, HttpStatus.FOUND);')
    assert "JAST-REDIRECT-002" in _redir('HttpHeaders h = new HttpHeaders();;h.add("Location", base + to);;return new ResponseEntity<>(h, HttpStatus.FOUND);',
                                         params="@RequestParam String to, @RequestParam String base")


def test_3xx_location_open_redirect_fp():
    # fixed destination / indirect reference / fixed host prefix / no 3xx status / allow-list guard
    assert "JAST-REDIRECT-002" not in _redir('HttpHeaders h = new HttpHeaders();;h.add("Location", "/home");;return new ResponseEntity<>(h, HttpStatus.FOUND);')
    assert "JAST-REDIRECT-002" not in _redir('Map<String, String> m = new HashMap<>();;HttpHeaders h = new HttpHeaders();;h.add("Location", m.get(to));;return new ResponseEntity<>(h, HttpStatus.FOUND);')
    assert "JAST-REDIRECT-002" not in _redir('HttpHeaders h = new HttpHeaders();;h.add("Location", "https://app.example.org/" + to);;return new ResponseEntity<>(h, HttpStatus.FOUND);')
    assert "JAST-REDIRECT-002" not in _redir('HttpHeaders h = new HttpHeaders();;h.add("Location", "/app/" + to);;return new ResponseEntity<>(h, HttpStatus.FOUND);')
    assert "JAST-REDIRECT-002" not in _redir('HttpHeaders h = new HttpHeaders();;h.add("Location", to);;return new ResponseEntity<>(h, HttpStatus.OK);')
    assert "JAST-REDIRECT-002" not in _redir('HttpHeaders h = new HttpHeaders();;h.add("X-Next", to);;return new ResponseEntity<>(h, HttpStatus.FOUND);')


def test_ssrf003_not_for_own_request_url():
    from vulnscanner.analyzers.ssrf import SSRFAnalyzer
    ok = "class A { void f(RequestEntity<String> requestEntity) throws Exception {\n  URL u = new URL(requestEntity.getUrl().toString());\n} }\n"
    bad = "class A { void f(String s) throws Exception {\n  URL u = new URL(s);\n} }\n"
    assert not [f for f in SSRFAnalyzer().analyze("A.java", ok) if f.rule_id == "SSRF-003"]
    assert [f for f in SSRFAnalyzer().analyze("A.java", bad) if f.rule_id == "SSRF-003"]


def test_3xx_location_fixed_prefix_builder_and_servlet_form():
    assert "JAST-REDIRECT-002" not in _redir(
        'StringBuilder u = new StringBuilder("/app/?v=1");;u.append("&t=").append(to);;HttpHeaders h = new HttpHeaders();;'
        'h.add(HttpHeaders.LOCATION, u.toString());;return new ResponseEntity<>(h, HttpStatus.FOUND);')
    src = ("import javax.servlet.http.*;\npublic class S {\n  void a(HttpServletRequest request, HttpServletResponse response) {\n"
           "    String url = request.getParameter(\"url\");\n    response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY);\n"
           "    response.setHeader(\"Location\", url);\n  }\n}\n")
    assert "JAST-REDIRECT-002" in [f.rule_id for f in JavaASTAnalyzer().analyze("S.java", src)]


# ── 3. Sink gaps: JdbcTemplate, JAXB/StAX XXE, LDAP filters, getRequestURI ───
_H3 = ("import javax.servlet.http.*;\nimport org.springframework.web.bind.annotation.*;\n"
       "import org.springframework.jdbc.core.*;\nimport javax.xml.bind.*;\nimport javax.xml.stream.*;\n"
       "import javax.naming.directory.*;\nimport com.unboundid.ldap.sdk.*;\nimport java.io.*;\n")


def _r3(body: str, params: str = "@RequestParam String name") -> set:
    src = (_H3 + "@RestController\npublic class C {\n JdbcTemplate jdbcTemplate;\n @GetMapping(\"/x\")\n"
           f" public String h({params}) throws Exception {{\n" + body.replace(";; ", ";\n ") + "\n return \"\";\n }\n}\n")
    return {f.rule_id for f in JavaASTAnalyzer().analyze("A.java", src)}


def test_jdbctemplate_concat_tp_fp():
    assert "JAST-SQL-001" in _r3('jdbcTemplate.query("select * from t where a=\'" + name + "\'", (rs, i) -> rs.getString(1));')
    assert "JAST-SQL-001" in _r3('jdbcTemplate.queryForObject("select 1 from t where a=\'" + name + "\'", Integer.class);')
    assert "JAST-SQL-001" in _r3('jdbcTemplate.update("delete from t where a=\'" + name + "\'");')
    assert "JAST-SQL-001" not in _r3('jdbcTemplate.query("select * from t where a=?", (rs, i) -> rs.getString(1), name);')


def test_jaxb_unmarshal_xxe_tp_fp():
    tp = 'Unmarshaller u = JAXBContext.newInstance(C.class).createUnmarshaller();; u.unmarshal(new StringReader(name));'
    assert "JAST-XXE-002" in _r3(tp)
    hardened = ('XMLInputFactory f = XMLInputFactory.newInstance();; f.setProperty(XMLInputFactory.SUPPORT_DTD, false);; '
                'XMLStreamReader r = f.createXMLStreamReader(new StringReader(name));; '
                'Unmarshaller u = JAXBContext.newInstance(C.class).createUnmarshaller();; u.unmarshal(r);')
    assert "JAST-XXE-002" not in _r3(hardened)
    assert "JAST-XXE-002" not in _r3('Unmarshaller u = JAXBContext.newInstance(C.class).createUnmarshaller();; u.unmarshal(new File("/etc/app/fixed.xml"));')


def test_stax_factory_xxe_tp_fp():
    assert "JAST-XXE-001" in _r3('XMLInputFactory f = XMLInputFactory.newInstance();; XMLStreamReader r = f.createXMLStreamReader(new StringReader(name));')
    assert "JAST-XXE-001" not in _r3('XMLInputFactory f = XMLInputFactory.newInstance();; f.setProperty(XMLInputFactory.SUPPORT_DTD, false);; '
                                     'XMLStreamReader r = f.createXMLStreamReader(new StringReader(name));')


def test_ldap_filter_tp_fp():
    assert "JAST-LDAP-001" in _r3('LDAPConnection c = null;; c.search("dc=x", SearchScope.SUB, "(uid=" + name + ")");')
    assert "JAST-LDAP-001" in _r3('LDAPConnection c = null;; c.search("dc=x", SearchScope.SUB, Filter.create("(uid=" + name + ")"));')
    assert "JAST-LDAP-001" in _r3('DirContext ctx = null;; ctx.search("dc=x", "(uid=" + name + ")", new SearchControls());')
    assert "JAST-LDAP-001" not in _r3('LDAPConnection c = null;; c.search("dc=x", SearchScope.SUB, Filter.createEqualityFilter("uid", name));')


def test_cookie_from_request_value():
    assert "JAST-HEADER-001" in _r3('Cookie k = new Cookie("a", name);;')
    assert "JAST-HEADER-001" not in _r3('Cookie k = new Cookie("a", "const");;')


def test_request_uri_path_authorization():
    p = "@RequestParam String name, HttpServletRequest request"
    assert "JAST-AUTH-URI-001" in _r3('if (request.getRequestURI().startsWith("/admin")) { return "no"; }', p)
    assert "JAST-AUTH-URI-001" in _r3('String uri = request.getRequestURI();; if (uri.equals("/internal/status")) { return "no"; }', p)
    assert "JAST-AUTH-URI-001" not in _r3('if (request.getServletPath().startsWith("/admin")) { return "no"; }', p)
    assert "JAST-AUTH-URI-001" not in _r3('if (request.getRequestURI().startsWith("/static")) { return "no"; }', p)
    assert "JAST-AUTH-URI-001" not in _r3('log(request.getRequestURI());', p)


# ── 4. FP suppression: XXE on a classpath resource; password-hash severity cap ─
def _xxe(stmts: str) -> set:
    src = ("import javax.xml.parsers.*;\nimport org.springframework.core.io.ClassPathResource;\nimport java.io.*;\n"
           "public class P {\n  @org.springframework.web.bind.annotation.GetMapping(\"/l\")\n"
           "  void load(@org.springframework.web.bind.annotation.RequestParam String userPath, javax.servlet.http.HttpServletRequest request) throws Exception {\n    "
           + stmts.replace(";; ", ";\n    ") + "\n  }\n}\n")
    return {f.rule_id for f in JavaASTAnalyzer().analyze("P.java", src)}


def test_xxe_trusted_classpath_resource_fp():
    assert "JAST-XXE-001" not in _xxe(
        'ClassPathResource res = new ClassPathResource("conf" + File.separator + "domains.xml");; '
        'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();; '
        'dbf.newDocumentBuilder().parse(res.getInputStream());')
    assert "JAST-XXE-001" not in _xxe(
        'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();; '
        'dbf.newDocumentBuilder().parse(getClass().getResourceAsStream("/conf/a.xml"));')


def test_xxe_request_data_or_unknown_input_still_reported():
    assert "JAST-XXE-001" in _xxe(
        'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();; '
        'dbf.newDocumentBuilder().parse(request.getInputStream());')
    assert "JAST-XXE-001" in _xxe(
        'ClassPathResource res = new ClassPathResource(userPath);; DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();; '
        'dbf.newDocumentBuilder().parse(res.getInputStream());')
    assert "JAST-XXE-001" in _xxe(
        'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();; '
        'dbf.newDocumentBuilder().parse(new File(userPath));')


def test_password_md5_severity_capped_at_high():
    from vulnscanner.analyzers.weak_crypto import WeakCryptoAnalyzer
    from vulnscanner.models import Severity
    fs = [f for f in WeakCryptoAnalyzer().analyze("a.php", '<?php $h = md5($password);\n') if f.rule_id == "WCRYPTO-004"]
    assert fs and all(f.severity == Severity.HIGH for f in fs)
    assert not [f for f in WeakCryptoAnalyzer().analyze("a.php", '<?php $h = hash("sha256", $password);\n') if f.rule_id == "WCRYPTO-004"]
