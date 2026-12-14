"""AUTH-001 / AUTH-002: authentication declared through FastAPI dependencies, base classes, auth routers
and a sibling Spring Security module must not be reported; unauthenticated handlers still are."""
from pathlib import Path

from vulnscanner.analyzers.missing_auth import MissingAuthAnalyzer, _spring_project_requires_auth


def _scan(root: Path, rel: str):
    p = root / rel
    return [f for f in MissingAuthAnalyzer().analyze(rel, p.read_text(encoding="utf-8"), str(root))
            if f.rule_id.startswith("AUTH")]


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


_STORE = "    db.session.add(item)\n    db.session.commit()\n"


# ---- FastAPI: Depends in the handler signature / decorator ----------------------------------------
def test_depends_current_user_in_signature_is_authenticated(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.post('/items')\n"
           "def create(item: Item, user: User = Depends(get_current_user)):\n" + _STORE)
    assert _scan(tmp_path, "api.py") == []


def test_multiline_signature_with_depends_is_authenticated(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.delete('/items/{id}')\n"
           "def remove(\n    id: int,\n    user: User = Depends(get_current_active_user),\n):\n" + _STORE)
    assert _scan(tmp_path, "api.py") == []


def test_decorator_dependencies_is_authenticated(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.put('/items', dependencies=[Depends(get_admin_user)])\n"
           "def update(item: Item):\n" + _STORE)
    assert _scan(tmp_path, "api.py") == []


def test_depends_on_a_database_session_is_not_authentication(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.post('/items')\n"
           "def create(item: Item, db: Session = Depends(get_db)):\n" + _STORE)
    assert [f.rule_id for f in _scan(tmp_path, "api.py")] == ["AUTH-001"]


def test_unguarded_handler_is_still_reported(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.post('/items')\ndef create(item: Item):\n" + _STORE)
    assert [f.rule_id for f in _scan(tmp_path, "api.py")] == ["AUTH-001"]


def test_oauth_token_endpoint_is_public(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.post('/token')\ndef issue(form: Form):\n" + _STORE)
    assert _scan(tmp_path, "api.py") == []


def test_api_tokens_management_is_not_public(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.delete('/api-tokens/{id}')\ndef drop(id: int):\n" + _STORE)
    assert [f.rule_id for f in _scan(tmp_path, "api.py")] == ["AUTH-001"]


# ---- FastAPI: authentication inherited from a base class in another file --------------------------
_BASE = ("class _Base:\n    pass\n\nclass BaseUserController(_Base):\n"
         "    user: PrivateUser = Depends(get_current_user)\n\n"
         "class BaseCrudController(BaseUserController):\n    pass\n\n"
         "class BasePublicController(_Base):\n    pass\n")


def test_controller_inheriting_an_authenticated_base_is_authenticated(tmp_path):
    _write(tmp_path, "routes/base.py", _BASE)
    _write(tmp_path, "routes/tags.py", "router = APIRouter()\n@controller(router)\n"
           "class TagController(BaseCrudController):\n    @router.post('')\n    def create(self, data: Tag):\n"
           "    " + _STORE.replace("\n    ", "\n        ").lstrip())
    assert _scan(tmp_path, "routes/tags.py") == []


def test_controller_inheriting_a_public_base_is_still_reported(tmp_path):
    _write(tmp_path, "routes/base.py", _BASE)
    _write(tmp_path, "routes/pub.py", "router = APIRouter()\n@controller(router)\n"
           "class PubController(BasePublicController):\n    @router.post('')\n    def create(self, data: Tag):\n"
           "        db.session.add(data)\n        db.session.commit()\n")
    assert [f.rule_id for f in _scan(tmp_path, "routes/pub.py")] == ["AUTH-001"]


# ---- FastAPI: router that applies the dependency to every route -----------------------------------
_ROUTERS = ("class AdminAPIRouter(APIRouter):\n    def __init__(self, **kw):\n"
            "        super().__init__(dependencies=[Depends(get_admin_user)], **kw)\n")


def test_route_on_an_authenticated_router_class_is_authenticated(tmp_path):
    _write(tmp_path, "routes/routers.py", _ROUTERS)
    _write(tmp_path, "routes/admin.py", "router = AdminAPIRouter()\n@router.post('/x')\ndef run(a: A):\n" + _STORE)
    assert _scan(tmp_path, "routes/admin.py") == []


def test_router_created_with_dependencies_is_authenticated(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter(prefix='/x', dependencies=[Depends(get_current_user)])\n"
           "@router.post('/x')\ndef run(a: A):\n" + _STORE)
    assert _scan(tmp_path, "api.py") == []


def test_route_on_a_plain_router_is_still_reported(tmp_path):
    _write(tmp_path, "routes/routers.py", _ROUTERS)
    _write(tmp_path, "routes/open.py", "router = APIRouter()\n@router.post('/x')\ndef run(a: A):\n" + _STORE)
    assert [f.rule_id for f in _scan(tmp_path, "routes/open.py")] == ["AUTH-001"]


# ---- Spring: security configuration in a sibling module -------------------------------------------
_SEC_CFG = ("@EnableWebSecurity\npublic class SecurityConfig {\n  void f(HttpSecurity http) {\n"
            "    http.authorizeHttpRequests(r -> r.anyRequest()\n      .authenticated());\n  }\n}\n")
_CTRL = ('@RestController\npublic class OrderController {\n  @PostMapping("/order/delete")\n'
         "  public Result delete(Long id) { return null; }\n}\n")


def _spring(tmp_path: Path, admin_pom: str):
    _spring_project_requires_auth.cache_clear()
    _write(tmp_path, "app-security/src/main/java/x/SecurityConfig.java", _SEC_CFG)
    _write(tmp_path, "app-admin/pom.xml", admin_pom)
    _write(tmp_path, "app-admin/src/main/java/x/OrderController.java", _CTRL)
    return _scan(tmp_path, "app-admin/src/main/java/x/OrderController.java")


def test_sibling_security_module_that_the_module_depends_on_lowers_severity(tmp_path):
    out = _spring(tmp_path, "<dependency><artifactId>app-security</artifactId></dependency>")
    assert [(f.rule_id, f.severity.value) for f in out] == [("AUTH-002", "LOW")]


def test_unrelated_sibling_security_module_does_not_count(tmp_path):
    out = _spring(tmp_path, "<dependency><artifactId>other-lib</artifactId></dependency>")
    assert [(f.rule_id, f.severity.value) for f in out] == [("AUTH-002", "HIGH")]


def _spring_cfg(tmp_path: Path, cfg: str):
    _spring_project_requires_auth.cache_clear()
    _write(tmp_path, "app-security/src/main/java/x/SecurityConfig.java", cfg)
    _write(tmp_path, "app-admin/pom.xml", "<artifactId>app-security</artifactId>")
    _write(tmp_path, "app-admin/src/main/java/x/OrderController.java", _CTRL)
    return [(f.rule_id, f.severity.value) for f in _scan(tmp_path, "app-admin/src/main/java/x/OrderController.java")]


def test_any_request_access_manager_with_comments_in_between_counts(tmp_path):
    cfg = ("@EnableWebSecurity\nclass C {\n  void f(HttpSecurity h) {\n    h.authorizeHttpRequests(r -> r.anyRequest()\n"
           "      // dynamic permissions when present\n      .access(mgr == null ? AuthenticatedAuthorizationManager.authenticated() : mgr));\n  }\n}\n")
    assert _spring_cfg(tmp_path, cfg) == [("AUTH-002", "LOW")]


def test_any_request_access_permit_all_does_not_count(tmp_path):
    cfg = ('@EnableWebSecurity\nclass C {\n  void f(HttpSecurity h) {\n    h.authorizeHttpRequests(r -> r.anyRequest()\n'
           '      .access("permitAll"));\n  }\n}\n')
    assert _spring_cfg(tmp_path, cfg) == [("AUTH-002", "HIGH")]


def test_commented_out_authenticated_does_not_count(tmp_path):
    cfg = ("@EnableWebSecurity\nclass C {\n  void f(HttpSecurity h) {\n"
           "    // h.authorizeHttpRequests(r -> r.anyRequest().authenticated());\n"
           "    h.authorizeHttpRequests(r -> r.anyRequest().permitAll());\n  }\n}\n")
    assert _spring_cfg(tmp_path, cfg) == [("AUTH-002", "HIGH")]


def test_token_suffix_in_a_longer_path_is_not_public(tmp_path):
    _write(tmp_path, "api.py", "router = APIRouter()\n@router.post('/<id>/device/token')\ndef dt(id):\n" + _STORE)
    assert [f.rule_id for f in _scan(tmp_path, "api.py")] == ["AUTH-001"]
