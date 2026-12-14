"""Authentication that is declared once and inherited, for the missing-authorization rule (CWE-862).

FastAPI binds authentication through dependency injection, not decorators:

    def handler(user: User = Depends(get_current_user)): ...           # in the handler signature
    @router.post("", dependencies=[Depends(get_admin_user)])            # in the decorator
    class Ctl(BaseUserController): ...    # base declares `user: User = Depends(get_current_user)`
    router = AdminAPIRouter()             # router class passes `dependencies=[Depends(get_admin_user)]`

and Spring Security can live in a sibling Maven / Gradle module that the controller's module depends on.
Everything here answers "is this handler already behind authentication", so the caller can skip it.
"""
from __future__ import annotations

import functools
import os
import re

# A dependency whose name says it authenticates: get_current_user, get_admin_user, verify_token,
# require_permission, oauth2_scheme ...  `get_db` / `get_session` / `get_settings` are not authentication.
_AUTH_DEP_NAME_RE = re.compile(
    r"(?:current|active|admin|logged|authenticated|superuser|staff)_?user|auth|token|permission|bearer"
    r"|jwt|login|credential|principal|verify|security|require",
    re.IGNORECASE,
)
_DEPENDS_RE = re.compile(r"\b(Depends|Security)\s*\(\s*([\w.]+)")
_CLASS_RE = re.compile(r"^class\s+(\w+)\s*\(([^)]*)\)", re.MULTILINE)
_ATTR_DEPENDS_RE = re.compile(r"^\s+\w+\s*:\s*[^=\n]+=\s*(?:Depends|Security)\s*\(\s*([\w.]+)")
_ROUTER_VAR_RE = re.compile(r"^(\w+)\s*=\s*([\w.]+)\s*\(", re.MULTILINE)
_SKIP_DIRS = frozenset({".git", "node_modules", "venv", ".venv", "site-packages", "__pycache__", "build", "dist"})
_MAX_FILES = 20_000


def has_auth_dependency(text: str) -> bool:
    """`Depends(get_current_user)` / `Security(...)` anywhere in *text* (a signature or a decorator)."""
    for m in _DEPENDS_RE.finditer(text):
        if m.group(1) == "Security" or _AUTH_DEP_NAME_RE.search(m.group(2).rsplit(".", 1)[-1]):
            return True
    return False


def _base_names(bases: str) -> list[str]:
    return [b.strip().rsplit(".", 1)[-1].split("[")[0] for b in bases.split(",") if b.strip()]


def _iter_py_files(root: str):
    n = 0
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for fn in files:
            if fn.endswith(".py"):
                n += 1
                if n > _MAX_FILES:
                    return
                yield os.path.join(dirpath, fn)


@functools.lru_cache(maxsize=16)
def _project_classes(root: str) -> tuple[frozenset[str], frozenset[str]]:
    """(controller classes that carry an authentication dependency, router classes that do), resolved
    through inheritance by simple class name across every .py file under *root*."""
    bases_of: dict[str, list[str]] = {}
    direct_ctl: set[str] = set()
    direct_router: set[str] = set()
    for path in _iter_py_files(root):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(300_000)
        except OSError:
            continue
        if "class " not in text:
            continue
        has_depends = "Depends(" in text or "Security(" in text
        spans = list(_CLASS_RE.finditer(text))
        for i, m in enumerate(spans):
            name = m.group(1)
            bases_of[name] = _base_names(m.group(2))
            if not has_depends:
                continue
            body = text[m.end(): spans[i + 1].start() if i + 1 < len(spans) else len(text)]
            for ln in body.splitlines():
                a = _ATTR_DEPENDS_RE.match(ln)
                if a and (_AUTH_DEP_NAME_RE.search(a.group(1).rsplit(".", 1)[-1]) or "Security(" in ln):
                    direct_ctl.add(name)
                    break
            if "Router" in m.group(2):
                dep = re.search(r"dependencies\s*=\s*\[([^\]]*)\]", body)
                if dep and has_auth_dependency(dep.group(1)):
                    direct_router.add(name)

    def closure(seed: set[str]) -> frozenset[str]:
        out = set(seed)
        changed = True
        while changed:
            changed = False
            for cls, bases in bases_of.items():
                if cls not in out and any(b in out for b in bases):
                    out.add(cls)
                    changed = True
        return frozenset(out)

    return closure(direct_ctl), closure(direct_router)


def class_is_authenticated(class_line: str, root: str) -> bool:
    """`class Ctl(BaseUserController):` where a base class declares an authentication dependency."""
    m = _CLASS_RE.match(class_line.strip())
    if not m or not root:
        return False
    controllers, _ = _project_classes(root)
    return any(b in controllers for b in _base_names(m.group(2)))


def authenticated_router_vars(content: str, root: str) -> frozenset[str]:
    """Module-level names bound to a router that applies an authentication dependency to every route:
    `router = AdminAPIRouter()` or `router = APIRouter(dependencies=[Depends(get_current_user)])`."""
    if "Router" not in content:
        return frozenset()
    router_classes = _project_classes(root)[1] if root else frozenset()
    out: set[str] = set()
    for m in _ROUTER_VAR_RE.finditer(content):
        ctor = m.group(2).rsplit(".", 1)[-1]
        if ctor in router_classes:
            out.add(m.group(1))
        elif ctor.endswith("Router"):
            call = content[m.end(): m.end() + 400].split("\n\n", 1)[0]
            dep = re.search(r"dependencies\s*=\s*\[([^\]]*)\]", call)
            if dep and has_auth_dependency(dep.group(1)):
                out.add(m.group(1))
    return frozenset(out)


# ── Spring Security in a sibling module ────────────────────────────────────────

def module_depends_on(module_root: str, sibling: str) -> bool:
    """The module's pom.xml / build.gradle(.kts) names *sibling* as a dependency (artifactId / project(':x'))."""
    for fn in ("pom.xml", "build.gradle", "build.gradle.kts"):
        try:
            with open(os.path.join(module_root, fn), encoding="utf-8", errors="replace") as fh:
                text = fh.read(400_000)
        except OSError:
            continue
        if f"<artifactId>{sibling}</artifactId>" in text or re.search(
                r"project\(\s*['\"]:" + re.escape(sibling) + r"['\"]\s*\)", text):
            return True
    return False
