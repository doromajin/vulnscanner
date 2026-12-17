"""JavaScript/TypeScript AST taint analyzer (tree-sitter).

Improvements over the regex-based JSTaintAnalyzer (JSTAINT-* rules):
  - True AST parsing: no false matches inside comments or string literals
  - Interprocedural analysis: named functions that return tainted data propagate
    taint to their call sites (same-file, fixed-point iteration)
  - Accurate object destructuring (shorthand, aliased, default-value forms)
  - await_expression / TypeScript as_expression / non_null_expression unwrapping

Rule IDs (JSAST-*):
  JSAST-SQL-001   SQL injection (query / execute with tainted arg)
  JSAST-CMD-001   Command injection (exec / spawn family)
  JSAST-PATH-001  Path traversal (fs.* operations)
  JSAST-PATH-002  Path traversal (path.join/resolve)
  JSAST-XSS-001   Reflected XSS (res.send/write/end)
  JSAST-EVAL-001  Code injection (eval / new Function)
  JSAST-SSRF-001  SSRF (fetch / axios / http)
  JSAST-REDIR-001 Open redirect (res.redirect with user-controlled URL)
  JSAST-NOSQL-001 NoSQL injection (MongoDB find/findOne/updateOne …)
  JSAST-LOG-001   Log injection (console.log / logger.error …)
  JSAST-SSTI-001  SSTI (ejs/pug/handlebars/nunjucks render/compile)
  JSAST-PROTO-001 Prototype pollution (_.merge / Object.assign …)
  JSAST-REDOS-001 ReDoS — nested quantifiers / ambiguous alternation in regex literals
  JSAST-DOMXSS-001 DOM XSS — innerHTML/outerHTML/document.write with user-controlled data
  JSAST-DOMXSS-002 Client-side open redirect — location.href = tainted URL
  Class field taint: this.x = req.body.x propagated to sinks in other methods
  Promise chain taint: promise.then(x => sink(x)) propagates taint to callback param
  Client-side sources: location.search/hash, document.URL/referrer, localStorage.getItem

Analyzers:
  JSASTAnalyzer  — .js / .jsx / .mjs / .cjs  (tree-sitter-javascript)
  TSASTAnalyzer  — .ts / .tsx                 (tree-sitter-typescript)
"""
from __future__ import annotations

import posixpath as _posixpath
import re as _re
import threading as _threading
from dataclasses import dataclass as _dataclass, field as _field

try:
    import tree_sitter_javascript as _tsjs
    from tree_sitter import Language, Parser as _TSParser
    _JS_LANGUAGE = Language(_tsjs.language())
    _js_parser = _TSParser(_JS_LANGUAGE)
    _TS_JS_AVAILABLE = True
except Exception:
    _TS_JS_AVAILABLE = False

try:
    import tree_sitter_typescript as _tsts
    from tree_sitter import Language as _TSLang, Parser as _TSParserCls
    _TS_LANGUAGE = _TSLang(_tsts.language_typescript())
    _TSX_LANGUAGE = _TSLang(_tsts.language_tsx())
    _ts_parser = _TSParserCls(_TS_LANGUAGE)
    _tsx_parser = _TSParserCls(_TSX_LANGUAGE)
    _TS_TS_AVAILABLE = True
except Exception:
    _TS_TS_AVAILABLE = False

from vulnscanner.analyzers.db_receiver import file_loads_db_library, receiver_looks_like_db
from vulnscanner.analyzers.base import BaseAnalyzer
from vulnscanner.analyzers.redos_shapes import is_delimited_repetition
from vulnscanner.models import Finding, Severity, VulnType

_JS_AST_EXTS = (".js", ".jsx", ".mjs", ".cjs")
_TS_AST_EXTS = (".ts", ".tsx")
_ALL_JS_TS_EXTS = _JS_AST_EXTS + _TS_AST_EXTS
JS_TS_EXTS = _ALL_JS_TS_EXTS  # public: the scanner selects pre-pass files with it

# ── Cross-file taint context ──────────────────────────────────────────────────


@_dataclass
class JSCrossFileContext:
    """Exported tainted function names, pre-computed for all JS/TS files."""
    # normalized file path → frozenset of exported function names that return tainted data
    tainted_exports: dict[str, frozenset[str]] = _field(default_factory=dict)
    # normalized paths of all JS/TS files in the project (for import resolution)
    all_paths: frozenset[str] = _field(default_factory=frozenset)


_js_cf_local = _threading.local()


def set_js_cross_file_context(ctx: "JSCrossFileContext | None") -> None:
    _js_cf_local.ctx = ctx


def _get_js_cf_ctx() -> "JSCrossFileContext | None":
    return getattr(_js_cf_local, "ctx", None)

# ── Taint source detection ────────────────────────────────────────────────────

_SOURCE_ROOTS = frozenset({"req", "request", "ctx", "event"})
_SOURCE_PROPS = frozenset({
    "body", "query", "params", "headers", "cookies",
    "queryStringParameters", "pathParameters", "multiValueQueryStringParameters",
    "files",
})

# ── Client-side (DOM) taint sources ──────────────────────────────────────────
# Browser APIs that return attacker-controlled strings
_DOM_SOURCE_ROOTS = frozenset({"location", "document", "window"})
_DOM_LOCATION_PROPS = frozenset({"search", "hash", "href", "pathname", "host", "hostname"})
_DOM_DOCUMENT_PROPS = frozenset({"URL", "documentURI", "referrer", "cookie"})
_DOM_WINDOW_PROPS = frozenset({"name"})
# Methods that retrieve user-controlled values from browser storage / URL params
_DOM_GET_METHODS = frozenset({"get", "getItem", "getAll"})


def _member_chain(node) -> list[str]:
    """Return identifier names in a member expression chain, root first.

    E.g. ``req.body.name`` → ``['req', 'body', 'name']``.
    ``require('fs')`` → ``['fs']`` (inline-require treated as its module name).
    """
    if node.type == "identifier":
        return [node.text.decode("utf-8", errors="replace")]
    if node.type in ("member_expression", "subscript_expression"):
        obj = node.child_by_field_name("object")
        prop = node.child_by_field_name("property") or node.child_by_field_name("index")
        chain = _member_chain(obj) if obj else []
        if prop is not None:
            chain.append(prop.text.decode("utf-8", errors="replace"))
        return chain
    # require('module') → ['module'] so that require('fs').readFileSync() is
    # treated the same as a variable named 'fs'.
    if node.type == "call_expression":
        func = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if (func is not None and func.type == "identifier"
                and func.text.decode("utf-8", errors="replace") == "require"
                and args is not None):
            for arg in args.named_children:
                raw = arg.text.decode("utf-8", errors="replace").strip("'\"")
                # Normalise 'node:fs', 'fs/promises', 'node:fs/promises' → 'fs'
                mod = raw.replace("node:", "").split("/")[0]
                if mod:
                    return [mod]
    return []


def _is_request_source(node) -> bool:
    """True when node accesses a known HTTP request taint property (server or client)."""
    # call_expression: localStorage.getItem(k), URLSearchParams.get(k) — recurse on .function
    # Must check BEFORE the chain-length guard since _member_chain returns [] for calls.
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is not None:
            return _is_request_source(fn)
        return False

    chain = _member_chain(node)
    if len(chain) < 2:
        return False
    root, prop = chain[0], chain[1]

    # ── Server-side sources (req/request/ctx/event) ───────────────────────────
    if root in _SOURCE_ROOTS:
        if root == "ctx" and prop == "request" and len(chain) >= 3:
            return chain[2] in _SOURCE_PROPS
        return prop in _SOURCE_PROPS

    # ── Client-side DOM sources ───────────────────────────────────────────────
    if root == "location" and prop in _DOM_LOCATION_PROPS:
        return True
    if root == "document" and prop in _DOM_DOCUMENT_PROPS:
        return True
    if root == "window" and prop in _DOM_WINDOW_PROPS:
        return True
    # URLSearchParams.get("key"), localStorage.getItem("key"), sessionStorage.getItem()
    if root in ("URLSearchParams", "searchParams", "localStorage", "sessionStorage"):
        if prop in _DOM_GET_METHODS:
            return True

    return False


# ── Sanitizer detection ───────────────────────────────────────────────────────

_SANITIZER_FUNCS = frozenset({
    # Numeric casts — safe for SQL when result is used as number
    "parseInt", "parseFloat", "Number", "Boolean", "BigInt",
    "Math.floor", "Math.ceil", "Math.round", "Math.abs",
    # URL encoding — XSS-safe for attribute/URL contexts
    "encodeURIComponent", "encodeURI", "escape",
    # HTML escape libraries
    "escapeHtml", "sanitizeHtml", "filterXSS",
    # xss library: xss(str)
    "xss",
})
_SANITIZER_METHODS = frozenset({
    "sanitize",      # DOMPurify.sanitize / sanitizer.sanitize
    "clean",         # DOMPurify.clean
    "escape",        # validator.escape / _.escape / he.escape
    "encode",        # he.encode / htmlencode
    "stringify",     # JSON.stringify (converts to safe JSON string)
    "escapeHtml",    # various libraries
    "sanitizeHtml",  # sanitize-html library
    "stripTags",     # striptags library
})


def _is_sanitizer(node) -> bool:
    """True if node is a call to a value-sanitizing function."""
    if node.type != "call_expression":
        return False
    func = node.child_by_field_name("function")
    if func is None:
        return False
    if func.type == "identifier" and func.text.decode() in _SANITIZER_FUNCS:
        return True
    if func.type == "member_expression":
        prop = func.child_by_field_name("property")
        if prop and prop.text.decode() in _SANITIZER_METHODS:
            return True
    return False


# ── AST utilities ─────────────────────────────────────────────────────────────

def _walk(node):
    """Yield node and all descendants in pre-order."""
    yield node
    for child in node.children:
        yield from _walk(child)


def _unwrap(node):
    """Strip JS/TS wrapper nodes that don't affect taint semantics.

    Handles: await_expression, as_expression (TS type cast),
    non_null_expression (TS ! operator), parenthesized_expression.
    """
    _STRIP = frozenset({
        "await_expression",
        "as_expression",        # expr as Type  (TypeScript)
        "non_null_expression",  # expr!          (TypeScript)
        "parenthesized_expression",
    })
    while node.type in _STRIP and node.named_children:
        node = node.named_children[0]
    return node




# ── Taint state ───────────────────────────────────────────────────────────────

def _pattern_names(node, out: set) -> None:
    """Collect identifiers bound by a parameter / declarator name pattern."""
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in ("identifier", "shorthand_property_identifier_pattern"):
            out.add(n.text.decode("utf-8", errors="replace"))
        elif n.type == "pair_pattern":
            v = n.child_by_field_name("value")
            if v is not None:
                stack.append(v)
        elif n.type == "assignment_pattern":
            left = n.child_by_field_name("left")
            if left is not None:
                stack.append(left)
        elif n.type in ("type_annotation", "decorator"):
            continue
        else:
            stack.extend(n.named_children)


def _scope_bound_names(scope) -> frozenset:
    """Names bound directly in *scope* (function params + declarators, not nested functions)."""
    out: set[str] = set()
    if scope.type in _JS_FUNCTION_TYPES:
        params = scope.child_by_field_name("parameters") or scope.child_by_field_name("parameter")
        if params is not None:
            _pattern_names(params, out)
    stack = list(scope.children)
    while stack:
        n = stack.pop()
        if n.type in _JS_FUNCTION_TYPES:
            continue
        if n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            if nm is not None:
                _pattern_names(nm, out)
        stack.extend(n.children)
    return frozenset(out)


class _JSTaintState:
    """Accumulates taint for a single JS file across multiple passes."""

    __slots__ = ("tainted", "tainted_funcs", "tainted_attrs", "_declared")

    def __init__(self) -> None:
        # var -> {scope node id -> (line, desc)}.  Taint is per function scope: a name tainted in
        # one function does not leak into a sibling function that binds the same name.
        self.tainted: dict[str, dict[int, tuple[int, str]]] = {}
        self.tainted_funcs: set[str] = set()              # function names
        self.tainted_attrs: set[str] = set()              # this.x attribute names
        self._declared: dict[int, frozenset[str]] = {}    # scope node id -> names it binds

    def _binds(self, scope, name: str) -> bool:
        key = scope.id
        names = self._declared.get(key)
        if names is None:
            names = self._declared[key] = _scope_bound_names(scope)
        return name in names

    def resolve_scope(self, name: str, node) -> int:
        """Id of the scope whose binding of *name* is visible at *node* (module scope if unbound)."""
        cur = node
        root_id = None
        while cur is not None:
            root_id = cur.id
            if (cur.type in _JS_FUNCTION_TYPES or cur.parent is None) and self._binds(cur, name):
                return cur.id
            cur = cur.parent
        return root_id if root_id is not None else -1

    def has(self, var: str, node) -> bool:
        """Is *var*, as visible at *node*, tainted?"""
        scopes = self.tainted.get(var)
        return bool(scopes) and self.resolve_scope(var, node) in scopes

    def mark(self, var: str, line: int, desc: str, node=None) -> bool:
        sid = self.resolve_scope(var, node) if node is not None else -1
        scopes = self.tainted.setdefault(var, {})
        if sid not in scopes:
            scopes[sid] = (line, desc)
            return True
        return False

    def unmark(self, var: str, node) -> None:
        scopes = self.tainted.get(var)
        if scopes:
            scopes.pop(self.resolve_scope(var, node), None)
            if not scopes:
                del self.tainted[var]

    def is_tainted_node(self, node) -> bool:
        """Return True if this AST node carries taint."""
        node = _unwrap(node)  # strips await / as / ! / parens

        if node.type == "identifier":
            return self.has(node.text.decode("utf-8", errors="replace"), node)

        if node.type in ("member_expression", "subscript_expression"):
            if _is_request_source(node):
                return True
            obj = node.child_by_field_name("object")
            # this.attr — check if attr was previously tainted via assignment
            if obj is not None and obj.type == "this":
                prop = node.child_by_field_name("property")
                if prop is not None:
                    attr = prop.text.decode("utf-8", errors="replace")
                    if attr in self.tainted_attrs:
                        return True
                return False
            return obj is not None and self.is_tainted_node(obj)

        if node.type == "template_string":
            for sub in node.children:
                if sub.type == "template_substitution":
                    for expr in sub.named_children:
                        if self.is_tainted_node(expr):
                            return True
            return False

        if node.type == "binary_expression":
            return any(self.is_tainted_node(c) for c in node.named_children)

        if node.type == "call_expression":
            # DOM source calls: localStorage.getItem(), URLSearchParams.get(), etc.
            if _is_request_source(node):
                return True
            func = node.child_by_field_name("function")
            if func is not None:
                if func.type == "identifier":
                    # f(req) — plain function call
                    if func.text.decode("utf-8", errors="replace") in self.tainted_funcs:
                        return True
                elif func.type == "member_expression":
                    # obj.method(req) — check the method name against taint-source methods.
                    # The method name is stored in tainted_funcs by _analyze_functions when
                    # its body returns a tainted value (e.g. helpers.getInput returns req.body.x).
                    prop = func.child_by_field_name("property")
                    if prop is not None:
                        if prop.text.decode("utf-8", errors="replace") in self.tainted_funcs:
                            return True
            return False

        # Object literal {key: taintedVal} — common in NoSQL queries like find({name: x})
        if node.type == "object":
            for pair in node.named_children:
                if pair.type == "pair":
                    val = pair.child_by_field_name("value")
                    if val is not None and self.is_tainted_node(val):
                        return True
            return False

        return False


# ── Pass 1 & 2: collect declarations and function taint ───────────────────────

def _collect_declarations(root, state: _JSTaintState) -> bool:
    """Walk all variable declarations. Return True if any taint was newly added."""
    changed = False
    for node in _walk(root):
        # const/let/var x = rhs   or   const { a, b: c } = rhs
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node is None or val_node is None:
                continue
            line = name_node.start_point[0] + 1
            val_node = _unwrap(val_node)

            if _is_sanitizer(val_node):
                continue

            if name_node.type == "identifier":
                var = name_node.text.decode()
                if not state.has(var, name_node) and state.is_tainted_node(val_node):
                    short = val_node.text.decode("utf-8", errors="replace")[:60]
                    if state.mark(var, line, f"assigned from: {short}", name_node):
                        changed = True

            elif name_node.type == "object_pattern":
                rhs_tainted = (
                    state.is_tainted_node(val_node)
                    or _is_request_source(val_node)
                )
                if rhs_tainted:
                    short_rhs = val_node.text.decode("utf-8", errors="replace")[:40]
                    for child in name_node.named_children:
                        local = _extract_destruct_local(child)
                        if local and not state.has(local, name_node):
                            if state.mark(local, line, f"destructured from {short_rhs}", name_node):
                                changed = True

            elif name_node.type == "array_pattern":
                if state.is_tainted_node(val_node) or _is_request_source(val_node):
                    short_rhs = val_node.text.decode("utf-8", errors="replace")[:40]
                    for child in name_node.named_children:
                        if child.type == "identifier":
                            local = child.text.decode()
                            if not state.has(local, name_node):
                                if state.mark(local, line, f"array destructured from {short_rhs}", name_node):
                                    changed = True

        # x = rhs  (re-assignment, not declaration)
        elif node.type == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is None or rhs is None:
                continue
            rhs_unwrapped = _unwrap(rhs)
            if lhs.type == "identifier":
                var = lhs.text.decode()
                line = lhs.start_point[0] + 1
                if _is_sanitizer(rhs_unwrapped):
                    state.unmark(var, lhs)
                elif not state.has(var, lhs) and state.is_tainted_node(rhs_unwrapped):
                    short = rhs_unwrapped.text.decode("utf-8", errors="replace")[:60]
                    if state.mark(var, line, f"reassigned from: {short}", lhs):
                        changed = True

            # this.attr = tainted — class field assignment; attr becomes tainted
            elif lhs.type == "member_expression":
                obj = lhs.child_by_field_name("object")
                prop = lhs.child_by_field_name("property")
                if (obj is not None and obj.type == "this"
                        and prop is not None
                        and not _is_sanitizer(rhs_unwrapped)):
                    attr = prop.text.decode("utf-8", errors="replace")
                    if (attr not in state.tainted_attrs
                            and (state.is_tainted_node(rhs_unwrapped)
                                 or _is_request_source(rhs_unwrapped))):
                        state.tainted_attrs.add(attr)
                        changed = True

        # Promise chain: taintedPromise.then(param => ...) / .catch(param => ...)
        # The first parameter of the callback receives the resolved/rejected value.
        # Mark it as tainted when the receiver produces tainted output.
        elif node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is None or args is None or fn.type != "member_expression":
                continue
            prop_node = fn.child_by_field_name("property")
            if prop_node is None:
                continue
            method = prop_node.text.decode("utf-8", errors="replace")
            if method not in ("then", "catch", "finally"):
                continue
            recv = fn.child_by_field_name("object")
            if recv is None:
                continue
            # Receiver is tainted if: directly tainted, request source, a tainted function
            # call, or a call wrapping tainted args (e.g. Promise.resolve(tainted))
            recv_tainted = state.is_tainted_node(recv) or _is_request_source(recv)
            if not recv_tainted and recv.type == "call_expression":
                recv_args = recv.child_by_field_name("arguments")
                if recv_args is not None and any(
                    state.is_tainted_node(a) or _is_request_source(a)
                    for a in recv_args.named_children
                ):
                    recv_tainted = True
            if not recv_tainted:
                continue
            # Extract first parameter of the callback arrow/function
            for cb in args.named_children:
                cb = _unwrap(cb)
                if cb.type in ("arrow_function", "function_expression", "function"):
                    params = cb.child_by_field_name("parameters") or cb.child_by_field_name("parameter")
                    if params is None:
                        break
                    # arrow_function with single identifier param: x => ...
                    if params.type == "identifier":
                        pname = params.text.decode("utf-8", errors="replace")
                        if not state.has(pname, params):
                            line = cb.start_point[0] + 1
                            if state.mark(pname, line, f"promise .{method}() callback parameter", params):
                                changed = True
                    else:
                        # (x, y) => ... — take first named param
                        for p in params.named_children:
                            if p.type == "identifier":
                                pname = p.text.decode("utf-8", errors="replace")
                                if not state.has(pname, p):
                                    line = p.start_point[0] + 1
                                    if state.mark(pname, line, f"promise .{method}() callback parameter", p):
                                        changed = True
                                break
                break

    return changed


def _extract_destruct_local(node) -> str | None:
    """Return local variable name from a destructuring pattern child node."""
    if node.type == "shorthand_property_identifier_pattern":
        return node.text.decode("utf-8", errors="replace")
    if node.type == "pair_pattern":
        # { key: localName } — value is the local identifier
        nc = node.named_children
        if len(nc) >= 2 and nc[1].type == "identifier":
            return nc[1].text.decode("utf-8", errors="replace")
    if node.type == "object_assignment_pattern":
        # { name = default } — first child is the shorthand pattern
        nc = node.named_children
        if nc and nc[0].type == "shorthand_property_identifier_pattern":
            return nc[0].text.decode("utf-8", errors="replace")
    return None


def _func_body_is_tainted(func_node, state: _JSTaintState) -> bool:
    """Return True if func_node (arrow/function/method) returns tainted data."""
    body = func_node.child_by_field_name("body")
    if body is None:
        return False
    # Arrow function with expression body: (req) => req.query.id
    if body.type != "statement_block":
        body_unwrapped = _unwrap(body)
        return state.is_tainted_node(body_unwrapped) or _is_request_source(body_unwrapped)
    # Block body: look for any return statement that carries taint
    for sub in _walk(body):
        if sub.type == "return_statement" and sub.named_children:
            ret_val = _unwrap(sub.named_children[0])
            if state.is_tainted_node(ret_val) or _is_request_source(ret_val):
                return True
    return False


def _analyze_functions(root, state: _JSTaintState) -> bool:
    """Find named functions whose return value is tainted. Returns True if new.

    Covers three forms:
      1. function f() {}  /  function* f() {}  — function_declaration
      2. const f = () => ...  /  const f = function() {}  — variable_declarator
      3. { method() {} }  — object method (method_definition / pair with function value)
    """
    changed = False
    for node in _walk(root):
        fname: str | None = None
        func_node = None

        if node.type in ("function_declaration", "generator_function_declaration"):
            name_node = node.child_by_field_name("name")
            if name_node is None:
                continue
            fname = name_node.text.decode("utf-8", errors="replace")
            func_node = node

        elif node.type == "variable_declarator":
            # const f = (req) => ...  or  const f = function(req) { ... }
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node is None or val_node is None or name_node.type != "identifier":
                continue
            val_unwrapped = _unwrap(val_node)
            if val_unwrapped.type not in (
                "arrow_function", "function_expression", "generator_function"
            ):
                continue
            fname = name_node.text.decode("utf-8", errors="replace")
            func_node = val_unwrapped

        elif node.type == "method_definition":
            # class / object method shorthand:  getInput(req) { return req.body.name; }
            name_node = node.child_by_field_name("name")
            if name_node is None:
                continue
            fname = name_node.text.decode("utf-8", errors="replace")
            func_node = node

        if fname is None or func_node is None or fname in state.tainted_funcs:
            continue

        if _func_body_is_tainted(func_node, state):
            state.tainted_funcs.add(fname)
            changed = True

    return changed


_NESTJS_PARAM_DECORATORS = frozenset({
    "Body", "Query", "Param", "Headers", "Req", "Request",
    "UploadedFile", "UploadedFiles",
})


def _collect_nestjs_params(root, state: _JSTaintState) -> bool:
    """Mark Nest.js / Next.js controller method parameters as tainted.

    Patterns detected:
      @Get() async findAll(@Query() query: QueryDto) { ... }
      @Post() async create(@Body() dto: CreateDto) { ... }
      @Get(':id') async find(@Param('id') id: string) { ... }

    The decorator-annotated parameter variable is added to state.tainted so that
    any downstream sink receives taint from it.
    """
    changed = False
    for node in _walk(root):
        # Look for method definitions (class methods) in TypeScript/JavaScript
        if node.type not in ("method_definition", "public_field_definition"):
            continue
        # Find the formal parameter list
        params_node = node.child_by_field_name("parameters") or node.child_by_field_name("value")
        if params_node is None:
            continue
        for param in params_node.named_children:
            # A decorated parameter looks like: decorator+ identifier/pattern
            decorators = [c for c in param.children if c.type == "decorator"]
            if not decorators:
                continue
            for dec in decorators:
                # decorator → @ call_expression  or  @ identifier
                dec_body = dec.named_children[0] if dec.named_children else None
                if dec_body is None:
                    continue
                # Get the decorator name (may be a call like @Body() or identifier @Body)
                if dec_body.type == "call_expression":
                    fn = dec_body.child_by_field_name("function")
                    dec_name = fn.text.decode("utf-8", errors="replace") if fn else ""
                elif dec_body.type == "identifier":
                    dec_name = dec_body.text.decode("utf-8", errors="replace")
                else:
                    dec_name = ""
                if dec_name not in _NESTJS_PARAM_DECORATORS:
                    continue
                # Find the parameter identifier
                for child in param.children:
                    if child.type in ("identifier", "required_parameter",
                                      "optional_parameter"):
                        name_node = child if child.type == "identifier" else \
                            child.child_by_field_name("pattern") or child.child_by_field_name("name")
                        if name_node and name_node.type == "identifier":
                            pname = name_node.text.decode("utf-8", errors="replace")
                            if not state.has(pname, name_node):
                                line = name_node.start_point[0] + 1
                                if state.mark(pname, line, f"Nest.js @{dec_name}() parameter", name_node):
                                    changed = True
                        break
    return changed


def _build_taint_state(root) -> _JSTaintState:
    """Fixed-point taint collection with at most 8 passes."""
    state = _JSTaintState()
    _collect_nestjs_params(root, state)  # Nest.js decorators — one-shot, no iteration needed
    for _ in range(8):
        c1 = _collect_declarations(root, state)
        c2 = _analyze_functions(root, state)
        if not c1 and not c2:
            break
    return state


# ── Sink definitions ──────────────────────────────────────────────────────────

_SQL_METHOD_SINKS = frozenset({"query", "execute", "raw", "all", "run", "prepare"})
_SQL_EXTRA_METHOD_SINKS = frozenset({"exec", "get", "each", "$queryRawUnsafe", "$executeRawUnsafe"})
_CMD_GLOBAL_SINKS = frozenset({
    "exec", "execSync", "execFile", "execFileSync", "spawnSync", "spawn",
})
_FS_SINKS = frozenset({
    "readFile", "readFileSync", "writeFile", "writeFileSync",
    "appendFile", "appendFileSync", "createReadStream", "createWriteStream",
    "unlink", "unlinkSync", "stat", "statSync", "rename", "renameSync",
    "open", "openSync", "access", "accessSync", "mkdir", "mkdirSync",
    "rmdir", "rmdirSync", "copyFile", "copyFileSync",
})
_RES_SINKS = frozenset({"send", "write", "end", "render", "sendFile"})
_SSRF_GLOBAL = frozenset({"fetch"})
_SSRF_OBJS = frozenset({"axios", "superagent", "got", "needle", "request"})
_HTTP_OBJS = frozenset({"http", "https"})
_SSRF_METHODS = frozenset({"get", "post", "put", "delete", "patch", "request"})
# NoSQL injection: MongoDB driver methods where the filter/query arg is user-controlled
_NOSQL_METHOD_SINKS = frozenset({
    "find", "findOne", "findOneAndUpdate", "findOneAndReplace", "findOneAndDelete",
    "aggregate", "count", "countDocuments", "distinct", "deleteOne", "deleteMany",
    "updateOne", "updateMany", "replaceOne",
})
# Log injection: logging frameworks that render the first arg as-is
_LOG_ROOTS = frozenset({"console", "logger", "log", "winston", "pino", "bunyan"})
_LOG_METHODS = frozenset({"log", "warn", "error", "info", "debug", "trace", "fatal"})
# SSTI: template engine objects and their render/compile methods
_SSTI_ROOTS = frozenset({
    "ejs", "pug", "jade", "nunjucks", "handlebars", "Handlebars",
    "mustache", "Mustache", "swig", "eta", "Eta",
})
_SSTI_RENDER_METHODS = frozenset({
    "render", "renderFile", "renderString", "renderToString",
    "compile", "template",
})
# Prototype pollution: merge / extend style functions (arg[1+] merges into arg[0])
_MERGE_GLOBAL_FUNCS = frozenset({
    "merge", "extend", "deepMerge", "deepExtend", "mergeWith",
    "defaults", "defaultsDeep", "mixin",
})
_MERGE_ROOTS = frozenset({"_", "lodash", "$", "jQuery", "deepmerge"})
_MERGE_METHODS = frozenset({
    "merge", "extend", "mergeWith", "defaults", "defaultsDeep", "assign", "mixin",
})


_JQUERY_RECEIVER_RE = _re.compile(r"(?:^|\.)\$\w*(?:\.|$|\()|^(?:\$|jQuery)\(")


def _sql_receiver_plausible(obj_node, has_db_lib: bool) -> bool:
    """`.query()` / `.execute()` / `.run()` / `.all()` are generic names: `activitypub.helpers.query(h)`,
    `$.run(...)`.  Treat the call as SQL only with evidence: a database-looking receiver name, or a file that
    loads a database library."""
    return has_db_lib or receiver_looks_like_db(obj_node.text.decode(errors="replace"))


def _is_jquery_receiver(obj_node) -> bool:
    """`$el.find(sel)`, `this.$body.find(sel)`, `$(x).filter(...)`: a jQuery selection, whose
    find/filter/... take selectors, not MongoDB queries."""
    return bool(_JQUERY_RECEIVER_RE.search(obj_node.text.decode(errors="replace")))


# Cheap pre-check: a file that never mentions a request / DOM source cannot have a direct
# `exec(req.body.x)`-style flow, so the sink pass can be skipped for it.
_SOURCE_HINT_RE = _re.compile(
    r"\b(?:req|request|ctx|event)\.(?:\w+)|\blocation\.|\bdocument\.|\bwindow\.(?:name|location)"
    r"|localStorage|sessionStorage|URLSearchParams|searchParams"
)

_REGEX_RECEIVER_RE = _re.compile(
    r"^(?:/.*/[a-z]*|new\s+RegExp\(.*\)"
    r"|(?:\w+\.)*(?:re|rx|reg|regex|regexp|RegExp|pattern|matcher)\d*"
    r"|(?:\w+\.)*\w+(?:Re|RE|Regex|RegExp|Pattern|_re|_regex|_pattern))$",
    _re.DOTALL,
)


def _is_regex_receiver(obj_node) -> bool:
    """`/x/.exec(s)`, `new RegExp(p).exec(s)`, `regex.exec(s)`: RegExp.prototype.exec matches a
    string, it does not run a command."""
    return bool(_REGEX_RECEIVER_RE.match(obj_node.text.decode(errors="replace").strip()))


_SQLITE_IMPORT_RE = _re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"](?:sqlite3?|better-sqlite3)['"]""")
_MATHJS_IMPORT_RE = _re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"]mathjs(?:/[^'"]*)?['"]""")
_VM_IMPORT_RE = _re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"](?:node:)?vm2?['"]""")
_SAFE_EVAL_IMPORT_RE = _re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"](?:safe-eval|static-eval)['"]""")
_LIBXML_IMPORT_RE = _re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"]libxmljs2?['"]""")
_NOENT_TRUE_RE = _re.compile(r"""\bnoent['"]?\s*:\s*true\b""")
_SQL_WORD_RE = _re.compile(r"\b(?:select|insert|update|delete|where|from|values|set|order\s+by)\b", _re.IGNORECASE)
_VM_RUN_METHODS = frozenset({"runInNewContext", "runInThisContext", "runInContext", "compileFunction"})
_SAFE_EVAL_NAMES = frozenset({"safeEval", "staticEval", "evaluate"})
_JS_FUNCTION_TYPES = frozenset({
    "function_declaration", "function_expression", "function", "arrow_function",
    "method_definition", "generator_function_declaration", "generator_function",
})


def _enclosing_function(node):
    cur = node.parent
    while cur is not None and cur.type not in _JS_FUNCTION_TYPES:
        cur = cur.parent
    return cur


def _function_param_names(fn) -> set[str]:
    params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
    if params is None:
        return set()
    if params.type == "identifier":
        return {params.text.decode("utf-8", errors="replace")}
    out: set[str] = set()
    for p in params.named_children:
        cur = p
        if cur.type in ("required_parameter", "optional_parameter"):
            cur = cur.child_by_field_name("pattern") or (cur.named_children[0] if cur.named_children else cur)
        if cur.type == "assignment_pattern":
            cur = cur.child_by_field_name("left") or cur
        if cur.type == "identifier":
            out.add(cur.text.decode("utf-8", errors="replace"))
    return out


def _local_declared_value(fn, name: str):
    """The initialiser of `const/let/var <name> = <value>` declared inside function *fn* (or None)."""
    for n in _walk(fn):
        if n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            if nm is not None and nm.type == "identifier" and nm.text.decode("utf-8", errors="replace") == name:
                return n.child_by_field_name("value")
    return None


def _operand_uses_param(node, params: set[str]) -> bool:
    node = _unwrap(node)
    if node.type == "identifier":
        return node.text.decode("utf-8", errors="replace") in params
    if node.type == "member_expression":
        chain = _member_chain(node)
        return bool(chain) and chain[0] in params
    return False


def _sql_string_built_from_param(expr, params: set[str]) -> bool:
    """`"SELECT ... '" + username + "'"` or a template literal with `${param}`, where the literal text reads
    as SQL and a bare function parameter (or a property of one) is spliced into it."""
    expr = _unwrap(expr)
    literal_text: list[str] = []
    spliced: list = []
    if expr.type == "template_string":
        for c in expr.named_children:
            if c.type == "template_substitution":
                spliced.extend(c.named_children)
            else:
                literal_text.append(c.text.decode("utf-8", errors="replace"))
    elif expr.type == "binary_expression":
        stack = [expr]
        while stack:
            n = _unwrap(stack.pop())
            if n.type == "binary_expression":
                op = n.child_by_field_name("operator")
                if op is None or op.text != b"+":
                    return False
                stack.append(n.child_by_field_name("left"))
                stack.append(n.child_by_field_name("right"))
            elif n.type == "string":
                literal_text.append(n.text.decode("utf-8", errors="replace"))
            elif n.type == "template_string":
                literal_text.append(n.text.decode("utf-8", errors="replace"))
            else:
                spliced.append(n)
    else:
        return False
    if not _SQL_WORD_RE.search(" ".join(literal_text)):
        return False
    return any(_operand_uses_param(x, params) for x in spliced)


def _dal_param_sql(first_arg) -> bool:
    fn = _enclosing_function(first_arg)
    if fn is None:
        return False
    params = _function_param_names(fn)
    if not params:
        return False
    expr = _unwrap(first_arg)
    if expr.type == "identifier":
        expr = _local_declared_value(fn, expr.text.decode("utf-8", errors="replace"))
        if expr is None:
            return False
    return _sql_string_built_from_param(expr, params)


def _sql_extra_method_plausible(prop: str, obj_node, has_sqlite_lib: bool, is_ts: bool = False) -> bool:
    """Method names beyond query/execute/run that are SQL only on a specific driver: sqlite3 `get`/`each`/`exec`,
    better-sqlite3 `exec`, Prisma `$queryRawUnsafe`/`$executeRawUnsafe`."""
    if prop in ("$queryRawUnsafe", "$executeRawUnsafe"):
        return not is_ts  # TypeScript files: the TS analyzer already reports Prisma raw-unsafe calls
    text = obj_node.text.decode("utf-8", errors="replace")
    if prop == "exec":
        return (has_sqlite_lib or receiver_looks_like_db(text)) and not _re.search(r"child_process|\bcp\b|\bshell\b", text)
    if prop in ("get", "each"):
        return has_sqlite_lib and receiver_looks_like_db(text)
    return False


_SEQUELIZE_IMPORT_RE = _re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"]sequelize(?:-typescript)?['"]|\bsequelize\.define\(""")
_SEQUELIZE_OPTION_KEYS = frozenset({"where", "include", "attributes", "order", "limit", "offset", "raw", "transaction"})


def _is_sequelize_options_arg(args_node) -> bool:
    """`Model.findOne({ where: { id: x } })`: Sequelize query options.  `where` is bound as a
    parameter, so request data inside it is not a MongoDB operator document."""
    named = args_node.named_children
    if not named or named[0].type != "object":
        return False
    for pair in named[0].named_children:
        if pair.type != "pair":
            continue
        key = pair.child_by_field_name("key")
        if key is not None and key.text.decode(errors="replace").strip("'\"") in _SEQUELIZE_OPTION_KEYS:
            return True
    return False


def _starts_with_local_path(args_node) -> bool:
    """`res.redirect('/app/' + id)` / res.redirect(`/app/${id}`): the leading local path literal
    (not `//host`) fixes scheme and host, so the request value cannot move the redirect off-site."""
    named = args_node.named_children
    if not named:
        return False
    node = named[0]
    while node.type == "binary_expression" and node.child_by_field_name("left") is not None:
        op = node.child_by_field_name("operator")
        if op is None or op.text != b"+":
            return False
        node = node.child_by_field_name("left")
    if node.type not in ("string", "template_string"):
        return False
    text = node.text.decode(errors="replace")[1:]
    return text.startswith("/") and not text.startswith(("//", "/" + chr(92)))


def _redirect_target_guarded(call_node, args_node) -> bool:
    """`if (!next.startsWith('/') || next.startsWith('//')) return res.redirect('/'); res.redirect(next)`
    (or the same test as a positive `if (...) res.redirect(next)`): the redirect target is a variable
    that an enclosing / preceding `if` restricts to a same-origin path (leading `/` and not `//`)."""
    named = args_node.named_children
    if len(named) < 1 or named[0].type != "identifier":
        return False
    name = _re.escape(named[0].text.decode(errors="replace"))
    one_slash = _re.compile(name + r"\s*(?:\.startsWith\(\s*['\"]/['\"]\s*\)|\[\s*0\s*\]\s*[=!]==?\s*['\"]/['\"]|\.charAt\(\s*0\s*\)\s*[=!]==?\s*['\"]/['\"])")
    two_slash = _re.compile(name + r"\s*(?:\.startsWith\(\s*['\"]//['\"]\s*\)|\[\s*1\s*\]\s*[=!]==?\s*['\"]/['\"]|\.charAt\(\s*1\s*\)\s*[=!]==?\s*['\"]/['\"])")

    def _tests_same_origin(cond: str) -> bool:
        return bool(one_slash.search(cond) and two_slash.search(cond))

    node = call_node
    while node is not None and node.type not in ("function_declaration", "arrow_function", "function_expression",
                                                 "function", "method_definition", "program"):
        parent = node.parent
        if parent is not None and parent.type == "if_statement":
            cond = parent.child_by_field_name("condition")
            if cond is not None and node is not cond and _tests_same_origin(cond.text.decode(errors="replace")):
                return True
        if parent is not None:
            for sib in parent.named_children:
                if sib.start_byte >= node.start_byte:
                    break
                if sib.type == "if_statement":
                    cond = sib.child_by_field_name("condition")
                    body = sib.child_by_field_name("consequence")
                    if (cond is not None and body is not None and _tests_same_origin(cond.text.decode(errors="replace"))
                            and _re.search(r"\b(?:return|throw)\b", body.text.decode(errors="replace"))):
                        return True
        node = parent
    return False


def _first_arg_is_request_object(args_node) -> bool:
    """`api.users.deleteMany(req, body)`: an application-layer function that takes the request
    itself first is not a MongoDB driver call, whose first argument is the filter document."""
    named = args_node.named_children
    return bool(named) and named[0].type == "identifier" and named[0].text in (b"req", b"request")


def _is_jquery_non_recursive_merge(obj_root: str, prop: str, arg_list: list) -> bool:
    """`$.merge(a, b)` concatenates arrays and a shallow `$.extend(target, src)` only copies own
    properties onto `target`: neither reaches Object.prototype. Only the recursive form
    `$.extend(true, ...)` is a prototype-pollution sink (old jQuery)."""
    if obj_root not in ("$", "jQuery"):
        return False
    if prop == "merge":
        return True
    if prop == "extend":
        return not (arg_list and arg_list[0].text.decode(errors="replace") == "true")
    return False


# DOM XSS: assignment sinks where LHS property causes script execution
_DOM_ASSIGN_SINKS = frozenset({"innerHTML", "outerHTML", "srcdoc"})
# DOM redirect: assignment to location.href / location causes navigation
_DOM_LOCATION_ASSIGN = frozenset({"href", "replace"})
# DOM write call sinks
_DOM_WRITE_METHODS = frozenset({"write", "writeln"})

# ── ReDoS detection ────────────────────────────────────────────────────────────
# Detect nested quantifiers: a group containing a quantifier wrapped in an outer
# quantifier — the classic exponential-backtracking pattern e.g. (a+)+ or (a*b*)+
# We match on the raw regex source string (not the AST), which is simpler and safe.

# Pattern 1: group with inner quantifier, followed by outer quantifier
#   e.g.  (a+)+  ([a-z]+\s*)+  (\w*:\w*)+
_REDOS_NESTED = _re.compile(
    r'(?<![\\])'      # not escaped
    r'\('             # open group
    r'(?:[^()\\]|\\.)*'  # group content (non-nested, handles escape seqs)
    r'(?:[+*]|\{[0-9]+,[0-9]*\})'  # inner quantifier
    r'(?:[^()\\]|\\.)*'
    r'\)'             # close group
    r'(?:[+*]|\{[0-9]+,\})'  # outer quantifier (unbounded: `?` repeats once, not exponential)
)

# Pattern 2: alternation inside a group with outer quantifier AND overlapping alternatives
#   e.g.  (a|ab)+  (ab|b)+  (\d|\d\d)+
_REDOS_ALTERNATION = _re.compile(
    r'\('
    r'([^()|\\]+)'    # first alternative (simple, no nesting)
    r'\|'
    r'([^()|\\]+)'    # second alternative
    r'\)'
    r'[+*]'
)


def _is_safe_alternation_group(group_str: str) -> bool:
    """Return True if group_str is a (?:A|B) where A and B have mutually exclusive first chars.

    Catches the common tokenizer pattern  (?:"[^"]*"|[^\\s"])+  where the
    quoted-string alternative starts with `"` and the fallback class excludes `"`,
    making catastrophic backtracking impossible even though `[^"]*` has an inner `*`.
    """
    if not group_str.startswith("(?:"):
        return False

    inner_with_tail = group_str[3:]
    paren_pos = inner_with_tail.rfind(")")
    if paren_pos == -1:
        return False
    inner = inner_with_tail[:paren_pos]

    # Locate top-level `|` (skip pipes inside nested groups or character classes)
    depth = 0
    in_class = False
    pipe_positions: list[int] = []
    for i, ch in enumerate(inner):
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif not in_class:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "|" and depth == 0:
                pipe_positions.append(i)

    if len(pipe_positions) != 1:
        return False

    pipe = pipe_positions[0]
    a1, a2 = inner[:pipe], inner[pipe + 1:]

    def _first(s: str) -> str:
        s = s.lstrip()
        if not s:
            return ""
        if s[0] == "[":
            end = s.find("]", 1)
            return s[: end + 1] if end != -1 else s
        if s[0] == "\\":
            return s[:2] if len(s) >= 2 else s
        return s[0]

    c1, c2 = _first(a1), _first(a2)

    # literal char on one side, negated class [^...] on the other that excludes it
    if len(c1) == 1 and c1 != "\\" and c2.startswith("[^") and c1 in c2:
        return True
    if len(c2) == 1 and c2 != "\\" and c1.startswith("[^") and c2 in c1:
        return True

    return False


def _is_redos_pattern(pattern_src: str) -> str | None:
    """Return a short description if *pattern_src* has a ReDoS-risky construct, else None.

    Checks nested quantifiers (highest confidence) and ambiguous alternation.
    Returns the matched snippet so the finding description is concrete.
    """
    for m in _REDOS_NESTED.finditer(pattern_src):
        # Skip safe tokenizer patterns like (?:"[^"]*"|[^\\s"])+ where alternation
        # branches have mutually exclusive first characters (no ambiguous backtracking),
        # and `(X+\.)+` where a literal that X cannot match delimits every iteration.
        if _is_safe_alternation_group(m.group()) or is_delimited_repetition(m.group()):
            continue
        return f"nested quantifier: {m.group()!r}"

    m = _REDOS_ALTERNATION.search(pattern_src)
    if m:
        a1, a2 = m.group(1), m.group(2)
        # Only flag when alternatives share a common prefix (overlap) or one contains the other
        min_len = min(len(a1), len(a2))
        if min_len > 0 and (a1[:min_len] == a2[:min_len] or a1 in a2 or a2 in a1):
            return f"ambiguous alternation: {m.group()!r}"

    return None


def _emit(
    findings: list[Finding],
    seen: set[tuple],
    file_path: str,
    line: int,
    lines: list[str],
    repo_url: str,
    vuln_type: VulnType,
    severity: Severity,
    rule_id: str,
    desc: str,
) -> None:
    key = (rule_id, line)
    if key in seen:
        return
    seen.add(key)
    content = lines[line - 1].strip() if 0 < line <= len(lines) else ""
    findings.append(Finding(
        vuln_type=vuln_type,
        severity=severity,
        file_path=file_path,
        line_number=line,
        line_content=content,
        description=desc,
        rule_id=rule_id,
        repo_url=repo_url,
        snippet="\n".join(
            lines[max(0, line - 3): min(len(lines), line + 2)]
        ),
    ))


def _check_redos(
    root,
    file_path: str,
    lines: list[str],
    repo_url: str,
) -> list[Finding]:
    """Scan all regex literals for catastrophic backtracking patterns (no taint needed)."""
    findings: list[Finding] = []
    seen: set[tuple] = set()
    for node in _walk(root):
        if node.type != "regex":
            continue
        # Extract pattern text from /pattern/flags — strip leading/trailing slashes + flags
        full = node.text.decode("utf-8", errors="replace") if node.text else ""
        if full.startswith("/") and full.count("/") >= 2:
            last_slash = full.rfind("/")
            src = full[1:last_slash]
        else:
            # Fallback: try pattern field or first named child
            pn = node.child_by_field_name("pattern")
            if pn is None and node.named_children:
                pn = node.named_children[0]
            src = pn.text.decode("utf-8", errors="replace") if pn else ""
        if not src:
            continue
        issue = _is_redos_pattern(src)
        if issue:
            line = node.start_point[0] + 1
            _emit(findings, seen, file_path, line, lines, repo_url,
                  VulnType.REDOS, Severity.MEDIUM,
                  "JSAST-REDOS-001",
                  f"Regex with catastrophic backtracking risk — {issue}")
    return findings


def _check_sinks(
    root,
    state: _JSTaintState,
    file_path: str,
    lines: list[str],
    repo_url: str,
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple] = set()
    has_db_lib = file_loads_db_library(lines)
    uses_sequelize = any(_SEQUELIZE_IMPORT_RE.search(ln) for ln in lines)
    is_ts = file_path.endswith((".ts", ".tsx", ".mts", ".cts"))
    has_sqlite_lib = any(_SQLITE_IMPORT_RE.search(ln) for ln in lines)
    has_mathjs = any(_MATHJS_IMPORT_RE.search(ln) for ln in lines)
    has_vm = any(_VM_IMPORT_RE.search(ln) for ln in lines)
    has_safe_eval = any(_SAFE_EVAL_IMPORT_RE.search(ln) for ln in lines)
    has_libxml = any(_LIBXML_IMPORT_RE.search(ln) for ln in lines)

    def tainted_args(args_node) -> list:
        return [c for c in args_node.named_children if state.is_tainted_node(c)]

    for node in _walk(root):
        line = node.start_point[0] + 1

        # ── DOM XSS: el.innerHTML = tainted, location.href = tainted ─────────
        if node.type == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None and lhs.type == "member_expression":
                prop_n = lhs.child_by_field_name("property")
                obj_n = lhs.child_by_field_name("object")
                if prop_n is not None:
                    prop = prop_n.text.decode("utf-8", errors="replace")
                    rhs_u = _unwrap(rhs)
                    if prop in _DOM_ASSIGN_SINKS and (
                        state.is_tainted_node(rhs_u) or _is_request_source(rhs_u)
                    ):
                        _emit(findings, seen, file_path, line, lines, repo_url,
                              VulnType.XSS, Severity.HIGH,
                              "JSAST-DOMXSS-001",
                              f"User-controlled data assigned to .{prop} — DOM-based XSS risk")
                    elif prop in _DOM_LOCATION_ASSIGN:
                        obj_chain = _member_chain(obj_n) if obj_n else []
                        if obj_chain and obj_chain[0] == "location" and (
                            state.is_tainted_node(rhs_u) or _is_request_source(rhs_u)
                        ):
                            _emit(findings, seen, file_path, line, lines, repo_url,
                                  VulnType.OPEN_REDIRECT, Severity.MEDIUM,
                                  "JSAST-DOMXSS-002",
                                  "User-controlled URL assigned to location.href — client-side open redirect")
            continue

        # ── new Function(tainted) ───────────────────────────────────────────
        if node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            args = node.child_by_field_name("arguments")
            if (
                ctor is not None
                and ctor.type == "identifier"
                and ctor.text.decode() == "Function"
                and args is not None
                and tainted_args(args)
            ):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.COMMAND_INJECTION, Severity.CRITICAL,
                      "JSAST-EVAL-001",
                      "User-controlled data flows into new Function() — arbitrary code execution")
            elif (
                has_vm and ctor is not None and args is not None and tainted_args(args)
                and (_member_chain(ctor) == ["vm", "Script"] or (ctor.type == "identifier" and ctor.text == b"Script"))
            ):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.COMMAND_INJECTION, Severity.CRITICAL,
                      "JSAST-EVAL-001",
                      "User-controlled data flows into new vm.Script() — arbitrary code execution")
            continue

        if node.type != "call_expression":
            continue

        func_node = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func_node is None or args_node is None:
            continue

        # ── Global function calls ─────────────────────────────────────────
        if func_node.type == "identifier":
            fname = func_node.text.decode()

            if fname == "eval" and tainted_args(args_node):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.COMMAND_INJECTION, Severity.CRITICAL,
                      "JSAST-EVAL-001",
                      "User-controlled data flows into eval() — arbitrary code execution")

            elif fname in _SAFE_EVAL_NAMES and (has_safe_eval or (has_mathjs and fname == "evaluate")) and tainted_args(args_node):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.COMMAND_INJECTION, Severity.CRITICAL,
                      "JSAST-EVAL-001",
                      f"User-controlled data flows into {fname}() — arbitrary expression evaluation")

            elif fname in _CMD_GLOBAL_SINKS and tainted_args(args_node):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.COMMAND_INJECTION, Severity.CRITICAL,
                      "JSAST-CMD-001",
                      f"User-controlled data flows into {fname}() — OS command injection risk")

            elif fname in _SSRF_GLOBAL and tainted_args(args_node):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.SSRF, Severity.HIGH,
                      "JSAST-SSRF-001",
                      "User-controlled URL flows into fetch() — SSRF risk")

            # Prototype pollution: merge(target, tainted), deepMerge(obj, tainted)
            elif fname in _MERGE_GLOBAL_FUNCS:
                arg_list = list(args_node.named_children)
                if len(arg_list) >= 2 and any(state.is_tainted_node(a) for a in arg_list[1:]):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.PROTOTYPE_POLLUTION, Severity.HIGH,
                          "JSAST-PROTO-001",
                          f"User-controlled data flows into {fname}() — prototype pollution risk")

        # ── Member call expressions ───────────────────────────────────────
        elif func_node.type == "member_expression":
            obj_node = func_node.child_by_field_name("object")
            prop_node = func_node.child_by_field_name("property")
            if obj_node is None or prop_node is None:
                continue
            prop = prop_node.text.decode("utf-8", errors="replace")
            obj_chain = _member_chain(obj_node)
            obj_root = obj_chain[0] if obj_chain else ""

            # Code injection: mathjs.eval / math.evaluate, vm.runIn*Context, safe-eval style evaluators
            if ((has_mathjs and prop in ("eval", "evaluate"))
                    or (has_vm and obj_root == "vm" and prop in _VM_RUN_METHODS)):
                if tainted_args(args_node):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.COMMAND_INJECTION, Severity.CRITICAL,
                          "JSAST-EVAL-001",
                          f"User-controlled data flows into {obj_root}.{prop}() — arbitrary code execution")
                continue

            # XXE: libxmljs.parseXml / parseXmlString with entity substitution (noent: true)
            if has_libxml and prop in ("parseXml", "parseXmlString", "parseXmlAsync"):
                _xargs = list(args_node.named_children)
                if (len(_xargs) >= 2 and _NOENT_TRUE_RE.search(_xargs[1].text.decode("utf-8", errors="replace"))
                        and state.is_tainted_node(_xargs[0])):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.XXE, Severity.HIGH,
                          "JSAST-XXE-001",
                          f"User-controlled XML parsed by libxmljs .{prop}() with noent: true — XXE (external entity expansion)")
                continue

            # SQL injection
            if ((prop in _SQL_METHOD_SINKS and _sql_receiver_plausible(obj_node, has_db_lib))
                    or (prop in _SQL_EXTRA_METHOD_SINKS and _sql_extra_method_plausible(prop, obj_node, has_sqlite_lib, is_ts))):
                named = list(args_node.named_children)
                t_args = tainted_args(args_node)
                has_tainted = bool(t_args)
                if not has_tainted and named:
                    # Also check template/concat in first arg
                    first = named[0]
                    has_tainted = (
                        (first.type == "template_string" and state.is_tainted_node(first))
                        or (first.type == "binary_expression" and state.is_tainted_node(first))
                    )
                if has_tainted:
                    # Skip parameterized queries: .query(sql, [params])
                    if len(named) >= 2 and named[1].type == "array":
                        pass
                    else:
                        _emit(findings, seen, file_path, line, lines, repo_url,
                              VulnType.SQL_INJECTION, Severity.HIGH,
                              "JSAST-SQL-001",
                              f"User-controlled data flows into .{prop}() — SQL injection risk")
                elif (named and not (len(named) >= 2 and named[1].type == "array")
                      and prop in _SQL_METHOD_SINKS and _dal_param_sql(named[0])):
                    # data-access helper: the SQL text is built from the helper's own parameter, which callers
                    # fill from request data (cross-file); weaker evidence than a direct request source.
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.SQL_INJECTION, Severity.MEDIUM,
                          "JSAST-SQL-002",
                          f"SQL text for .{prop}() is built by concatenation from a function parameter — "
                          "SQL injection if callers pass request data; use placeholders with a values array")

            # fs operations
            elif obj_root in ("fs", "fsPromises", "fsp") and prop in _FS_SINKS:
                if tainted_args(args_node):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.PATH_TRAVERSAL, Severity.HIGH,
                          "JSAST-PATH-001",
                          f"User-controlled path flows into fs.{prop}() — path traversal risk")

            # path.join / resolve
            elif obj_root == "path" and prop in ("join", "resolve", "normalize"):
                if tainted_args(args_node):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.PATH_TRAVERSAL, Severity.MEDIUM,
                          "JSAST-PATH-002",
                          f"User-controlled path in path.{prop}() — verify within allowed root")

            # Response output (XSS)
            elif obj_root in ("res", "response") and prop in _RES_SINKS:
                # res.render(view, data): the template engine escapes `data`; only the view
                # name (first argument) is a sink.
                _sink_args = args_node.named_children[:1] if prop == "render" else args_node.named_children
                if any(state.is_tainted_node(x) for x in _sink_args):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.XSS, Severity.HIGH,
                          "JSAST-XSS-001",
                          f"User-controlled data in res.{prop}() — XSS risk if Content-Type is text/html")

            # Open redirect: res.redirect(tainted_url)
            elif obj_root in ("res", "response") and prop == "redirect":
                if (tainted_args(args_node) and not _starts_with_local_path(args_node)
                        and not _redirect_target_guarded(node, args_node)):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.OPEN_REDIRECT, Severity.MEDIUM,
                          "JSAST-REDIR-001",
                          "User-controlled URL in res.redirect() — open redirect risk")

            # NoSQL injection: collection.find(tainted), db.users.findOne(tainted)
            elif (prop in _NOSQL_METHOD_SINKS and tainted_args(args_node)
                  and not _is_jquery_receiver(obj_node)
                  and not _first_arg_is_request_object(args_node)
                  and not uses_sequelize
                  and not _is_sequelize_options_arg(args_node)):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.NOSQL_INJECTION, Severity.HIGH,
                      "JSAST-NOSQL-001",
                      f"User-controlled data flows into .{prop}() — NoSQL injection risk")

            # Log injection: console.log(tainted), logger.error(tainted)
            elif obj_root in _LOG_ROOTS and prop in _LOG_METHODS:
                if tainted_args(args_node):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.LOG_INJECTION, Severity.LOW,
                          "JSAST-LOG-001",
                          f"User-controlled data flows into {obj_root}.{prop}() — log injection risk")

            # SSRF via axios / http / superagent / etc.
            elif (
                (obj_root in _SSRF_OBJS or obj_root in _HTTP_OBJS)
                and prop in _SSRF_METHODS
                and tainted_args(args_node)
            ):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.SSRF, Severity.HIGH,
                      "JSAST-SSRF-001",
                      f"User-controlled URL flows into {obj_root}.{prop}() — SSRF risk")

            # child_process method on object: cp.exec(tainted)
            elif (prop in _CMD_GLOBAL_SINKS and tainted_args(args_node)
                  and not (prop == "exec" and _is_regex_receiver(obj_node))):
                _emit(findings, seen, file_path, line, lines, repo_url,
                      VulnType.COMMAND_INJECTION, Severity.CRITICAL,
                      "JSAST-CMD-001",
                      f"User-controlled data flows into .{prop}() — OS command injection risk")

            # SSTI: ejs.render(tainted), pug.render(tainted), _.template(tainted), …
            elif obj_root in _SSTI_ROOTS and prop in _SSTI_RENDER_METHODS:
                if tainted_args(args_node):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.SSTI, Severity.CRITICAL,
                          "JSAST-SSTI-001",
                          f"User-controlled data flows into {obj_root}.{prop}() — SSTI risk")

            # Prototype pollution: _.merge(target, tainted), Object.assign(target, tainted)
            elif ((obj_root in _MERGE_ROOTS and prop in _MERGE_METHODS)
                  or (obj_root == "Object" and prop == "assign")):
                arg_list = list(args_node.named_children)
                if (len(arg_list) >= 2 and any(state.is_tainted_node(a) for a in arg_list[1:])
                        and not _is_jquery_non_recursive_merge(obj_root, prop, arg_list)):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.PROTOTYPE_POLLUTION, Severity.HIGH,
                          "JSAST-PROTO-001",
                          f"User-controlled data flows into {obj_root}.{prop}() — prototype pollution risk")

            # DOM XSS: document.write(tainted), document.writeln(tainted)
            elif obj_root == "document" and prop in _DOM_WRITE_METHODS:
                if tainted_args(args_node):
                    _emit(findings, seen, file_path, line, lines, repo_url,
                          VulnType.XSS, Severity.HIGH,
                          "JSAST-DOMXSS-001",
                          f"User-controlled data flows into document.{prop}() — DOM-based XSS risk")

    return findings


# ── Cross-file export / import resolution ────────────────────────────────────


def _collect_rhs_tainted(node, tainted_funcs: set[str], out: set[str]) -> None:
    """Collect tainted function names from the RHS of a module.exports = ... assignment."""
    if node.type == "object":
        for prop in node.named_children:
            if prop.type == "pair":
                key = prop.child_by_field_name("key")
                val = prop.child_by_field_name("value")
                if val and val.type == "identifier":
                    vname = val.text.decode("utf-8", errors="replace")
                    if vname in tainted_funcs:
                        kname = key.text.decode("utf-8", errors="replace") if key else vname
                        out.add(kname)
            elif prop.type == "shorthand_property_identifier":
                name = prop.text.decode("utf-8", errors="replace")
                if name in tainted_funcs:
                    out.add(name)
            elif prop.type == "method_definition":
                name_node = prop.child_by_field_name("name")
                if name_node:
                    name = name_node.text.decode("utf-8", errors="replace")
                    if name in tainted_funcs:
                        out.add(name)
    elif node.type == "identifier":
        name = node.text.decode("utf-8", errors="replace")
        if name in tainted_funcs:
            out.add("default")


def _find_js_exports(root, tainted_funcs: set[str]) -> set[str]:
    """Return exported function names (from tainted_funcs) for this file."""
    exported: set[str] = set()
    for node in _walk(root):
        if node.type == "export_statement":
            is_default = any(
                not c.is_named and c.text == b"default" for c in node.children
            )
            for child in node.named_children:
                if child.type in ("function_declaration", "generator_function_declaration"):
                    name_node = child.child_by_field_name("name")
                    if name_node:
                        name = name_node.text.decode("utf-8", errors="replace")
                        if name in tainted_funcs:
                            exported.add(name)
                elif child.type in ("lexical_declaration", "variable_declaration"):
                    for decl in child.named_children:
                        if decl.type == "variable_declarator":
                            n = decl.child_by_field_name("name")
                            if n and n.type == "identifier":
                                name = n.text.decode("utf-8", errors="replace")
                                if name in tainted_funcs:
                                    exported.add(name)
                elif child.type == "export_clause":
                    for spec in child.named_children:
                        if spec.type == "export_specifier":
                            local_node = spec.child_by_field_name("name") or (
                                spec.named_children[0] if spec.named_children else None
                            )
                            if local_node:
                                local = local_node.text.decode("utf-8", errors="replace")
                                if local in tainted_funcs:
                                    alias_node = spec.child_by_field_name("alias")
                                    out_name = (
                                        alias_node.text.decode("utf-8", errors="replace")
                                        if alias_node else local
                                    )
                                    exported.add(out_name)
                elif child.type == "identifier" and is_default:
                    name = child.text.decode("utf-8", errors="replace")
                    if name in tainted_funcs:
                        exported.add("default")

        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                continue
            chain = _member_chain(left)
            if chain[:2] == ["module", "exports"]:
                if len(chain) == 2:
                    _collect_rhs_tainted(right, tainted_funcs, exported)
                elif len(chain) == 3:
                    if chain[2] in tainted_funcs:
                        exported.add(chain[2])
            elif chain[:1] == ["exports"] and len(chain) == 2:
                if chain[1] in tainted_funcs:
                    exported.add(chain[1])
    return exported


def _resolve_js_path(current_file: str, spec: str, all_paths: frozenset[str]) -> "str | None":
    """Resolve a relative import spec to a known project file path (forward-slash normalized)."""
    if not spec.startswith("."):
        return None  # skip node_modules / bare specifiers
    current_dir = current_file.rsplit("/", 1)[0] if "/" in current_file else ""
    joined = (current_dir + "/" + spec) if current_dir else spec
    # Normalize . and ..
    parts: list[str] = []
    for part in joined.split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part and part != ".":
            parts.append(part)
    base = "/".join(parts)
    for ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
        cand = base + ext
        if cand in all_paths:
            return cand
    for idx in ("index.js", "index.ts"):
        cand = base + "/" + idx
        if cand in all_paths:
            return cand
    return None


def _resolve_js_imports(root, file_path: str, cf_ctx: JSCrossFileContext) -> set[str]:
    """Return local names bound to tainted functions imported from other files."""
    result: set[str] = set()
    norm = file_path.replace("\\", "/")
    for node in _walk(root):
        if node.type == "import_statement":
            source = node.child_by_field_name("source")
            if source is None:
                continue
            spec = source.text.decode("utf-8", errors="replace").strip("'\"")
            resolved = _resolve_js_path(norm, spec, cf_ctx.all_paths)
            if resolved is None or resolved not in cf_ctx.tainted_exports:
                continue
            tainted = cf_ctx.tainted_exports[resolved]
            # import_clause is a named child but NOT accessible via field name in
            # tree-sitter's JS grammar — iterate named_children instead.
            clause = next(
                (c for c in node.named_children if c.type == "import_clause"), None
            )
            if clause is None:
                continue
            for child in clause.named_children:
                if child.type == "named_imports":
                    for spec_node in child.named_children:
                        if spec_node.type == "import_specifier":
                            exp_node = spec_node.child_by_field_name("name") or (
                                spec_node.named_children[0] if spec_node.named_children else None
                            )
                            loc_node = spec_node.child_by_field_name("alias") or exp_node
                            if exp_node:
                                exp_name = exp_node.text.decode("utf-8", errors="replace")
                                if exp_name in tainted and loc_node:
                                    result.add(loc_node.text.decode("utf-8", errors="replace"))
                elif child.type == "namespace_import":
                    # import * as h from './m' — add all tainted names directly
                    result.update(tainted - {"default"})
                elif child.type == "identifier":
                    # import f from './m' (default import)
                    if "default" in tainted:
                        result.add(child.text.decode("utf-8", errors="replace"))

        elif node.type == "variable_declarator":
            val = node.child_by_field_name("value")
            if val is None:
                continue
            val_u = _unwrap(val)
            if val_u.type != "call_expression":
                continue
            func = val_u.child_by_field_name("function")
            if func is None or func.text.decode("utf-8", errors="replace") != "require":
                continue
            args = val_u.child_by_field_name("arguments")
            if args is None or not args.named_children:
                continue
            spec = args.named_children[0].text.decode("utf-8", errors="replace").strip("'\"")
            resolved = _resolve_js_path(norm, spec, cf_ctx.all_paths)
            if resolved is None or resolved not in cf_ctx.tainted_exports:
                continue
            tainted = cf_ctx.tainted_exports[resolved]
            name_node = node.child_by_field_name("name")
            if name_node is None:
                continue
            if name_node.type == "object_pattern":
                for prop in name_node.named_children:
                    if prop.type == "shorthand_property_identifier_pattern":
                        pname = prop.text.decode("utf-8", errors="replace")
                        if pname in tainted:
                            result.add(pname)
                    elif prop.type == "pair_pattern":
                        key = prop.child_by_field_name("key")
                        alias = prop.child_by_field_name("value")
                        if key:
                            kname = key.text.decode("utf-8", errors="replace")
                            if kname in tainted:
                                local = alias.text.decode("utf-8", errors="replace") if alias else kname
                                result.add(local)
            elif name_node.type == "identifier":
                # const h = require('./m') — namespace; add all tainted method names
                result.update(tainted - {"default"})
    return result


def collect_js_file(path: str, content: str) -> tuple[str, frozenset[str]] | None:
    """Per-file part of the pre-pass: (normalised path, tainted exported names) or None."""
    if not (_TS_JS_AVAILABLE or _TS_TS_AVAILABLE):
        return None
    is_js = any(path.endswith(e) for e in _JS_AST_EXTS)
    is_ts = any(path.endswith(e) for e in _TS_AST_EXTS)
    if not (is_js or is_ts):
        return None
    try:
        if is_ts:
            if not _TS_TS_AVAILABLE:
                return None
            parser = _tsx_parser if path.endswith(".tsx") else _ts_parser
        else:
            if not _TS_JS_AVAILABLE:
                return None
            parser = _js_parser
        tree = parser.parse(content.encode("utf-8", errors="replace"))
    except Exception:
        return None
    state = _build_taint_state(tree.root_node)
    if not state.tainted_funcs:
        return None
    exported = _find_js_exports(tree.root_node, state.tainted_funcs)
    if not exported:
        return None
    return path.replace("\\", "/"), frozenset(exported)


def merge_js_cross_file_parts(parts, paths) -> JSCrossFileContext:
    """*parts*: collect_js_file() results; *paths*: every scanned file path."""
    all_paths: frozenset[str] = frozenset(
        p.replace("\\", "/") for p in paths
        if any(p.endswith(e) for e in _ALL_JS_TS_EXTS)
    )
    return JSCrossFileContext(tainted_exports=dict(parts), all_paths=all_paths)


def build_js_cross_file_context(all_contents: dict[str, str]) -> JSCrossFileContext:
    """Pre-pass: build export-taint map for all JS/TS files so cross-file callers can seed imports."""
    if not (_TS_JS_AVAILABLE or _TS_TS_AVAILABLE):
        return JSCrossFileContext()
    parts = (collect_js_file(path, content) for path, content in all_contents.items())
    return merge_js_cross_file_parts((p for p in parts if p is not None), all_contents)


# ── Analyzer ──────────────────────────────────────────────────────────────────

def _analyze_with_parser(
    parser, file_path: str, content: str, repo_url: str
) -> list[Finding]:
    """Shared analysis entry point for JS and TS parsers."""
    try:
        tree = parser.parse(content.encode("utf-8", errors="replace"))
    except Exception:
        return []
    lines = content.splitlines()
    results = _check_redos(tree.root_node, file_path, lines, repo_url)
    state = _build_taint_state(tree.root_node)

    # Augment state with cross-file imports: if another file exports a tainted
    # function that this file imports, seed tainted_funcs and re-propagate.
    cf_ctx = _get_js_cf_ctx()
    if cf_ctx and cf_ctx.tainted_exports:
        imported = _resolve_js_imports(tree.root_node, file_path, cf_ctx)
        added = imported - state.tainted_funcs
        if added:
            state.tainted_funcs.update(added)
            for _ in range(4):
                if not _collect_declarations(tree.root_node, state):
                    break

    if (not state.tainted and not state.tainted_funcs and not state.tainted_attrs
            and not _SOURCE_HINT_RE.search(content)
            and not file_loads_db_library(lines)):  # data-access helpers take the request value as a parameter
        return results
    results += _check_sinks(tree.root_node, state, file_path, lines, repo_url)
    return results


class JSASTAnalyzer(BaseAnalyzer):
    """JavaScript AST taint analyzer (tree-sitter-javascript).

    Covers .js / .jsx / .mjs / .cjs.
    """

    supported_extensions = _JS_AST_EXTS

    def analyze(self, file_path: str, content: str, repo_url: str = "") -> list[Finding]:
        if not _TS_JS_AVAILABLE:
            return []
        if not any(file_path.endswith(ext) for ext in _JS_AST_EXTS):
            return []
        return _analyze_with_parser(_js_parser, file_path, content, repo_url)


class TSASTAnalyzer(BaseAnalyzer):
    """TypeScript/TSX AST taint analyzer (tree-sitter-typescript).

    Covers .ts / .tsx — handles TS type annotations, as-expressions,
    non-null assertions, and generic types that trip up the JS parser.
    Reuses all taint collection and sink detection logic from JSASTAnalyzer.
    """

    supported_extensions = _TS_AST_EXTS

    def analyze(self, file_path: str, content: str, repo_url: str = "") -> list[Finding]:
        if not _TS_TS_AVAILABLE:
            return []
        if file_path.endswith(".tsx"):
            parser = _tsx_parser
        elif file_path.endswith(".ts"):
            parser = _ts_parser
        else:
            return []
        return _analyze_with_parser(parser, file_path, content, repo_url)
