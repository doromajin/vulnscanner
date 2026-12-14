"""Java vulnerability analyzer using javalang AST.

Provides taint-aware detection with variable-flow tracking:
  source (request.getParameter) -> local var -> sink (executeQuery)

Falls back gracefully to empty list if javalang is not installed or
the file uses unsupported Java syntax.
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

try:
    import javalang
    import javalang.tree as jt
    _HAS_JAVALANG = True
except ImportError:
    _HAS_JAVALANG = False

from vulnscanner.analyzers.base import BaseAnalyzer
from vulnscanner.analyzers.java_xxe import factory_var as _xxe_factory_var, is_hardened as _xxe_is_hardened, method_region as _xxe_method_region, parses_only_trusted_resource as _xxe_trusted_resource
from vulnscanner.models import Finding, Severity, VulnType


def _load_custom_taint_sources() -> frozenset:
    """Load user-defined any-qualifier taint methods from custom_taint_sources.json.

    Searches for the config file next to this file's package root (i.e. the project
    root two levels up from analyzers/). Silently returns an empty set if the file is
    absent or malformed so the analyzer remains usable without configuration.
    """
    config_path = Path(__file__).parent.parent.parent / "custom_taint_sources.json"
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        entries = data.get("any_qualifier_taint_methods", [])
        return frozenset(e["method"] for e in entries if isinstance(e, dict) and "method" in e)
    except (FileNotFoundError, json.JSONDecodeError, TypeError, KeyError):
        return frozenset()

# ── request source methods ─────────────────────────────────────────────────────

_REQUEST_METHODS = frozenset({
    "getParameter", "getParameterValues", "getParameterMap", "getParameterNames",
    "getHeader", "getHeaders", "getHeaderNames",
    "getInputStream", "getReader",
    "getQueryString", "getPathInfo", "getRequestURI", "getRequestURL",
    "getCookies", "getRemoteAddr", "getAttribute", "getSession",
})

_REQUEST_OBJECTS = frozenset({
    "request", "req", "httpRequest", "servletRequest",
    "httpServletRequest", "hreq", "mreq",
})

# Methods that return user-controlled data regardless of what object they're called on.
# Populated from custom_taint_sources.json — no hardcoded values here.
_ANY_QUALIFIER_TAINT_METHODS = _load_custom_taint_sources()


def _load_receiver_kinds() -> dict:
    """{method: receiver kind} for any-qualifier entries that name a "receiver" provenance."""
    config_path = Path(__file__).parent.parent.parent / "custom_taint_sources.json"
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        return {e["method"]: e["receiver"] for e in data.get("any_qualifier_taint_methods", [])
                if isinstance(e, dict) and "method" in e and e.get("receiver") in ("stream", "resultset")}
    except (FileNotFoundError, json.JSONDecodeError, TypeError, KeyError):
        return {}


# Methods in _ANY_QUALIFIER_TAINT_METHODS that are tainted only when the receiver's provenance
# is known (see _mark_receiver_sources); the rest are tainted on any receiver.
_RECEIVER_KIND_METHODS = _load_receiver_kinds()
_RESULTSET_TYPES = frozenset({"ResultSet", "CachedRowSet", "RowSet", "JdbcRowSet", "WebRowSet",
                              "CallableStatement"})
_RESULT_PRODUCERS = frozenset({"executeQuery", "getResultSet"})

# ── cross-file taint context (thread-local) ────────────────────────────────────

@dataclass
class JavaCrossFileCtx:
    """Indexed method declarations from all Java files in the repo.

    Built once by build_java_cross_file_context() before parallel per-file
    analysis starts, then injected per-worker via set_java_cross_file_context().

    remote_methods maps method_name → [(parsed_tree, file_path)] so that
    _analyze_remote_method() can call _analyze_local_method() on remote trees.

    tainted_callee_params maps method_name → {arg_indices} for methods that
    are called from Spring controllers with @RequestParam/@PathVariable args.
    Used to pre-seed parameter taint in service classes that have no Spring
    annotations of their own.
    """
    remote_methods: dict[str, list[tuple]] = field(default_factory=dict)
    tainted_callee_params: dict[str, set[int]] = field(default_factory=dict)
    # (class_name, method_name) → {param_index → (rule_id, VulnType, Severity, description)}
    sink_registry: dict[str, dict[int, tuple]] = field(default_factory=dict)
    # method_name-only reverse index for variable-qualifier MI lookup (no type inference)
    sink_registry_by_method: dict[str, dict[int, tuple]] = field(default_factory=dict)
    # (class_name, method_name) pairs that are ACTUALLY called with tainted data —
    # used to emit callee-side findings without FPs from always-safe callers.
    callee_taint_sink: set = field(default_factory=set)
    # classname → set of public static field names that are assigned from taint sources
    # (e.g. 68a.data = readLine()).  Used to seed taint when another class reads those fields.
    tainted_static_fields: dict = field(default_factory=dict)
    # (class_b_name, method_name) → [(class_a_name, field_name, rule_id, vuln_type, severity, desc)]
    # Methods that read a tainted static field from class_a and flow it to a direct sink.
    # Used to emit findings in class_a's bad() when it calls (new ClassB()).badSink() (v68a pattern).
    static_consumer_sinks: dict = field(default_factory=dict)
    # method names whose every declaration is a validate-and-return helper (result is clean)
    sanitizing_methods: set = field(default_factory=set)
    # method names that resolve a host name through DNS (directly or via callees)
    dns_resolving_methods: set = field(default_factory=set)
    # ObjectInputStream subclasses whose resolveClass() rejects classes (allow/deny list)
    restricted_ois_classes: set = field(default_factory=set)


_java_cf_local = threading.local()


def build_java_cross_file_context(all_contents: dict[str, str]) -> JavaCrossFileCtx:
    """Pre-parse all .java files and index their MethodDeclarations by name.

    Called once before the thread pool starts so each worker can share the
    read-only context via set_java_cross_file_context().
    """
    if not _HAS_JAVALANG:
        return JavaCrossFileCtx()

    remote_methods: dict[str, list] = {}
    parsed_trees: list[tuple] = []  # (tree, fp) for second pass

    for fp, content in all_contents.items():
        if not fp.endswith(".java"):
            continue
        try:
            tree = javalang.parse.parse(content)
            _mark_receiver_sources(tree)
            for _, method in tree.filter(jt.MethodDeclaration):
                name = method.name
                if name not in remote_methods:
                    remote_methods[name] = []
                remote_methods[name].append((tree, fp))
            parsed_trees.append((tree, fp))
        except Exception:
            pass

    _san_all: set = set()
    _san_bad: set = set()
    for _san_tree, _san_fp in parsed_trees:
        try:
            for _, _san_m in _san_tree.filter(jt.MethodDeclaration):
                if _is_sanitizing_method(_san_m):
                    _san_all.add(_san_m.name)
                else:
                    _san_bad.add(_san_m.name)
        except Exception:
            pass
    _san_all -= _san_bad

    try:
        from vulnscanner.analyzers.deserialization import restricted_ois_classes as _roc
        _ois_restricted = _roc(all_contents)
    except Exception:
        _ois_restricted = set()

    # Methods that resolve host names (InetAddress.getByName ...), transitively through callers.
    _dns_names: set = set()
    _dns_calls: dict = {}
    for _dn_tree, _dn_fp in parsed_trees:
        try:
            for _, _dn_m in _dn_tree.filter(jt.MethodDeclaration):
                _callees = set()
                for _, _dn_c in _dn_m.filter(jt.MethodInvocation):
                    if (_dn_c.member in ("getByName", "getAllByName")
                            and str(_dn_c.qualifier or "").endswith("InetAddress")):
                        _dns_names.add(_dn_m.name)
                    elif _dn_c.member:
                        _callees.add(_dn_c.member)
                _dns_calls.setdefault(_dn_m.name, set()).update(_callees)
        except Exception:
            pass
    for _ in range(6):
        _dn_new = {n for n, cs in _dns_calls.items() if n not in _dns_names and cs & _dns_names}
        if not _dn_new:
            break
        _dns_names |= _dn_new

    # Build a name → [MethodDeclaration, ...] map for fixed-point propagation below.
    method_nodes: dict[str, list] = {}
    for tree, _fp in parsed_trees:
        try:
            for _, method in tree.filter(jt.MethodDeclaration):
                method_nodes.setdefault(method.name, []).append(method)
        except Exception:
            pass

    # (class_name, method_name) → [MethodDeclaration] — O(1) lookup used in the
    # transitive-expansion while-loop below to avoid scanning all parsed_trees per entry.
    _cm_idx: dict[tuple, list] = {}
    for _cmi_tree, _cmi_fp in parsed_trees:
        try:
            for _, _cmi_cls in _cmi_tree.filter(jt.ClassDeclaration):
                for _cmi_m in (_cmi_cls.methods or []):
                    _cm_idx.setdefault((_cmi_cls.name, _cmi_m.name), []).append(_cmi_m)
        except Exception:
            pass

    # Second pass: find controller methods with Spring-annotated params,
    # then record which callee methods are invoked with those tainted params.
    tainted_callee_params: dict[str, set[int]] = {}

    def _propagate_from_method(method, tainted_pnames: set[str]) -> None:
        """Record callee param indices whenever a tainted param is passed as an arg."""
        if _is_validator_method(method):
            return
        try:
            for _, invoc in method.filter(jt.MethodInvocation):
                callee = invoc.member
                if not callee:
                    continue
                for idx, arg in enumerate(invoc.arguments or []):
                    arg_name: str | None = None
                    if isinstance(arg, jt.MemberReference) and not arg.qualifier:
                        arg_name = arg.member
                    if arg_name and arg_name in tainted_pnames:
                        if idx not in tainted_callee_params.get(callee, set()):
                            tainted_callee_params.setdefault(callee, set()).add(idx)
        except Exception:
            pass

    # Seed from Spring-annotated controller params (1-hop)
    for tree, _fp in parsed_trees:
        try:
            for _, method in tree.filter(jt.MethodDeclaration):
                spring_params: set[str] = set()
                for param in (method.parameters or []):
                    for ann in (getattr(param, "annotations", None) or []):
                        if getattr(ann, "name", "") in _SPRING_PARAM_ANNOTATIONS:
                            pname = getattr(param, "name", "")
                            if pname:
                                spring_params.add(pname)
                spring_params.update(_implicit_spring_params(method))
                if spring_params:
                    _propagate_from_method(method, spring_params)
        except Exception:
            pass

    # Seed tainted_callee_params from methods that directly receive user input
    # via request.getParameter() etc. and pass it to callee methods.
    # This enables callee JAST rules when the caller is not a Spring controller.
    for tree, _fp in parsed_trees:
        try:
            for _, method in tree.filter(jt.MethodDeclaration):
                _tv: set[str] = set()
                try:
                    for _, lvd in method.filter(jt.LocalVariableDeclaration):
                        for decl in lvd.declarators:
                            init = decl.initializer
                            if init and _is_request_source(init):
                                _tv.add(decl.name)
                            elif (init and isinstance(init, jt.MethodInvocation)
                                  and _is_any_qualifier_taint(init)):
                                _tv.add(decl.name)
                except Exception:
                    pass
                if _tv:
                    _propagate_from_method(method, _tv)
        except Exception:
            pass

    # Fixed-point transitive propagation (up to 8 hops)
    for _ in range(8):
        changed = False
        snapshot = {k: set(v) for k, v in tainted_callee_params.items()}
        for mname, tainted_indices in snapshot.items():
            for mnode in method_nodes.get(mname, []):
                params = mnode.parameters or []
                tainted_pnames: set[str] = set()
                for idx in tainted_indices:
                    if idx < len(params):
                        pname = getattr(params[idx], "name", "")
                        if pname:
                            tainted_pnames.add(pname)
                if not tainted_pnames:
                    continue
                before = sum(len(v) for v in tainted_callee_params.values())
                _propagate_from_method(mnode, tainted_pnames)
                after = sum(len(v) for v in tainted_callee_params.values())
                if after > before:
                    changed = True
        if not changed:
            break

    # ── Sink registry: discover methods whose params flow to SQL / path sinks ──
    # Phase 1 — direct: param → JDBC call in the same method body.
    sink_registry: dict[str, dict[int, tuple]] = {}

    def _build_method_sink_params(mnode) -> "dict[int, tuple]":
        """Return {param_idx → sink_info} for params that flow to SQL/path sinks."""
        params = mnode.parameters or []
        if not params or not mnode.body:
            return {}
        pbyn: dict[str, int] = {}
        for idx, p in enumerate(params):
            pn = getattr(p, "name", "")
            if pn:
                pbyn[pn] = idx
        if not pbyn:
            return {}
        # Seed all params as tainted, run 3-iteration mini propagation.
        tl: set[str] = set(pbyn)
        for _ in range(3):
            try:
                for _, lvd in mnode.filter(jt.LocalVariableDeclaration):
                    for decl in lvd.declarators:
                        if decl.name not in tl and decl.initializer:
                            init = decl.initializer
                            if _is_tainted(init, tl):
                                tl.add(decl.name)
                            elif (isinstance(init, jt.MemberReference)
                                    and str(init.qualifier or "") in tl
                                    and "." not in str(init.qualifier or "")):
                                # field-insensitive: taintedContainer.field → tainted
                                tl.add(decl.name)
            except Exception:
                pass
            # Also propagate through SE Assignments (var declared null then assigned).
            # e.g.: ByteArrayInputStream x = null; ... x = new ByteArrayInputStream(tainted);
            try:
                for _, se in mnode.filter(jt.StatementExpression):
                    asgn = getattr(se, "expression", None)
                    if not isinstance(asgn, jt.Assignment):
                        continue
                    lhs = asgn.expressionl
                    if not isinstance(lhs, jt.MemberReference) or str(lhs.qualifier or ""):
                        continue
                    vn = lhs.member
                    if vn not in tl and _is_tainted(asgn.value, tl):
                        tl.add(vn)
            except Exception:
                pass
        result: dict[int, tuple] = {}
        # SQL sinks (JDBC execute methods with tainted args)
        try:
            for _, mi in mnode.filter(jt.MethodInvocation):
                if mi.member not in _JDBC_EXEC_METHODS:
                    continue
                if any(_is_tainted(a, tl) for a in (mi.arguments or []) if not _is_bound_arg(a)):
                    for pn, pidx in pbyn.items():
                        if pn in tl:
                            result.setdefault(pidx, (
                                "JAST-SQL-001", VulnType.SQL_INJECTION, Severity.HIGH,
                                f"cross-file: tainted arg passed to {mnode.name}() which"
                                " executes raw SQL — SQL injection; use PreparedStatement",
                            ))
                    break
        except Exception:
            pass
        # Path traversal sinks (File/FileInputStream etc. with tainted arg)
        if not result:
            try:
                for _, cc in mnode.filter(jt.ClassCreator):
                    if _type_name(cc.type) not in _FILE_CLASSES:
                        continue
                    if any(_is_tainted(a, tl) for a in (cc.arguments or [])):
                        for pn, pidx in pbyn.items():
                            if pn in tl:
                                result.setdefault(pidx, (
                                    "JAST-PATH-001", VulnType.PATH_TRAVERSAL, Severity.HIGH,
                                    f"cross-file: tainted arg passed to {mnode.name}() which"
                                    " opens a file — path traversal; validate path",
                                ))
                        break
            except Exception:
                pass
        # XSS sinks: response.getWriter().println/print(tainted_arg)
        # Registered independently — a method could have SQL + XSS sinks simultaneously.
        try:
            # Collect local PrintWriter names from response.getWriter() assignments
            _pw_locals: set = set()
            for _, _pw_lvd in mnode.filter(jt.LocalVariableDeclaration):
                for _pw_decl in _pw_lvd.declarators:
                    _pw_init = _pw_decl.initializer
                    if (isinstance(_pw_init, jt.MethodInvocation)
                            and _pw_init.member == "getWriter"
                            and str(_pw_init.qualifier or "") in _RESPONSE_OBJECTS):
                        _pw_locals.add(_pw_decl.name)
            for _, mi in mnode.filter(jt.MethodInvocation):
                _xss_hit = False
                # Pattern 1: response.getWriter().println(tainted)
                if (mi.member == "getWriter"
                        and str(mi.qualifier or "") in _RESPONSE_OBJECTS):
                    for _xsel in (mi.selectors or []):
                        if (isinstance(_xsel, jt.MethodInvocation)
                                and _xsel.member in _XSS_SINK_METHODS
                                and any(_is_tainted(a, tl) for a in (_xsel.arguments or []))):
                            _xss_hit = True
                            break
                # Pattern 2: writer.println(tainted) where writer = response.getWriter()
                if (not _xss_hit
                        and mi.member in _XSS_SINK_METHODS
                        and str(mi.qualifier or "") in _pw_locals
                        and any(_is_tainted(a, tl) for a in (mi.arguments or []))):
                    _xss_hit = True
                if _xss_hit:
                    for pn, pidx in pbyn.items():
                        if pn in tl:
                            result.setdefault(pidx, (
                                "JAST-XSS-001", VulnType.XSS, Severity.HIGH,
                                f"cross-file: tainted arg passed to {mnode.name}() "
                                "which outputs to HTTP response — reflected XSS; "
                                "encode output with ESAPI or escapeHtml",
                            ))
                    break
        except Exception:
            pass
        return result

    for tree, _fp in parsed_trees:
        try:
            for _, cls in tree.filter(jt.ClassDeclaration):
                for method in (cls.methods or []):
                    sr = _build_method_sink_params(method)
                    if sr:
                        sink_registry.setdefault((cls.name, method.name), {}).update(sr)
        except Exception:
            pass

    # Phase 2 — transitive: if M passes its params to a registry sink, M is also a sink.
    # Precompute each method's call sites ONCE to avoid repeated tree.filter() per hop.
    # _p2_data: (cls, method) → {pbyn, tl, cc_calls, mi_calls}
    # cc_calls: [(cc_type, sel_member, sel_args), ...]
    # mi_calls: [(qualifier, mi_member, mi_args), ...]
    _p2_data: dict[tuple, dict] = {}
    for tree, _fp in parsed_trees:
        try:
            for _, cls in tree.filter(jt.ClassDeclaration):
                for method in (cls.methods or []):
                    params = method.parameters or []
                    if not params or not method.body:
                        continue
                    pbyn2: dict[str, int] = {}
                    for idx2, p2 in enumerate(params):
                        pn2 = getattr(p2, "name", "")
                        if pn2:
                            pbyn2[pn2] = idx2
                    if not pbyn2:
                        continue
                    tl2: set[str] = set(pbyn2)
                    try:
                        for _, lvd in method.filter(jt.LocalVariableDeclaration):
                            for decl in lvd.declarators:
                                if decl.name not in tl2 and decl.initializer:
                                    if _is_tainted(decl.initializer, tl2):
                                        tl2.add(decl.name)
                    except Exception:
                        pass
                    cc_calls: list[tuple] = []
                    try:
                        for _, cc in method.filter(jt.ClassCreator):
                            for sel in (cc.selectors or []):
                                if isinstance(sel, jt.MethodInvocation):
                                    cc_calls.append((_type_name(cc.type), sel.member,
                                                     sel.arguments or []))
                    except Exception:
                        pass
                    mi_calls: list[tuple] = []
                    try:
                        for _, mi in method.filter(jt.MethodInvocation):
                            mi_calls.append((str(mi.qualifier or ""), mi.member,
                                             mi.arguments or []))
                    except Exception:
                        pass
                    _p2_data[(cls.name, method.name)] = {
                        "pbyn": pbyn2, "tl": tl2,
                        "cc": cc_calls, "mi": mi_calls,
                    }
        except Exception:
            pass

    # Build name-only reverse index once per hop (rebuilt after each registry update).
    _direct_sink_names = {mk for (_, mk) in sink_registry}  # methods that contain a sink themselves
    _defining_classes: dict[str, int] = {}
    for _dc_tree, _dc_fp in parsed_trees:
        for _, _dc_cls in _dc_tree.filter(jt.ClassDeclaration):
            for _dc_name in {m.name for m in (_dc_cls.methods or [])}:
                _defining_classes[_dc_name] = _defining_classes.get(_dc_name, 0) + 1
    for _hop in range(4):
        _changed_sr = False
        _sr_keys = set(sink_registry.keys())
        # Reverse index: method_name → merged sink params across all classes
        _sr_by_mn: dict[str, dict] = {}
        for (ck, mk), sv in sink_registry.items():
            _sr_by_mn.setdefault(mk, {}).update(sv)

        for (cls_name, method_name), data in _p2_data.items():
            if (cls_name, method_name) in _sr_keys:
                continue
            pbyn2 = data["pbyn"]
            tl2 = data["tl"]
            new_sr: dict[int, tuple] = {}
            # ClassCreator selectors: (new Foo()).knownSink(param) — class is known.
            for _cc_type, sel_member, sel_args in data["cc"]:
                if (_cc_type, sel_member) not in _sr_keys:
                    continue
                for cpidx, sinfo in sink_registry.get((_cc_type, sel_member), {}).items():
                    if cpidx < len(sel_args) and _is_tainted(sel_args[cpidx], tl2):
                        for pn2, pidx2 in pbyn2.items():
                            if pn2 in tl2:
                                new_sr.setdefault(pidx2, sinfo)
            # Plain MIs: uppercase qualifier → exact (class, method); else name-only index.
            for q, mi_member, mi_args in data["mi"]:
                if mi_member not in _sr_by_mn:
                    continue
                if mi_member in _SQL_EXEC_METHODS and not (q and q[0].isupper()):
                    continue  # execute/query/update: a generic API name, the call site is not identified by name alone
                if (not (q and q[0].isupper())
                        and mi_member not in _direct_sink_names
                        and _defining_classes.get(mi_member, 0) > _NAME_ONLY_MAX_CLASSES):
                    continue  # polymorphic name (populate/save/...): a name alone does not identify the callee
                candidates = (sink_registry.get((q, mi_member), {})
                              if q and q[0].isupper()
                              else _sr_by_mn.get(mi_member, {}))
                for cpidx, sinfo in candidates.items():
                    if cpidx < len(mi_args) and _is_tainted(mi_args[cpidx], tl2):
                        for pn2, pidx2 in pbyn2.items():
                            if pn2 in tl2:
                                new_sr.setdefault(pidx2, sinfo)
            if new_sr:
                _bef = len(sink_registry.get((cls_name, method_name), {}))
                sink_registry.setdefault((cls_name, method_name), {}).update(new_sr)
                if len(sink_registry[(cls_name, method_name)]) > _bef:
                    _changed_sr = True
        if not _changed_sr:
            break

    # Build name-only reverse index for caller-side variable-qualifier lookups.
    sink_registry_by_method: dict[str, dict] = {}
    for (ck, mk), sv in sink_registry.items():
        sink_registry_by_method.setdefault(mk, {}).update(sv)

    # Phase 3 — callee taint sink: find registered-sink methods that are ACTUALLY
    # invoked with tainted data.  Uses a lightweight inline taint check (3 iters,
    # direct sources only) to avoid the cost of _build_method_scope_tainted.
    callee_taint_sink: set = set()
    _sr_keys_p3 = set(sink_registry.keys())
    _sr_method_names_p3 = {mk for (_, mk) in _sr_keys_p3}
    for tree, _fp in parsed_trees:
        try:
            for _, cls in tree.filter(jt.ClassDeclaration):
                for method in (cls.methods or []):
                    # Lightweight taint: direct request/socket sources only, 3 iters.
                    # Handles both LVD initializers AND assignment statements so that
                    # patterns like `data = readerBuffered.readLine()` are captured.
                    _p3_tl: set = set()
                    # Pre-collect ObjectOutputStream var → backing ByteArrayOutputStream var.
                    # Needed to propagate writeObject(tainted) → backing stream tainted.
                    _p3_oos_backing: dict = {}
                    try:
                        for _, _oos_lvd in method.filter(jt.LocalVariableDeclaration):
                            for _oos_d in _oos_lvd.declarators:
                                if not isinstance(_oos_d.initializer, jt.ClassCreator):
                                    continue
                                if _type_name(_oos_d.initializer.type) not in (
                                        "ObjectOutputStream", "ObjectOutput"):
                                    continue
                                _oos_args = _oos_d.initializer.arguments or []
                                if (_oos_args and isinstance(_oos_args[0], jt.MemberReference)
                                        and not _oos_args[0].qualifier):
                                    _p3_oos_backing[_oos_d.name] = _oos_args[0].member
                        for _, _oos_se in method.filter(jt.StatementExpression):
                            _oos_asgn = getattr(_oos_se, "expression", None)
                            if not isinstance(_oos_asgn, jt.Assignment):
                                continue
                            _oos_lhs = _oos_asgn.expressionl
                            if not isinstance(_oos_lhs, jt.MemberReference) or str(_oos_lhs.qualifier or ""):
                                continue
                            _oos_rhs = _oos_asgn.value
                            if not isinstance(_oos_rhs, jt.ClassCreator):
                                continue
                            if _type_name(_oos_rhs.type) not in ("ObjectOutputStream", "ObjectOutput"):
                                continue
                            _oos_cargs = _oos_rhs.arguments or []
                            if (_oos_cargs and isinstance(_oos_cargs[0], jt.MemberReference)
                                    and not _oos_cargs[0].qualifier):
                                _p3_oos_backing[_oos_lhs.member] = _oos_cargs[0].member
                    except Exception:
                        pass
                    try:
                        for _ in range(3):
                            _chg3 = False
                            for _, lvd in method.filter(jt.LocalVariableDeclaration):
                                for decl in lvd.declarators:
                                    if decl.name in _p3_tl:
                                        continue
                                    init = decl.initializer
                                    if init is None:
                                        continue
                                    if _is_request_source(init):
                                        _p3_tl.add(decl.name); _chg3 = True
                                    elif _is_tainted(init, _p3_tl):
                                        _p3_tl.add(decl.name); _chg3 = True
                            for _, se in method.filter(jt.StatementExpression):
                                asgn = getattr(se, "expression", None)
                                # Fix 6: collection.add/put(k, tainted) → collection tainted
                                # Handles variant_72 Vector and variant_74 HashMap.
                                if isinstance(asgn, jt.MethodInvocation):
                                    _se_q = str(asgn.qualifier or "")
                                    if (_se_q and _se_q not in _p3_tl
                                            and asgn.member in _COLLECTION_MUTATE_METHODS):
                                        _se_args = asgn.arguments or []
                                        _val_arg = (_se_args[1] if len(_se_args) >= 2
                                                    else _se_args[0] if _se_args else None)
                                        if _val_arg is not None and (
                                                _is_request_source(_val_arg)
                                                or _is_tainted(_val_arg, _p3_tl)):
                                            _p3_tl.add(_se_q); _chg3 = True
                                    # Fix 12: writeObject(tainted) → qualifier + backing stream tainted
                                    if (_se_q and asgn.member == "writeObject"):
                                        _wo_args = asgn.arguments or []
                                        if _wo_args and (_is_request_source(_wo_args[0])
                                                         or _is_tainted(_wo_args[0], _p3_tl)):
                                            if _se_q not in _p3_tl:
                                                _p3_tl.add(_se_q); _chg3 = True
                                            _p3_back = _p3_oos_backing.get(_se_q)
                                            if _p3_back and _p3_back not in _p3_tl:
                                                _p3_tl.add(_p3_back); _chg3 = True
                                if not isinstance(asgn, jt.Assignment):
                                    continue
                                lhs = asgn.expressionl
                                if not isinstance(lhs, jt.MemberReference):
                                    continue
                                lhs_q = str(lhs.qualifier or "")
                                if lhs_q:
                                    # Fix 3: field-to-object taint: obj.field = tainted → obj
                                    # Handles variant_67 Container: dataContainer.containerOne = data
                                    if lhs_q not in _p3_tl:
                                        rhs3 = asgn.value
                                        if _is_request_source(rhs3) or _is_tainted(rhs3, _p3_tl):
                                            _p3_tl.add(lhs_q); _chg3 = True
                                else:
                                    vn = lhs.member
                                    if vn in _p3_tl:
                                        continue
                                    rhs = asgn.value
                                    if _is_request_source(rhs):
                                        _p3_tl.add(vn); _chg3 = True
                                    elif _is_tainted(rhs, _p3_tl):
                                        _p3_tl.add(vn); _chg3 = True
                            if not _chg3:
                                break
                    except Exception:
                        pass
                    if not _p3_tl:
                        continue
                    # ClassCreator+selector: (new Callee()).badSink(tainted_arg)
                    try:
                        for _, cc in method.filter(jt.ClassCreator):
                            c_cls = _type_name(cc.type)
                            for sel in (cc.selectors or []):
                                if not isinstance(sel, jt.MethodInvocation):
                                    continue
                                if sel.member not in _sr_method_names_p3:
                                    continue
                                _ckey = (c_cls, sel.member)
                                if _ckey not in _sr_keys_p3:
                                    continue
                                _c_reg = sink_registry[_ckey]
                                _c_args = sel.arguments or []
                                for _pidx in _c_reg:
                                    if _pidx < len(_c_args) and _is_tainted(_c_args[_pidx], _p3_tl):
                                        callee_taint_sink.add(_ckey)
                                        break
                    except Exception:
                        pass
                    # Plain MI: Callee.badSink(tainted_arg) with uppercase qualifier
                    try:
                        for _, mi in method.filter(jt.MethodInvocation):
                            if mi.member not in _sr_method_names_p3:
                                continue
                            q = str(mi.qualifier or "")
                            if not q or not q[0].isupper():
                                continue
                            _mkey = (q, mi.member)
                            if _mkey not in _sr_keys_p3:
                                continue
                            _m_reg = sink_registry[_mkey]
                            _m_args = mi.arguments or []
                            for _pidx in _m_reg:
                                if _pidx < len(_m_args) and _is_tainted(_m_args[_pidx], _p3_tl):
                                    callee_taint_sink.add(_mkey)
                                    break
                    except Exception:
                        pass
        except Exception:
            pass

    # Transitive expansion: if (cls, method) is in callee_taint_sink and its body
    # calls another sink_registry method with its registered tainted param, propagate.
    # This handles multi-hop chains: 53a→53b (Phase 3) then 53b→53c→53d (here).
    _cts_changed = True
    while _cts_changed:
        _cts_changed = False
        for (_cts_cls, _cts_mname) in list(callee_taint_sink):
            _cts_sr = sink_registry.get((_cts_cls, _cts_mname), {})
            if not _cts_sr:
                continue
            # O(1) lookup via _cm_idx instead of scanning all parsed_trees.
            for _cts_m in _cm_idx.get((_cts_cls, _cts_mname), []):
                try:
                    _cts_tl: set = set()
                    for _cts_pi, _cts_pp in enumerate(_cts_m.parameters or []):
                        _cts_ppn = getattr(_cts_pp, "name", "")
                        if _cts_ppn and _cts_pi in _cts_sr:
                            _cts_tl.add(_cts_ppn)
                    if not _cts_tl:
                        continue
                    for _ in range(3):
                        try:
                            for _, _cts_lvd in _cts_m.filter(jt.LocalVariableDeclaration):
                                for _cts_d in _cts_lvd.declarators:
                                    if _cts_d.name not in _cts_tl and _cts_d.initializer:
                                        _cts_init = _cts_d.initializer
                                        if _is_tainted(_cts_init, _cts_tl):
                                            _cts_tl.add(_cts_d.name)
                                        elif (isinstance(_cts_init, jt.MemberReference)
                                                and str(_cts_init.qualifier or "") in _cts_tl
                                                and "." not in str(_cts_init.qualifier or "")):
                                            _cts_tl.add(_cts_d.name)
                        except Exception:
                            pass
                    try:
                        for _, _cts_cc in _cts_m.filter(jt.ClassCreator):
                            _cts_icls = _type_name(_cts_cc.type)
                            for _cts_sel in (_cts_cc.selectors or []):
                                if not isinstance(_cts_sel, jt.MethodInvocation):
                                    continue
                                _cts_nkey = (_cts_icls, _cts_sel.member)
                                if (_cts_nkey not in _sr_keys_p3
                                        or _cts_nkey in callee_taint_sink):
                                    continue
                                _cts_nsr = sink_registry.get(_cts_nkey, {})
                                _cts_nargs = _cts_sel.arguments or []
                                for _pidx in _cts_nsr:
                                    if (_pidx < len(_cts_nargs)
                                            and _is_tainted(_cts_nargs[_pidx], _cts_tl)):
                                        callee_taint_sink.add(_cts_nkey)
                                        _cts_changed = True
                                        break
                    except Exception:
                        pass
                    try:
                        for _, _cts_mi in _cts_m.filter(jt.MethodInvocation):
                            if _cts_mi.member not in _sr_method_names_p3:
                                continue
                            _cts_q = str(_cts_mi.qualifier or "")
                            if not _cts_q or not _cts_q[0].isupper():
                                continue
                            _cts_mkey = (_cts_q, _cts_mi.member)
                            if (_cts_mkey not in _sr_keys_p3
                                    or _cts_mkey in callee_taint_sink):
                                continue
                            _cts_msr = sink_registry.get(_cts_mkey, {})
                            _cts_margs = _cts_mi.arguments or []
                            for _pidx in _cts_msr:
                                if (_pidx < len(_cts_margs)
                                        and _is_tainted(_cts_margs[_pidx], _cts_tl)):
                                    callee_taint_sink.add(_cts_mkey)
                                    _cts_changed = True
                                    break
                    except Exception:
                        pass
                except Exception:
                    pass

    # Detect public static fields that can receive tainted data (v68 pattern).
    # When bad() assigns readLine() to a public static field, and another class
    # reads that field and uses it in a SQL/path/XSS sink, we must propagate taint.
    tainted_static_fields: dict = {}
    for _tsf_tree, _tsf_fp in parsed_trees:
        try:
            for _, _tsf_cls in _tsf_tree.filter(jt.ClassDeclaration):
                _tsf_cname = _tsf_cls.name
                _tsf_statics: set = set()
                for _tsf_fd in (_tsf_cls.fields or []):
                    _tsf_mods = getattr(_tsf_fd, "modifiers", None) or set()
                    if "public" in _tsf_mods and "static" in _tsf_mods:
                        for _tsf_fdecl in (_tsf_fd.declarators or []):
                            _tsf_statics.add(_tsf_fdecl.name)
                if not _tsf_statics:
                    continue
                for _tsf_m in (_tsf_cls.methods or []):
                    _tsf_tl: set = set()
                    try:
                        for _ in range(3):
                            _tsf_chg = False
                            for _, _tsf_lvd in _tsf_m.filter(jt.LocalVariableDeclaration):
                                for _tsf_d in _tsf_lvd.declarators:
                                    if _tsf_d.name in _tsf_tl or not _tsf_d.initializer:
                                        continue
                                    if (_is_request_source(_tsf_d.initializer)
                                            or _is_tainted(_tsf_d.initializer, _tsf_tl)):
                                        _tsf_tl.add(_tsf_d.name); _tsf_chg = True
                            for _, _tsf_se in _tsf_m.filter(jt.StatementExpression):
                                _tsf_asgn = getattr(_tsf_se, "expression", None)
                                if not isinstance(_tsf_asgn, jt.Assignment):
                                    continue
                                _tsf_lhs = _tsf_asgn.expressionl
                                if (isinstance(_tsf_lhs, jt.MemberReference)
                                        and not str(_tsf_lhs.qualifier or "")):
                                    _tsf_vn = _tsf_lhs.member
                                    if _tsf_vn in _tsf_tl:
                                        continue
                                    _tsf_rhs = _tsf_asgn.value
                                    if (_is_request_source(_tsf_rhs)
                                            or _is_tainted(_tsf_rhs, _tsf_tl)):
                                        _tsf_tl.add(_tsf_vn); _tsf_chg = True
                            if not _tsf_chg:
                                break
                    except Exception:
                        pass
                    for _tsf_sf in _tsf_statics:
                        if _tsf_sf in _tsf_tl:
                            tainted_static_fields.setdefault(_tsf_cname, set()).add(_tsf_sf)
        except Exception:
            pass

    # Phase 4b: methods in class_b that read a tainted static field (from class_a)
    # and flow it to a direct sink → register as static_consumer_sinks so callers
    # (68a.bad()) can be detected even when the sink is only in 68b.
    static_consumer_sinks: dict = {}
    if tainted_static_fields:
        # Pre-compute string tokens so we can skip files that don't reference
        # any tainted static field class (fast path: string search before AST walk).
        _scs_cls_names = set(tainted_static_fields.keys())
        for _scs_tree, _scs_fp in parsed_trees:
            # Quick string-level filter: skip files with no mention of any tainted class.
            _scs_raw = all_contents.get(_scs_fp, "")
            if not any(_cn in _scs_raw for _cn in _scs_cls_names):
                continue
            try:
                for _, _scs_cls in _scs_tree.filter(jt.ClassDeclaration):
                    _scs_cname = _scs_cls.name
                    for _scs_m in (_scs_cls.methods or []):
                        _scs_tl: set = set()
                        _scs_fsrcs: list = []  # (var_name, class_a, field_name)
                        try:
                            for _, _scs_lvd in _scs_m.filter(jt.LocalVariableDeclaration):
                                for _scs_d in _scs_lvd.declarators:
                                    if not _scs_d.initializer:
                                        continue
                                    _scs_init = _scs_d.initializer
                                    if not isinstance(_scs_init, jt.MemberReference):
                                        continue
                                    _scs_clsq = str(_scs_init.qualifier or "")
                                    _scs_fld = _scs_init.member
                                    if (not _scs_clsq or not _scs_clsq[0].isupper()):
                                        continue
                                    if _scs_fld in tainted_static_fields.get(_scs_clsq, set()):
                                        _scs_tl.add(_scs_d.name)
                                        _scs_fsrcs.append((_scs_d.name, _scs_clsq, _scs_fld))
                        except Exception:
                            pass
                        if not _scs_tl:
                            continue
                        for _ in range(3):
                            try:
                                for _, _scs_lvd2 in _scs_m.filter(jt.LocalVariableDeclaration):
                                    for _scs_d2 in _scs_lvd2.declarators:
                                        if _scs_d2.name not in _scs_tl and _scs_d2.initializer:
                                            if (_is_tainted(_scs_d2.initializer, _scs_tl)
                                                    or (isinstance(_scs_d2.initializer,
                                                                   jt.MemberReference)
                                                        and str(_scs_d2.initializer.qualifier
                                                                or "") in _scs_tl)):
                                                _scs_tl.add(_scs_d2.name)
                            except Exception:
                                pass
                            try:
                                for _, _scs_se in _scs_m.filter(jt.StatementExpression):
                                    _scs_asgn = getattr(_scs_se, "expression", None)
                                    if not isinstance(_scs_asgn, jt.Assignment):
                                        continue
                                    _scs_lhs = _scs_asgn.expressionl
                                    if (isinstance(_scs_lhs, jt.MemberReference)
                                            and not str(_scs_lhs.qualifier or "")
                                            and _scs_lhs.member not in _scs_tl
                                            and _is_tainted(_scs_asgn.value, _scs_tl)):
                                        _scs_tl.add(_scs_lhs.member)
                            except Exception:
                                pass
                        _scs_key = (_scs_cname, _scs_m.name)
                        try:
                            for _, _scs_mi in _scs_m.filter(jt.MethodInvocation):
                                if _scs_mi.member not in _JDBC_EXEC_METHODS:
                                    continue
                                if any(_is_tainted(a, _scs_tl) for a in (_scs_mi.arguments or [])):
                                    for _fsrc_vn, _fsrc_ca, _fsrc_fn in _scs_fsrcs:
                                        if _fsrc_vn in _scs_tl:
                                            static_consumer_sinks.setdefault(_scs_key, []).append((
                                                _fsrc_ca, _fsrc_fn, "JAST-SQL-001",
                                                VulnType.SQL_INJECTION, Severity.HIGH,
                                                f"static field {_fsrc_ca}.{_fsrc_fn} tainted via"
                                                " v68 pattern flows to SQL — SQL injection;"
                                                " use PreparedStatement"))
                                    break
                        except Exception:
                            pass
                        try:
                            for _, _scs_cc in _scs_m.filter(jt.ClassCreator):
                                if _type_name(_scs_cc.type) not in _FILE_CLASSES:
                                    continue
                                if any(_is_tainted(a, _scs_tl) for a in (_scs_cc.arguments or [])):
                                    for _fsrc_vn, _fsrc_ca, _fsrc_fn in _scs_fsrcs:
                                        if _fsrc_vn in _scs_tl:
                                            static_consumer_sinks.setdefault(_scs_key, []).append((
                                                _fsrc_ca, _fsrc_fn, "JAST-PATH-001",
                                                VulnType.PATH_TRAVERSAL, Severity.HIGH,
                                                f"static field {_fsrc_ca}.{_fsrc_fn} tainted via"
                                                " v68 pattern flows to file — path traversal;"
                                                " validate path"))
                                    break
                        except Exception:
                            pass
                        try:
                            _scs_pw: set = set()
                            for _, _scs_plvd in _scs_m.filter(jt.LocalVariableDeclaration):
                                for _scs_pd in _scs_plvd.declarators:
                                    _scs_pi = _scs_pd.initializer
                                    if (isinstance(_scs_pi, jt.MethodInvocation)
                                            and _scs_pi.member == "getWriter"
                                            and str(_scs_pi.qualifier or "") in _RESPONSE_OBJECTS):
                                        _scs_pw.add(_scs_pd.name)
                            for _, _scs_xmi in _scs_m.filter(jt.MethodInvocation):
                                _scs_xhit = False
                                if (_scs_xmi.member == "getWriter"
                                        and str(_scs_xmi.qualifier or "") in _RESPONSE_OBJECTS):
                                    for _scs_xsel in (_scs_xmi.selectors or []):
                                        if (isinstance(_scs_xsel, jt.MethodInvocation)
                                                and _scs_xsel.member in _XSS_SINK_METHODS
                                                and any(_is_tainted(a, _scs_tl)
                                                        for a in (_scs_xsel.arguments or []))):
                                            _scs_xhit = True; break
                                if (not _scs_xhit
                                        and _scs_xmi.member in _XSS_SINK_METHODS
                                        and str(_scs_xmi.qualifier or "") in _scs_pw
                                        and any(_is_tainted(a, _scs_tl)
                                                for a in (_scs_xmi.arguments or []))):
                                    _scs_xhit = True
                                if _scs_xhit:
                                    for _fsrc_vn, _fsrc_ca, _fsrc_fn in _scs_fsrcs:
                                        if _fsrc_vn in _scs_tl:
                                            static_consumer_sinks.setdefault(_scs_key, []).append((
                                                _fsrc_ca, _fsrc_fn, "JAST-XSS-001",
                                                VulnType.XSS, Severity.HIGH,
                                                f"static field {_fsrc_ca}.{_fsrc_fn} tainted via"
                                                " v68 pattern flows to HTTP response — XSS;"
                                                " encode output"))
                                    break
                        except Exception:
                            pass
            except Exception:
                pass

    return JavaCrossFileCtx(
        remote_methods=remote_methods,
        tainted_callee_params=tainted_callee_params,
        sink_registry=sink_registry,
        sink_registry_by_method=sink_registry_by_method,
        callee_taint_sink=callee_taint_sink,
        tainted_static_fields=tainted_static_fields,
        static_consumer_sinks=static_consumer_sinks,
        sanitizing_methods=_san_all,
        dns_resolving_methods=_dns_names,
        restricted_ois_classes=_ois_restricted,
    )


def set_java_cross_file_context(ctx: JavaCrossFileCtx | None) -> None:
    """Store Java cross-file context in thread-local for the current worker."""
    _java_cf_local.ctx = ctx


def _get_java_cf_ctx() -> JavaCrossFileCtx | None:
    return getattr(_java_cf_local, "ctx", None)


# ── sink sets ──────────────────────────────────────────────────────────────────

# Standard JDBC: any tainted argument (or tainted qualifier/statement object) is suspicious.
_JDBC_EXEC_METHODS = frozenset({
    "execute", "executeQuery", "executeUpdate", "executeLargeUpdate",
    "executeBatch", "addBatch", "prepareCall", "prepareStatement",
})

# Spring JdbcTemplate / NamedParameterJdbcTemplate: the first argument is the SQL string;
# subsequent arguments are BOUND parameters (safe).  Only the first arg must be checked.
_SPRING_JDBC_METHODS = frozenset({
    "queryForLong", "queryForInt", "queryForObject", "queryForList",
    "queryForMap", "queryForRowSet", "queryForStream",
    "query", "batchUpdate", "update",
})

_SQL_EXEC_METHODS = _JDBC_EXEC_METHODS | _SPRING_JDBC_METHODS

# `update` / `query` also exist on MessageDigest, Mac, Signature, Cipher, checksums and many
# domain classes. A receiver whose declared type is known and not JDBC-like is not a SQL sink.
_JDBC_TYPE_HINT_RE = re.compile(
    r"jdbc|template|statement|entitymanager|session|dao|repositor|connection|query|sql|"
    r"database|datasource|operations|mapper|persist|criteria|builder|dsl|jooq", re.I)
_NON_JDBC_TYPES = frozenset({
    "MessageDigest", "Mac", "Signature", "Cipher", "Checksum", "CRC32", "CRC32C", "Adler32",
})


def _receiver_may_be_jdbc(qualifier: str, declared: dict) -> bool:
    """False only when the receiver's declared type is known and clearly not a JDBC/ORM type."""
    types = declared.get(qualifier.split(".")[0]) if qualifier else None
    if not types:
        return True
    return any(t not in _NON_JDBC_TYPES and _JDBC_TYPE_HINT_RE.search(t) for t in types)


# A method name registered as a sink in more than this many classes is a framework-wide interface
# method; resolving a call to it by name alone would snowball across unrelated classes.
_NAME_ONLY_MAX_CLASSES = 8

def _is_bound_arg(arg) -> bool:
    """An argument of execute() that carries values, not SQL text: a lambda that binds parameters
    (execute(conn, SQL, q -> q.addParameter(id))) or a prepared statement's bind(...) result."""
    if isinstance(arg, jt.LambdaExpression):
        return True
    return isinstance(arg, jt.MethodInvocation) and arg.member in ("bind", "bindValues") and bool(arg.qualifier)


# "jsonp" as a name part (setJsonpFunction, jsonpCallback), not the letters inside addJsonParameter
_JSONP_METHOD_RE = re.compile(r"[Jj]sonp(?![a-z])")

_JDBC_SUPERCLASS_RE = re.compile(r"jdbc|template", re.I)


def _unqualified_may_be_jdbc(tree) -> bool:
    """An unqualified update()/query() is a JDBC call only when the class itself is a JdbcTemplate-like
    type (extends JdbcTemplate / *JdbcDaoSupport ...); otherwise it is an inherited application method."""
    for _, cls in tree.filter(jt.ClassDeclaration):
        ext = getattr(cls, "extends", None)
        if ext is not None and _JDBC_SUPERCLASS_RE.search(str(getattr(ext, "name", ""))):
            return True
    return False


def _declared_types(tree) -> dict:
    """{variable name: {declared type names}} over locals, parameters and fields of the file."""
    out: dict = {}
    for node_cls in (jt.LocalVariableDeclaration, jt.FieldDeclaration):
        for _, d in tree.filter(node_cls):
            tname = getattr(getattr(d, "type", None), "name", None)
            if tname:
                for decl in d.declarators:
                    out.setdefault(decl.name, set()).add(str(tname))
    for _, p in tree.filter(jt.FormalParameter):
        tname = getattr(getattr(p, "type", None), "name", None)
        if tname and getattr(p, "name", None):
            out.setdefault(p.name, set()).add(str(tname))
    return out

_JPA_METHODS = frozenset({
    "createQuery", "createNativeQuery", "createNamedQuery",
})

# JPA Criteria API query objects; passing one to createQuery() cannot splice a string into SQL.
_CRITERIA_TYPES = frozenset({"CriteriaQuery", "CriteriaUpdate", "CriteriaDelete"})


def _is_criteria_object(arg, tree, line: int) -> bool:
    """True when arg is a plain variable declared as a Criteria API query type in its own method.

    Scoped to the enclosing method: a file often reuses one name (``query``) as a String
    parameter in one method and a CriteriaQuery local in another.
    """
    if not isinstance(arg, jt.MemberReference) or arg.qualifier:
        return False
    best = None
    for _, m in tree.filter(jt.MethodDeclaration):
        pos = getattr(m, "position", None)
        if pos is not None and pos.line <= line and (best is None or pos.line >= best.position.line):
            best = m
    if best is None:
        return False
    types = _declared_types(best).get(arg.member)
    return bool(types) and types <= _CRITERIA_TYPES

_FILE_CLASSES = frozenset({
    "File", "FileInputStream", "FileOutputStream",
    "FileReader", "FileWriter", "RandomAccessFile",
})

_XXE_FACTORIES = frozenset({
    "DocumentBuilderFactory", "SAXParserFactory",
    "XMLInputFactory", "TransformerFactory",
})

_DESER_CLASSES = frozenset({"ObjectInputStream"})

_SPEL_METHODS = frozenset({"parseExpression"})

_RAND_SENSITIVE_RE = re.compile(r"(?i)token|password|passwd|secret|key|nonce|session|otp|salt|csrf|auth")
# Any API that can actually open an outbound request; a bare `new URI(x)` in a file without one
# only parses a string.
_NET_API_RE = re.compile(
    r"openConnection|openStream|toURL\(|HttpClient|HttpRequest|RestTemplate|WebClient|HttpGet|HttpPost"
    r"|HttpURLConnection|okhttp|OkHttp|Jsoup|URLConnection|\.exchange\(|\.getForObject|\.postForObject|HttpUtil")
_URL_ORIGIN_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/]+")


def _url_fixed_origin(arg) -> bool:
    """True when a URL/URI expression starts with a literal that fixes the origin: a root-relative
    path ("/x?id=" + v) or scheme + host followed by more literal text ("https://api.example.com/" + v)."""
    node = arg
    while isinstance(node, jt.BinaryOperation) and node.operator == "+":
        node = node.operandl
    if not isinstance(node, jt.Literal) or not isinstance(node.value, str):
        return False
    lit = node.value.strip('"')
    if lit.startswith("/") and not lit.startswith("//"):
        return True
    m = _URL_ORIGIN_RE.match(lit)
    return bool(m) and len(lit) > m.end()

# XXE parser sinks: variable type (or factory method) -> methods whose first argument is the XML input.
_XXE_PARSER_TYPES = {
    "SAXBuilder": frozenset({"build"}),
    "SAXReader": frozenset({"read"}),
    "Digester": frozenset({"parse"}),
    "XMLReader": frozenset({"parse"}),
}
_XXE_XBPROJECTOR_METHODS = frozenset({"projectXMLString", "projectInputStream", "projectReader"})

# Script / template engines that evaluate their (first string) argument as code.
_SCRIPT_ENGINE_TYPES = frozenset({"ScriptEngine", "GroovyShell", "GroovyClassLoader", "Invocable"})
_SCRIPT_ENGINE_METHODS = frozenset({"eval", "evaluate", "parse", "parseClass"})


def _is_literal_text(arg) -> bool:
    """A string literal, or a concatenation made only of literals."""
    if isinstance(arg, jt.Literal):
        return True
    if isinstance(arg, jt.BinaryOperation):
        return _is_literal_text(arg.operandl) and _is_literal_text(arg.operandr)
    return False
_VELOCITY_EVAL_QUALIFIERS = frozenset({"Velocity", "VelocityEngine", "velocityEngine", "engine"})

# Spring handler annotations: an unannotated String parameter of such a method is bound from the request.
_SPRING_HANDLER_ANNOTATIONS = frozenset({
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
})
# Values reduced to a bare file name: path taint does not survive them.
_BASENAME_METHODS = frozenset({"getName", "getBaseName", "getFilename"})


def _implicit_spring_params(method) -> "list[str]":
    """Names of unannotated plain-String parameters of a Spring request-handler method."""
    anns = {getattr(a, "name", "") for a in (getattr(method, "annotations", None) or [])}
    if not (anns & _SPRING_HANDLER_ANNOTATIONS):
        return []
    out = []
    for p in (method.parameters or []):
        if getattr(p, "annotations", None):
            continue
        t = getattr(p, "type", None)
        if (_type_name(t) in ("String", "MultipartFile") and not getattr(t, "dimensions", None)
                and not getattr(p, "varargs", False)):
            out.append(p.name)
    return out

_BASE64_DECODER_GETTERS = frozenset({"getDecoder", "getUrlDecoder", "getMimeDecoder"})
_SHELL_PROGRAMS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
    "/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/bin/zsh", "/bin/dash",
})


def _argv_elements(args) -> list:
    """Elements of a process argv given as call arguments: varargs, an inline array literal,
    Arrays.asList(...) or List.of(...).  A single opaque argument is returned as is."""
    args = list(args or [])
    if len(args) != 1:
        return args
    a0 = args[0]
    if isinstance(a0, jt.ArrayCreator):
        inner = getattr(a0, "initializer", None)
        return list(getattr(inner, "initializers", None) or []) if inner is not None else args
    if isinstance(a0, jt.ArrayInitializer):
        return list(a0.initializers or [])
    if (isinstance(a0, jt.MethodInvocation) and a0.member in ("asList", "of")
            and str(a0.qualifier or "") in ("Arrays", "List")):
        return list(a0.arguments or [])
    return args


def _is_argument_injection_only(args) -> bool:
    """True for a fixed non-shell program whose later argv entries are tainted (argument injection,
    not a command string): first element is a literal naming a program other than a shell."""
    els = _argv_elements(args)
    if len(els) < 2 or not isinstance(els[0], jt.Literal):
        return False
    prog = str(getattr(els[0], "value", "") or "").strip("\"'").lower()
    if not prog or prog.rsplit("/", 1)[-1] in {x.rsplit("/", 1)[-1] for x in _SHELL_PROGRAMS}:
        return False
    return not any(isinstance(e, jt.Literal) and str(getattr(e, "value", "")).strip("\"'").lower() in ("-c", "/c", "/k", "-command")
                   for e in els[1:])


def _concat_parts(node) -> list:
    """Operands of a left-nested `a + b + c` string concatenation, in source order."""
    out: list = []
    while isinstance(node, jt.BinaryOperation) and node.operator == "+":
        out.append(node.operandr)
        node = node.operandl
    out.append(node)
    out.reverse()
    return out


def _lit_text(node) -> "str | None":
    if isinstance(node, jt.Literal) and isinstance(node.value, str) and node.value[:1] == '"':
        return node.value[1:-1]
    return None


_JAVA_QL_TYPES = frozenset({"ExpressRunner"})
_AE_GATE = ("DriverManager", "redirect:", "forward:", "RedirectView", "ModelAndView", "getRequestDispatcher",
            "DocumentHelper", "XSSFWorkbook", "OPCPackage", "StreamingReader", "WorkbookFactory", "ExpressRunner")


def _config_only_expr(node, inits: dict, depth: int = 0) -> bool:
    """True when an expression is built only from literals and Properties/System getProperty|getenv reads
    (deployment configuration, not request data), following local variables through `inits`."""
    if depth > 4 or node is None:
        return False
    if isinstance(node, jt.Literal):
        return True
    if isinstance(node, jt.MethodInvocation):
        return node.member in ("getProperty", "getenv")
    if isinstance(node, jt.BinaryOperation):
        return (_config_only_expr(node.operandl, inits, depth + 1)
                and _config_only_expr(node.operandr, inits, depth + 1))
    if isinstance(node, jt.MemberReference) and not node.qualifier:
        srcs = inits.get(node.member)
        return bool(srcs) and all(_config_only_expr(x, inits, depth + 1) for x in srcs)
    return False


def _java_web_sinks_ae(tree, content, eff_tainted, add, dead_lines, xxe_hardened) -> None:
    """JDBC connection-string injection, Spring view-name redirects/forwards, RequestDispatcher,
    dom4j / POI / xlsx-streamer XXE parsers and QLExpress evaluation (one pass, gated on content)."""
    if not any(g in content for g in _AE_GATE):
        return
    ql_vars: set = set()
    if "ExpressRunner" in content:
        for node_cls in (jt.LocalVariableDeclaration, jt.FieldDeclaration):
            for _, d in tree.filter(node_cls):
                if _type_name(d.type) in _JAVA_QL_TYPES:
                    ql_vars.update(x.name for x in d.declarators)
    xx_lines = content.splitlines()
    seen: set = set()
    cache: dict = {}

    def get_inits() -> dict:
        """variable name -> initializer expressions (one walk per file, built on first use)."""
        if "inits" not in cache:
            inits: dict = {}
            for _, vd in tree.filter(jt.VariableDeclarator):
                if vd.initializer is not None:
                    inits.setdefault(vd.name, []).append(vd.initializer)
            cache["inits"] = inits
            cache["finals"] = {d.name for _, fd in tree.filter(jt.FieldDeclaration)
                               if "final" in (fd.modifiers or ()) for d in fd.declarators}
        return cache["inits"]

    def from_constant_lookup(node) -> bool:
        """`dest = ALLOWED.getOrDefault(key, "/home")`: the value comes out of a final lookup table,
        so a tainted key cannot introduce a new target."""
        if not (isinstance(node, jt.MemberReference) and not node.qualifier):
            return False
        srcs = get_inits().get(node.member)
        finals = cache["finals"]
        return bool(srcs) and all(isinstance(x, jt.MethodInvocation) and x.member in ("get", "getOrDefault")
                                  and str(x.qualifier or "") in finals for x in srcs)

    def emit(node, vt, sev, rid, desc, line):
        if not line or line in dead_lines or (rid, line) in seen:
            return
        seen.add((rid, line))
        add(node, vt, sev, rid, desc, line_override=line)

    for path, node in tree.filter(jt.MethodInvocation):
        mem = node.member
        q = str(node.qualifier or "")
        if mem == "getConnection" and q == "DriverManager":
            ln = _creator_line(path, node)
            a = node.arguments or []
            if a and _is_tainted(a[0], eff_tainted(ln)):
                if _config_only_expr(a[0], get_inits()):
                    continue
                emit(node, VulnType.SQL_INJECTION, Severity.HIGH, "JAST-JDBC-URL-001",
                     "DriverManager.getConnection() with a user-controlled JDBC URL — connection-string injection "
                     "(attacker-chosen host/driver properties); build the URL from fixed values and allowlist the target",
                     ln)
        elif mem == "getRequestDispatcher":
            ln = _creator_line(path, node)
            a = node.arguments or []
            if a and not isinstance(a[0], jt.Literal) and _is_tainted(a[0], eff_tainted(ln)):
                emit(node, VulnType.PATH_TRAVERSAL, Severity.MEDIUM, "JAST-FORWARD-001",
                     "RequestDispatcher target is user-controlled — unvalidated forward/include (reaches internal "
                     "resources); map the request value to a fixed allowlist of views",
                     ln)
        elif mem == "parseText" and q == "DocumentHelper":
            ln = _creator_line(path, node)
            a = node.arguments or []
            if a and _is_tainted(a[0], eff_tainted(ln)) and not xxe_hardened(xx_lines, ln, None):
                emit(node, VulnType.XXE, Severity.MEDIUM, "JAST-XXE-003",
                     "dom4j DocumentHelper.parseText() parses user-controlled XML — XXE on dom4j < 2.1.1; "
                     "upgrade dom4j or parse with a SAXReader that disables DOCTYPE declarations",
                     ln)
        elif mem == "open" and q == "OPCPackage":
            ln = _creator_line(path, node)
            a = node.arguments or []
            if a and _is_tainted(a[0], eff_tainted(ln)) and not xxe_hardened(xx_lines, ln, None):
                emit(node, VulnType.XXE, Severity.MEDIUM, "JAST-XXE-003",
                     "Apache POI OPCPackage.open() reads a user-supplied OOXML package — XXE in older POI releases; "
                     "keep poi-ooxml current", ln)
        elif mem == "create" and q == "WorkbookFactory":
            ln = _creator_line(path, node)
            a = node.arguments or []
            if a and _is_tainted(a[0], eff_tainted(ln)) and not xxe_hardened(xx_lines, ln, None):
                emit(node, VulnType.XXE, Severity.MEDIUM, "JAST-XXE-003",
                     "Apache POI WorkbookFactory.create() reads a user-supplied workbook — XXE in older POI releases; "
                     "keep poi-ooxml current", ln)
        elif mem == "builder" and q == "StreamingReader":
            ln = _creator_line(path, node)
            for sel in (node.selectors or ()):
                if isinstance(sel, jt.MethodInvocation) and sel.member == "open":
                    a = sel.arguments or []
                    if a and _is_tainted(a[0], eff_tainted(ln)) and not xxe_hardened(xx_lines, ln, None):
                        emit(node, VulnType.XXE, Severity.MEDIUM, "JAST-XXE-003",
                             "xlsx-streamer StreamingReader.open() reads a user-supplied workbook — XXE in "
                             "xlsx-streamer < 2.1.0; upgrade the library", ln)
        elif mem == "execute" and q in ql_vars:
            ln = _creator_line(path, node)
            a = node.arguments or []
            if a and _is_tainted(a[0], eff_tainted(ln)):
                emit(node, VulnType.SSTI, Severity.HIGH, "JAST-SCRIPT-001",
                     "QLExpress ExpressRunner.execute() evaluates user-controlled expression text — "
                     "expression/code injection (CWE-917/94); never evaluate request data, or run it with a "
                     "sandboxed QLExpressRunStrategy and an allowlist",
                     ln)

    for path, node in tree.filter(jt.ClassCreator):
        tname = _type_name(node.type)
        if tname not in ("XSSFWorkbook", "RedirectView", "ModelAndView"):
            continue
        ln = _creator_line(path, node)
        a = node.arguments or []
        if not a:
            continue
        et = eff_tainted(ln)
        if tname == "XSSFWorkbook":
            if not isinstance(a[0], jt.Literal) and _is_tainted(a[0], et) and not xxe_hardened(xx_lines, ln, None):
                emit(node, VulnType.XXE, Severity.MEDIUM, "JAST-XXE-003",
                     "Apache POI XSSFWorkbook reads a user-supplied OOXML stream — XXE in older POI releases "
                     "(poi-ooxml < 3.15); keep poi-ooxml current", ln)
        elif tname == "RedirectView":
            if _is_tainted(a[0], et):
                emit(node, VulnType.OPEN_REDIRECT, Severity.MEDIUM, "JAST-REDIRECT-002",
                     "new RedirectView() with a user-controlled URL — open redirect; allowlist the target host "
                     "or accept only a relative path", ln)
        elif tname == "ModelAndView":
            a0 = a[0]
            if isinstance(a0, (jt.MemberReference, jt.MethodInvocation)) and _is_tainted(a0, et):
                emit(node, VulnType.PATH_TRAVERSAL, Severity.MEDIUM, "JAST-FORWARD-001",
                     "new ModelAndView() with a user-controlled view name — view-name injection (also allows "
                     "'redirect:'/'forward:' prefixes); resolve the request value against a fixed allowlist", ln)

    if '"redirect:' in content or '"forward:' in content:
        for path, node in tree.filter(jt.BinaryOperation):
            if node.operator != "+":
                continue
            parts = _concat_parts(node)
            if len(parts) < 2:
                continue
            pre = _lit_text(parts[0])
            if pre is None or pre.strip() not in ("redirect:", "forward:"):
                continue
            ln = _creator_line(path, node)
            if not _is_tainted(parts[1], eff_tainted(ln)) or from_constant_lookup(parts[1]):
                continue
            if pre.strip() == "redirect:":
                emit(node, VulnType.OPEN_REDIRECT, Severity.MEDIUM, "JAST-REDIRECT-002",
                     "Spring view name \"redirect:\" + user-controlled value — open redirect; allowlist the target "
                     "host or accept only a relative path", ln)
            else:
                emit(node, VulnType.PATH_TRAVERSAL, Severity.MEDIUM, "JAST-FORWARD-001",
                     "Spring view name \"forward:\" + user-controlled value — unvalidated forward to internal "
                     "resources; resolve the request value against a fixed allowlist", ln)


# Spring RestTemplate / WebClient methods: first arg is the URL.
_SPRING_REST_URL_METHODS = frozenset({
    "getForObject", "getForEntity", "postForObject", "postForEntity",
    "postForLocation", "put", "delete", "patchForObject", "exchange",
    "execute",
})
_SPRING_REST_QUALIFIERS = frozenset({
    "restTemplate", "RestTemplate", "rt", "template", "webClient", "WebClient",
})

_SPRING_REST_UNQUALIFIED = frozenset({
    "getForObject", "getForEntity", "postForObject", "postForEntity", "exchange",
})
_REST_VAR_RE = re.compile(
    r"\b(?:Async|Test)?(?:RestTemplate|RestClient|WebClient)\s+(\w+)\s*[=;,)]")
_HUTOOL_URL_METHODS = frozenset({
    "get", "post", "createGet", "createPost", "downloadString", "downloadFile", "downloadBytes",
    "head", "put", "delete", "patch", "options", "trace",
})
_FLUENT_URL_METHODS = frozenset({"Get", "Post", "Put", "Delete", "Head", "Options", "Patch", "Trace"})

# HTTP client constructors that take a URL string directly.
_HTTP_CLIENT_URL_CTORS = frozenset({
    "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpHead",
    "HttpOptions",
    "URI",
})

_SPRING_MAPPING_ANNS = frozenset({
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
})
_JSON_PRODUCERS = frozenset({
    "toJSONString", "toJSON", "writeValueAsString", "toJson", "serialize", "toString_json",
})



_STRING_PASSTHROUGH = frozenset({
    "format", "formatted", "valueOf", "concat", "trim", "strip", "replace", "replaceAll",
    "toLowerCase", "toUpperCase", "substring", "join", "repeat", "getOrDefault", "orElse",
})


def _rest_xss_direct(expr, tainted) -> bool:
    """Request data reaches the returned String itself: a tainted variable/source, a concatenation or ternary
    containing one, or a plain String method applied to it.  A call to some other method with a tainted
    argument (service.process(x)) is not treated as reflecting the input."""
    if isinstance(expr, jt.BinaryOperation):
        return expr.operator == "+" and (_rest_xss_direct(expr.operandl, tainted)
                                          or _rest_xss_direct(expr.operandr, tainted))
    if isinstance(expr, jt.TernaryExpression):
        return _rest_xss_direct(expr.if_true, tainted) or _rest_xss_direct(expr.if_false, tainted)
    if isinstance(expr, jt.Cast):
        return _rest_xss_direct(expr.expression, tainted)
    if isinstance(expr, jt.MethodInvocation):
        if _is_request_source(expr):
            return expr.member not in ("getRemoteAddr", "getRemotePort", "getMethod")
        if expr.member in _STRING_PASSTHROUGH:
            if str(expr.qualifier or "") in tainted:
                return True
            return any(_rest_xss_direct(a, tainted) for a in (expr.arguments or ()))
        return False
    if isinstance(expr, jt.Literal):
        return False
    return _is_tainted(expr, tainted)


_LOCAL_REFLECT_MEMBERS = _STRING_PASSTHROUGH | frozenset({
    "toString", "getValue", "getKey", "get", "values", "entrySet", "keySet",
})
_LOCAL_COLLECT_MEMBERS = frozenset({"append", "insert", "add", "addAll", "put", "putAll", "write", "print", "println"})


def _local_reflects(e, ts) -> bool:
    """Does expression e carry request data, judged only from the method-local tainted set ts (a sanitizer or
    JSON serializer call on the path ends the taint)?"""
    if e is None or isinstance(e, jt.Literal):
        return False
    if isinstance(e, jt.BinaryOperation):
        return e.operator == "+" and (_local_reflects(e.operandl, ts) or _local_reflects(e.operandr, ts))
    if isinstance(e, jt.TernaryExpression):
        return _local_reflects(e.if_true, ts) or _local_reflects(e.if_false, ts)
    if isinstance(e, jt.Cast):
        return _local_reflects(e.expression, ts)
    if isinstance(e, jt.MemberReference):
        return (str(e.qualifier or "").split(".")[0] or e.member) in ts
    if isinstance(e, jt.MethodInvocation):
        if e.member in _XSS_SANITIZER_METHODS or e.member in _JSON_PRODUCERS:
            return False
        if _is_request_source(e):
            return e.member not in ("getRemoteAddr", "getRemotePort", "getMethod")
        q = str(e.qualifier or "").split(".")[0]
        if e.member in _LOCAL_REFLECT_MEMBERS and q and q in ts:
            return True
        if e.member in _STRING_PASSTHROUGH and any(_local_reflects(a, ts) for a in (e.arguments or ())):
            return True
        return False
    return False


def _method_local_reflect_set(meth, seed) -> set:
    """Method-scoped forward pass: names that hold request data, starting from the tainted parameters."""
    ts = set(seed)
    for _, n in meth:
        if not isinstance(n, (jt.LocalVariableDeclaration, jt.StatementExpression, jt.EnhancedForControl)):
            continue
        if isinstance(n, jt.LocalVariableDeclaration):
            for d in n.declarators:
                if d.initializer is not None and _local_reflects(d.initializer, ts):
                    ts.add(d.name)
                else:
                    ts.discard(d.name)
        elif isinstance(n, jt.EnhancedForControl):
            if _local_reflects(n.iterable, ts):
                for d in getattr(n.var, "declarators", ()) or ():
                    ts.add(d.name)
        else:
            x = n.expression
            if isinstance(x, jt.Assignment) and isinstance(x.expressionl, jt.MemberReference)                     and not x.expressionl.qualifier:
                if _local_reflects(x.value, ts) or (x.type != "=" and x.expressionl.member in ts):
                    ts.add(x.expressionl.member)
            elif isinstance(x, jt.MethodInvocation) and x.member in _LOCAL_COLLECT_MEMBERS and x.qualifier:
                if any(_local_reflects(a, ts) for a in (x.arguments or ())):
                    ts.add(str(x.qualifier).split(".")[0])
                for sel in (x.selectors or ()):
                    if isinstance(sel, jt.MethodInvocation) and sel.member in _LOCAL_COLLECT_MEMBERS                             and any(_local_reflects(a, ts) for a in (sel.arguments or ())):
                        ts.add(str(x.qualifier).split(".")[0])
    return ts


_REDIRECT_STATUS_NAMES = frozenset({
    "FOUND", "MOVED_PERMANENTLY", "MOVED_TEMPORARILY", "SEE_OTHER", "TEMPORARY_REDIRECT", "PERMANENT_REDIRECT",
    "SC_FOUND", "SC_MOVED_PERMANENTLY", "SC_MOVED_TEMPORARILY", "SC_SEE_OTHER", "SC_TEMPORARY_REDIRECT",
})
_REDIRECT_STATUS_CODES = frozenset({"301", "302", "303", "307", "308"})
_LOCATION_SETTERS = frozenset({"add", "set", "put", "setHeader", "addHeader", "header", "putIfAbsent"})
_URL_WRAPPERS = frozenset({"create", "fromUriString", "fromHttpUrl", "parse", "toString"})


def _method_has_3xx_status(meth) -> bool:
    """The method answers with a 3xx status: HttpStatus.FOUND, SC_MOVED_*, setStatus(302), status(303) ..."""
    for _, n in meth:
        if isinstance(n, jt.MemberReference) and n.member in _REDIRECT_STATUS_NAMES:
            return True
        if isinstance(n, jt.MethodInvocation) and n.member in ("setStatus", "status", "valueOf") and n.arguments:
            a = n.arguments[0]
            if isinstance(a, jt.Literal) and str(a.value) in _REDIRECT_STATUS_CODES:
                return True
    return False


def _is_location_key(a, names) -> bool:
    if isinstance(a, jt.Literal):
        return str(a.value).strip('"').lower() == "location"
    return isinstance(a, jt.MemberReference) and a.member in names


def _location_value_tainted(a, ts, fixed_vars=frozenset()) -> bool:
    """The Location value is request data, not behind a fixed same-site/absolute prefix."""
    if isinstance(a, jt.ClassCreator) and _type_name(a.type) in ("URI", "URL") and a.arguments:
        return _location_value_tainted(a.arguments[0], ts, fixed_vars)
    if isinstance(a, jt.MethodInvocation) and a.member in _URL_WRAPPERS:
        if a.member == "toString" and not a.arguments:
            return str(a.qualifier or "").split(".")[0] not in fixed_vars and _local_reflects(a, ts)
        if a.arguments:
            return _location_value_tainted(a.arguments[0], ts, fixed_vars)
    if isinstance(a, jt.MemberReference) and not a.qualifier and a.member in fixed_vars:
        return False
    if _url_fixed_origin(a):
        return False
    return _local_reflects(a, ts)


def _fixed_origin_locals(meth) -> set:
    """Locals initialised with a URL whose origin is fixed by a literal prefix (also via a StringBuilder)."""
    out = set()
    for _, lv in meth.filter(jt.LocalVariableDeclaration):
        for d in lv.declarators:
            ini = d.initializer
            if isinstance(ini, jt.ClassCreator) and _type_name(ini.type) in ("StringBuilder", "StringBuffer")                     and ini.arguments:
                ini = ini.arguments[0]
            if ini is not None and _url_fixed_origin(ini):
                out.add(d.name)
    return out


def _response_entity_body(expr):
    """The body argument of `new ResponseEntity<>(body, ...)`, `ResponseEntity.ok(body)` or
    `ResponseEntity.<status>().body(body)`; None when expr is not such an expression."""
    if isinstance(expr, jt.ClassCreator) and _type_name(expr.type) == "ResponseEntity":
        args = expr.arguments or ()
        return args[0] if args else None
    if isinstance(expr, jt.MethodInvocation):
        if str(expr.qualifier or "") == "ResponseEntity" and expr.member == "ok" and expr.arguments:
            return expr.arguments[0]
        if str(expr.qualifier or "") == "ResponseEntity":
            for sel in (expr.selectors or ()):
                if isinstance(sel, jt.MethodInvocation) and sel.member == "body" and sel.arguments:
                    return sel.arguments[0]
    return None


def _response_entity_non_html(expr) -> bool:
    """A ResponseEntity expression that declares a non-HTML media type (JSON, plain text, octet stream)."""
    for _, n in expr.filter(jt.MethodInvocation):
        if n.member in ("contentType", "header", "headers"):
            return True
    for _, n in expr.filter(jt.MemberReference):
        if any(k in str(n.member) for k in ("JSON", "PLAIN", "OCTET")):
            return True
    return False


def _rest_xss_json_or_sanitized(expr) -> bool:
    """The returned expression is built by a JSON serializer or passes through an HTML sanitizer."""
    for _, n in expr.filter(jt.MethodInvocation):
        if n.member in _JSON_PRODUCERS or n.member in _XSS_SANITIZER_METHODS:
            return True
    return False


def _rest_xss_has_markup(expr) -> bool:
    for _, n in expr.filter(jt.Literal):
        if isinstance(n.value, str) and "<" in n.value:
            return True
    return False

# ── XSS writer sinks and sanitizers ───────────────────────────────────────────

_RESPONSE_OBJECTS = frozenset({
    "response", "resp", "httpResponse", "servletResponse", "res",
})

_XSS_SINK_METHODS = frozenset({
    "print", "println", "format", "printf", "write", "append",
})

# These methods sanitize for HTML output — taint should NOT propagate through them
_XSS_SANITIZER_METHODS = frozenset({
    "htmlEscape", "escapeHtml", "escapeHtml4", "escapeHtml3",
    "encodeForHTML", "encodeForHTMLAttribute",
    "htmlEncode", "escapeXml", "escapeXml10", "escapeXml11",
    "forHtml", "forHtmlContent", "forHtmlAttribute", "clean",
    "encode",  # URLEncoder.encode() — sanitizes for URL/redirect (but tracked in tainted_raw)
})

# These methods undo URL encoding; if input was URL-encoded user data (tainted_raw),
# the decoded output is again directly user-tainted. e.g. URLDecoder.decode(enc) after encode.
_URL_DECODE_METHODS = frozenset({"decode"})

# ── Weak cryptography ──────────────────────────────────────────────────────────

# Algorithms to flag for MessageDigest.getInstance(algo)
_WEAK_HASH_ALGOS = frozenset({"MD5", "SHA-1", "SHA1", "MD2", "MD4"})

# Prefixes/exact names to flag for Cipher.getInstance(algo)
_WEAK_CIPHER_PREFIXES = ("DES", "RC2", "RC4", "ARCFOUR", "BLOWFISH")

# ── Trust Boundary Violation (CWE-501) ────────────────────────────────────────
# session.setAttribute(key, tainted) stores untrusted request data in the HTTP session.
_SESSION_SET_METHODS = frozenset({"setAttribute", "putValue"})
_SESSION_QUALIFIERS = frozenset({
    "session", "httpSession", "sess", "userSession", "req_session",
    "request_session",
})

# ── LDAP ──────────────────────────────────────────────────────────────────────

_LDAP_HINTS = frozenset({
    "DirContext", "InitialDirContext", "LdapContext",
    "javax.naming", "NamingEnumeration",
    "com.unboundid.ldap", "org.springframework.ldap", "LDAPConnection", "LdapTemplate",
})
# UnboundID Filter factories that take a value as data (escaped); only Filter.create(String) parses raw text.
_LDAP_SAFE_FILTER_FACTORIES = frozenset({
    "createEqualityFilter", "createSubstringFilter", "createGreaterOrEqualFilter",
    "createLessOrEqualFilter", "createPresenceFilter", "createApproximateMatchFilter",
})
_LDAP_AUTH_PATH_WORDS = ("admin", "login", "auth", "private", "internal", "secure", "manage", "account", "user")
_JAXB_HARDENING_MARKERS = (
    "isSupportingExternalEntities", "SUPPORT_DTD", "FEATURE_SECURE_PROCESSING", "ACCESS_EXTERNAL_DTD",
    "disallow-doctype-decl", "external-general-entities", "IS_SUPPORTING_EXTERNAL_ENTITIES",
)

_LDAP_SEARCH_METHODS = frozenset({"search", "lookup", "bind", "getAttributes"})

# ── XPath injection ────────────────────────────────────────────────────────────
# File-level markers that indicate XPath API usage — used to avoid FPs from
# other evaluate()/compile() calls (e.g. JavaScript engines, regex Pattern.compile).
_XPATH_FILE_HINTS = frozenset({
    "XPathFactory", "javax.xml.xpath", "XPathConstants", "XPathExpression",
})

# Sink methods on javax.xml.xpath.XPath and XPathExpression.
# evaluate(expression, context, ...) — first arg is the XPath query string.
# compile(expression) — the expression itself is the sink.
_XPATH_SINK_METHODS = frozenset({"evaluate", "compile"})

# ── Insecure cookie ────────────────────────────────────────────────────────────
# Only flag when the developer explicitly passes false — "missing call" heuristics
# produce too many FPs in real codebases (non-HTTPS dev contexts, non-sensitive
# cookies, etc.).  Explicit setSecure(false) / setHttpOnly(false) is unambiguous.
_COOKIE_FLAG_METHODS = frozenset({"setSecure", "setHttpOnly"})


# Spring MVC: method parameters carrying these annotations receive user-supplied data.
# Equivalent in taint terms to request.getParameter() on the same value.
_SPRING_PARAM_ANNOTATIONS = frozenset({
    "RequestParam", "PathVariable", "RequestBody",
    "RequestHeader", "CookieValue", "MatrixVariable",
    "ModelAttribute",
})

# String-format validation methods whose presence in an if-guard condition
# (followed by throw/return) marks the variable as format-validated (CLEAN).
# Null/empty checks are intentionally excluded: they prove non-null but do
# not sanitize content against injection.
_JAVA_GUARD_VALIDATION_METHODS = frozenset({
    "matches",          # String.matches(regex) — whitelist regex guard
    "isNumeric",        # Apache Commons StringUtils.isNumeric()
    "isAlpha",          # Apache Commons StringUtils.isAlpha()
    "isAlphanumeric",   # Apache Commons StringUtils.isAlphanumeric()
    "isDigitsOnly",     # Android TextUtils.isDigitsOnly()
    "isValid",          # Bean Validation / custom Validator.isValid()
    "validate",         # Custom validation utility
})

# ── Android AOSP taint sources ────────────────────────────────────────────────

# Intent getter methods — all return caller-controlled data.
_INTENT_GETTERS = frozenset({
    "getStringExtra", "getIntExtra", "getLongExtra", "getBooleanExtra",
    "getFloatExtra", "getDoubleExtra", "getByteExtra", "getCharExtra",
    "getShortExtra", "getBundleExtra", "getSerializableExtra",
    "getParcelableExtra", "getParcelableArrayExtra", "getStringArrayExtra",
    "getCharSequenceExtra", "getDataString", "getAction",
    "getExtras",
})

_INTENT_QUALIFIERS = frozenset({
    "intent", "mIntent", "i", "in", "msg", "launchIntent",
    "callerIntent", "receivedIntent", "data",
})

# Bundle getter methods (from getExtras(), onSaveInstanceState args, etc.)
_BUNDLE_GETTERS = frozenset({
    "getString", "getInt", "getLong", "getBoolean", "getFloat", "getDouble",
    "getByte", "getChar", "getCharSequence", "getParcelable", "getSerializable",
    "getStringArrayList", "getCharSequenceArrayList",
})

_BUNDLE_QUALIFIERS = frozenset({
    "bundle", "extras", "args", "data", "b", "mBundle",
    "savedState", "savedInstanceState", "options",
})

# ContentResolver / Cursor: values from query() results are caller-controlled
_CURSOR_GETTERS = frozenset({
    "getString", "getInt", "getLong", "getFloat", "getDouble",
    "getBlob", "getShort",
})
_CURSOR_QUALIFIERS = frozenset({
    "cursor", "c", "cur", "mCursor", "resultCursor", "result",
})

# External storage paths are attacker-influenced (other apps can write there)
_EXTERNAL_STORAGE_METHODS = frozenset({
    "getExternalStorageDirectory", "getExternalFilesDir",
    "getExternalCacheDir", "getExternalStoragePublicDirectory",
    "getExternalMediaDirs", "getExternalStorageState",
})

# ── Android guard/sanitizer patterns ─────────────────────────────────────────

# Permission-enforcement methods that throw SecurityException if caller lacks
# permission.  They narrow the *caller's* trust but do NOT sanitize data content.
# Detected in method preambles to add a note to findings (lower-severity variant).
_ANDROID_PERMISSION_GUARDS = frozenset({
    "enforceCallingPermission", "enforceCallingOrSelfPermission",
    "enforcePermission", "enforceCallingUriPermission", "enforceUriPermission",
    "checkCallingPermission", "checkCallingOrSelfPermission",
    "checkPermission", "checkSelfPermission", "requirePermission",
    "checkOpNoThrow", "checkOp", "noteOp", "noteOpNoThrow",
})

# Path-canonicalization: getCanonicalPath()/toRealPath() resolves `../` sequences.
# When the canonical path is subsequently compared against an allowed root,
# path traversal is blocked.  We treat the call itself as a partial sanitizer
# (reduces severity) but do NOT fully kill taint — the check might be absent.
_PATH_CANON_METHODS = frozenset({
    "getCanonicalPath", "getCanonicalFile", "toRealPath",
})

# ── Android Intent launch sinks (Intent injection / redirection) ──────────────

_ANDROID_LAUNCH_METHODS = frozenset({
    "startActivity", "startActivityForResult", "startActivityIfNeeded",
    "startService", "stopService", "bindService", "startForegroundService",
    "sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast",
    "sendBroadcastAsUser", "sendOrderedBroadcastAsUser",
})

# Intent construction/mutation methods that incorporate tainted data into an Intent
_INTENT_MUTATORS = frozenset({
    "setData", "setAction", "setClassName", "setComponent", "setPackage",
    "setDataAndNormalize", "setDataAndType", "setDataAndTypeAndNormalize",
    "parseUri",
})

# Android privileged sinks — methods that affect system-level state
# and therefore require proper caller permission checks (CWE-862).
_ANDROID_PRIVILEGED_SINKS = frozenset({
    # Permission grant/revoke
    "grantPermission", "revokePermission",
    "grantRuntimePermission", "revokeRuntimePermission",
    "grantRuntimePermissions", "revokeRuntimePermissions",
    "setPermissionEnforced",
    # Package management
    "installPackage", "deletePackage", "uninstall",
    "setPackageStopState", "forceStopPackage",
    "setApplicationEnabledSetting",
    # Account management
    "addAccount", "removeAccount", "invalidateAuthToken", "clearPassword",
    "updateCredentials",
    # Process / user control
    "killBackgroundProcesses",
    "removeUser", "setUserRestriction", "setApplicationRestrictions",
    "setUserEnabled", "createUser",
    # Content provider external acquisition
    "acquireContentProviderExternal",
    # Broadcast with user scope (requires INTERACT_ACROSS_USERS)
    "sendBroadcastAsUser", "sendOrderedBroadcastAsUser",
})

# Settings class qualifiers and mutator methods for Settings injection detection
_SETTINGS_QUALIFIERS = frozenset({
    "Settings.Secure", "Settings.System", "Settings.Global",
    "android.provider.Settings.Secure",
    "android.provider.Settings.System",
    "android.provider.Settings.Global",
})
_SETTINGS_PUT_METHODS = frozenset({"putString", "putInt", "putLong", "putFloat", "putStringForUser"})

# ── taint helpers ──────────────────────────────────────────────────────────────

def _type_name(ref_type) -> str:
    """Return the leaf class name from a javalang ReferenceType (handles java.util.Random etc.)."""
    while getattr(ref_type, "sub_type", None) is not None:
        ref_type = ref_type.sub_type
    return getattr(ref_type, "name", "") or ""


def _node_line(node) -> int:
    pos = getattr(node, "position", None)
    if pos and hasattr(pos, "line"):
        return pos.line
    return 0


def _creator_line(path, node) -> int:
    """Line of a `new X(...)`: javalang gives ClassCreator no position, so use the nearest ancestor's."""
    line = _node_line(node)
    if not line:
        for anc in reversed(path):
            line = _node_line(anc)
            if line:
                break
    return line


# ── Round 3: header/CRLF, JSONP, JSON/XML deserialization helpers ─────────────
_CRLF_STRIP_MEMBERS = frozenset({"replaceAll", "replace", "replaceFirst"})
_CRLF_STRIP_PAT_RE = re.compile(r'\\[rnsRpWw]|\[\^|\\\\u000[aAdD]|\\u000[aAdD]')
_CRLF_SAFE_MEMBERS = frozenset({"escapeJava", "escapeEcmaScript", "deleteWhitespace",
                                "encodeForHTML", "encodeURIComponent", "encodeUriComponent"})
_JSONP_NAME_RE = re.compile(r"(?i)callback|jsonp|^cb$|^func(tion)?(name)?$|^fn$")
_FASTJSON_QUALIFIERS = frozenset({"JSON", "JSONObject", "JSONArray"})
_XSTREAM_GUARDS = ("allowTypes", "addPermission", "setupDefaultSecurity", "allowTypeHierarchy",
                   "allowTypesByWildcard", "allowTypesByRegExp", "denyTypes", "SecurityPermission")
_JSON_TYPE_INFO_RE = re.compile(r'@\s*(?:\w+\.)*JsonTypeInfo\s*\(\s*use\s*=\s*(?:\w+\.)*(?:Id\.)?(?:MINIMAL_)?CLASS\b')


def _crlf_neutralised(node) -> bool:
    """True if the expression strips/encodes CR/LF (regex strip, StringUtils.remove*, escapeJava ...)."""
    cur = [node]
    seen = 0
    while cur and seen < 12:
        n = cur.pop()
        seen += 1
        if isinstance(n, jt.MethodInvocation):
            m = n.member
            if m in _CRLF_SAFE_MEMBERS or m.startswith("remove") or m == "encode":
                return True
            if m in _CRLF_STRIP_MEMBERS:
                for a in (n.arguments or [])[:1]:
                    if isinstance(a, jt.Literal) and _CRLF_STRIP_PAT_RE.search(str(a.value)):
                        return True
            for s in (n.selectors or []):
                cur.append(s)
    return False


def _flatten_plus(node) -> list:
    if isinstance(node, jt.BinaryOperation) and node.operator == "+":
        return _flatten_plus(node.operandl) + _flatten_plus(node.operandr)
    return [node]


def _is_android_source(node) -> bool:
    """True if node is an Android AOSP taint source (Intent, Bundle, Cursor, external storage)."""
    if not isinstance(node, jt.MethodInvocation):
        return False
    q = str(node.qualifier or "")
    # Intent getters: getStringExtra / getAction / getExtras etc.
    # These methods only exist on Intent, so any qualifier is fine.
    if node.member in _INTENT_GETTERS:
        return True
    # A-2: getIntent() — retrieves the Intent that started this Activity, carrying
    # data from any caller app (including malicious ones for exported activities).
    # getArguments() — Fragment arguments bundle, set by the calling code.
    # Both return untrusted data in the inter-component channel.
    if node.member in ("getIntent", "getArguments", "getLaunchIntentForPackage",
                       "getParentActivityIntent"):
        return True
    # Bundle getters: require the qualifier to look like a Bundle variable to avoid
    # FP on arbitrary getString() calls (e.g. ResourceBundle, JSONObject).
    if node.member in _BUNDLE_GETTERS and q in _BUNDLE_QUALIFIERS:
        return True
    # Cursor getters from ContentProvider query results
    if node.member in _CURSOR_GETTERS and q in _CURSOR_QUALIFIERS:
        return True
    # Environment.getExternalStorageDirectory() — attacker-influenced paths
    if node.member in _EXTERNAL_STORAGE_METHODS:
        return True
    return False


def _expr_provenance(expr) -> "tuple[set[str], set[str]]":
    """(kinds the expression itself produces, bare variable names it reads)."""
    kinds: set[str] = set()
    names: set[str] = set()
    for _, n in expr.filter(javalang.ast.Node):
        if isinstance(n, jt.MethodInvocation):
            if n.member == "getInputStream":
                kinds.add("stream")
            elif n.member in _RESULT_PRODUCERS:
                kinds.add("resultset")
        elif isinstance(n, jt.MemberReference):
            if n.qualifier == "System" and n.member == "in":
                kinds.add("stream")
            elif not n.qualifier:
                names.add(n.member)
    return kinds, names


def _mark_receiver_sources_unchecked(tree) -> None:
    """Tag readLine()/getString()-style calls whose receiver is traced to external input.

    A reader counts when it is built (transitively) from Socket/URLConnection.getInputStream()
    or System.in; a result set when it is declared as one or comes from executeQuery().
    Calls on other receivers (file readers, JSON objects, resource bundles) stay untainted.
    """
    if not _RECEIVER_KIND_METHODS:
        return
    assigned: dict[str, list] = {}
    for _, d in tree.filter(jt.VariableDeclarator):
        if d.initializer is not None:
            assigned.setdefault(d.name, []).append(d.initializer)
    for _, a in tree.filter(jt.Assignment):
        lhs = a.expressionl
        if isinstance(lhs, jt.This) and lhs.selectors and isinstance(lhs.selectors[0], jt.MemberReference):
            lhs = lhs.selectors[0]
        if isinstance(lhs, jt.MemberReference):
            assigned.setdefault(lhs.member, []).append(a.value)
    kinds: dict[str, set[str]] = {}
    for name, types in _declared_types(tree).items():
        if types & _RESULTSET_TYPES:
            kinds.setdefault(name, set()).add("resultset")
    prov = {name: [_expr_provenance(e) for e in exprs] for name, exprs in assigned.items()}
    for _ in range(4):
        changed = False
        for name, items in prov.items():
            have = kinds.setdefault(name, set())
            before = len(have)
            for own, refs in items:
                have |= own
                for r in refs:
                    have |= kinds.get(r, set())
            changed = changed or len(have) != before
        if not changed:
            break
    for _, node in tree.filter(jt.MethodInvocation):
        want = _RECEIVER_KIND_METHODS.get(node.member)
        if want and node.qualifier and want in kinds.get(str(node.qualifier).split(".")[-1], ()):
            node._recv_ok = True


def _mark_receiver_sources(tree) -> None:
    """Never let provenance tagging abort a file's analysis."""
    try:
        _mark_receiver_sources_unchecked(tree)
    except Exception:
        pass


def _is_any_qualifier_taint(node) -> bool:
    """True for a custom_taint_sources.json any-qualifier method, honouring its receiver kind."""
    if node.member not in _ANY_QUALIFIER_TAINT_METHODS:
        return False
    if node.member in _RECEIVER_KIND_METHODS:
        return getattr(node, "_recv_ok", False)
    return True


def _is_request_source(node) -> bool:
    """True if node is a direct call to a servlet/framework request getter or AOSP source."""
    if not isinstance(node, jt.MethodInvocation):
        return False
    if _is_any_qualifier_taint(node):
        return True
    if _is_android_source(node):
        return True
    # Properties.getProperty() reads from external files (potentially user-controlled).
    # Excluded: System.getProperty() is JVM configuration, not user input (cf. os.environ).
    if node.member == "getProperty":
        q = str(node.qualifier or "")
        if q and q != "System":
            return True
    if node.member in ("getRequestBody", "readRequestBody"):
        # helper(request): returns the raw body of the request passed in
        return any(isinstance(a, jt.MemberReference) and not a.qualifier and a.member in _REQUEST_OBJECTS
                   for a in (node.arguments or []))
    if node.member not in _REQUEST_METHODS:
        return False
    q = node.qualifier or ""
    return (not q) or str(q) in _REQUEST_OBJECTS


def _is_excluded_jvm_source(node) -> bool:
    """True if node is System.getenv() or System.getProperty() — JVM config, not user input."""
    if not isinstance(node, jt.MethodInvocation):
        return False
    if node.member not in ("getenv", "getProperty"):
        return False
    return str(node.qualifier or "") == "System"


def _concat_varnames(node) -> "set[str]":
    """Collect bare (unqualified) MemberReference names from a + concat expression tree."""
    result: set[str] = set()
    if isinstance(node, jt.BinaryOperation) and node.operator == "+":
        result |= _concat_varnames(node.operandl)
        result |= _concat_varnames(node.operandr)
    elif isinstance(node, jt.MemberReference) and not str(node.qualifier or ""):
        result.add(node.member)
    return result


def _var_from_excluded_only(varname: str, tree) -> bool:
    """True if every assignment of *varname* in *tree* is from System.getenv/getProperty."""
    found = False
    for _, lvd in tree.filter(jt.LocalVariableDeclaration):
        for decl in (lvd.declarators or []):
            if decl.name == varname:
                init = getattr(decl, "initializer", None)
                if init is not None:
                    found = True
                    if not _is_excluded_jvm_source(init):
                        return False
    for _, se in tree.filter(jt.StatementExpression):
        asgn = getattr(se, "expression", None)
        if not isinstance(asgn, jt.Assignment):
            continue
        lhs = asgn.expressionl
        if (isinstance(lhs, jt.MemberReference)
                and not str(lhs.qualifier or "")
                and lhs.member == varname):
            found = True
            if not _is_excluded_jvm_source(asgn.value):
                return False
    return found


# ── Constant expression evaluator (for dead-code elimination) ──────────────────

def _eval_const_expr(node, const_ints: dict, const_strings: dict) -> "int | None":
    """Evaluate an arithmetic/comparison expression as a constant integer.

    Returns an integer (0 = false, non-zero = true for boolean ops) or None if
    the expression depends on non-constant values.
    """
    if node is None:
        return None
    if isinstance(node, jt.Literal):
        v = str(node.value or "")
        try:
            return int(v)
        except ValueError:
            pass
        if v == "true":
            return 1
        if v == "false":
            return 0
        # char literal: 'A' → 65
        if len(v) >= 3 and v[0] == "'" and v[-1] == "'":
            inner = v[1:-1]
            if len(inner) == 1:
                return ord(inner)
        # hex integer: 0xFF
        if v.startswith(("0x", "0X")):
            try:
                return int(v, 16)
            except Exception:
                pass
        # long literal: 86L
        if v.endswith(("l", "L")):
            try:
                return int(v[:-1])
            except Exception:
                pass
        return None
    if isinstance(node, jt.MemberReference):
        return const_ints.get(node.member)
    if isinstance(node, jt.BinaryOperation):
        lv = _eval_const_expr(node.operandl, const_ints, const_strings)
        rv = _eval_const_expr(node.operandr, const_ints, const_strings)
        if lv is None or rv is None:
            return None
        op = node.operator
        try:
            if op == "+":   return lv + rv
            if op == "-":   return lv - rv
            if op == "*":   return lv * rv
            if op == "/":   return lv // rv if rv else None
            if op == "%":   return lv % rv if rv else None
            if op == ">":   return int(lv > rv)
            if op == "<":   return int(lv < rv)
            if op == ">=":  return int(lv >= rv)
            if op == "<=":  return int(lv <= rv)
            if op == "==":  return int(lv == rv)
            if op == "!=":  return int(lv != rv)
            if op == "&&":  return int(bool(lv) and bool(rv))
            if op == "||":  return int(bool(lv) or bool(rv))
        except Exception:
            pass
        return None
    if isinstance(node, jt.MethodInvocation) and node.member == "charAt":
        args = node.arguments or []
        if args:
            n = _eval_const_expr(args[0], const_ints, const_strings)
            if n is not None:
                q = str(node.qualifier or "")
                # "literal".charAt(N)
                if len(q) >= 2 and q[0] == '"' and q[-1] == '"':
                    s = q[1:-1]
                    if 0 <= n < len(s):
                        return ord(s[n])
                # variable.charAt(N) where variable = "literal"
                if q in const_strings:
                    s = const_strings[q]
                    if 0 <= n < len(s):
                        return ord(s[n])
    return None


def _collect_const_context(tree, properties: "dict | None" = None):
    """Collect constant integer/char/string variable values from the tree.

    Also resolves Properties.getProperty("key", default) calls: if the key
    exists in *properties* (a pre-loaded .properties dict), the runtime value
    is used; otherwise the literal default argument is used as a fallback.

    Returns (const_ints, const_strings) where const_ints maps variable name → int
    and const_strings maps variable name → str value (without surrounding quotes).
    """
    const_ints: dict = {}
    const_strings: dict = {}
    try:
        for _, node in tree.filter(jt.LocalVariableDeclaration):
            for decl in node.declarators:
                init = decl.initializer
                if init is None:
                    continue
                if isinstance(init, jt.Literal):
                    v = str(init.value or "")
                    # Integer or boolean literal
                    try:
                        const_ints[decl.name] = int(v)
                        continue
                    except ValueError:
                        pass
                    if v == "true":
                        const_ints[decl.name] = 1
                        continue
                    if v == "false":
                        const_ints[decl.name] = 0
                        continue
                    # char literal: 'B' → 66
                    if len(v) >= 3 and v[0] == "'" and v[-1] == "'":
                        inner = v[1:-1]
                        if len(inner) == 1:
                            const_ints[decl.name] = ord(inner)
                            continue
                    # String literal: "ABC" → const_strings entry
                    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                        const_strings[decl.name] = v[1:-1]
                        continue
                # charAt() call producing a constant char: char c = guess.charAt(1)
                if isinstance(init, jt.MethodInvocation) and init.member == "charAt":
                    val = _eval_const_expr(init, const_ints, const_strings)
                    if val is not None:
                        const_ints[decl.name] = val
                # Properties.getProperty("key", "default") — resolve via loaded .properties
                if isinstance(init, jt.MethodInvocation) and init.member == "getProperty":
                    _gp_args = init.arguments or []
                    if _gp_args:
                        _key = _literal_str(_gp_args[0])
                        _resolved: "str | None" = None
                        if _key and properties:
                            _resolved = properties.get(_key)
                        if _resolved is None and len(_gp_args) >= 2:
                            _resolved = _literal_str(_gp_args[1])
                        if _resolved is not None:
                            const_strings[decl.name] = _resolved
    except Exception:
        pass
    # Track SE-level mutations: x++, x--, x = lit, x += lit, x -= lit, x *= lit.
    # Processed in AST order so increments accumulated after the initial declaration.
    try:
        for _, se in tree.filter(jt.StatementExpression):
            expr = getattr(se, "expression", None)
            if expr is None:
                continue
            if (isinstance(expr, jt.MemberReference)
                    and not (expr.qualifier or "")
                    and expr.member in const_ints):
                ops = (getattr(expr, "postfix_operators", None) or []) + \
                      (getattr(expr, "prefix_operators", None) or [])
                if "++" in ops:
                    const_ints[expr.member] += 1
                elif "--" in ops:
                    const_ints[expr.member] -= 1
            elif (isinstance(expr, jt.Assignment)
                  and isinstance(expr.expressionl, jt.MemberReference)
                  and not (expr.expressionl.qualifier or "")):
                vname = expr.expressionl.member
                rhs_val = _eval_const_expr(expr.value, const_ints, const_strings)
                if rhs_val is not None:
                    op = getattr(expr, "type", "=")
                    if op == "=":
                        const_ints[vname] = rhs_val
                    elif op == "+=" and vname in const_ints:
                        const_ints[vname] += rhs_val
                    elif op == "-=" and vname in const_ints:
                        const_ints[vname] -= rhs_val
                    elif op == "*=" and vname in const_ints:
                        const_ints[vname] *= rhs_val
    except Exception:
        pass
    return const_ints, const_strings


def _collect_dead_lines(tree, const_ints: dict, const_strings: dict) -> "set[int]":
    """Return line numbers of statement-level assignments/declarations in provably dead branches.

    Handles two patterns from OWASP Benchmark:
    1. IfStatement with a constant-evaluable condition
    2. SwitchStatement with a constant-evaluable switch expression

    IMPORTANT: in javalang, statement-level assignments ``bar = param;`` are wrapped in
    StatementExpression (which carries the line number), not in Assignment directly.
    So we collect StatementExpression lines, not Assignment lines.
    """
    dead: set = set()

    def _pos_line(node) -> int:
        pos = getattr(node, "position", None)
        return pos.line if pos else -1

    def _mark_subtree(block) -> None:
        if block is None:
            return
        # Handle single-statement else/then without braces: the block IS a StatementExpression
        if isinstance(block, jt.StatementExpression):
            ln = _pos_line(block)
            if ln > 0:
                dead.add(ln)
        elif isinstance(block, jt.LocalVariableDeclaration):
            ln = _pos_line(block)
            if ln > 0:
                dead.add(ln)
        # Recurse: find all nested StatementExpression nodes (assignments AND method calls)
        try:
            for _, se in block.filter(jt.StatementExpression):
                ln = _pos_line(se)
                if ln > 0:
                    dead.add(ln)
        except Exception:
            pass
        try:
            for _, d in block.filter(jt.LocalVariableDeclaration):
                ln = _pos_line(d)
                if ln > 0:
                    dead.add(ln)
        except Exception:
            pass

    try:
        for _, if_node in tree.filter(jt.IfStatement):
            val = _eval_const_expr(if_node.condition, const_ints, const_strings)
            if val is None:
                continue
            # condition always True → else branch is dead; always False → then branch
            dead_block = if_node.else_statement if val != 0 else if_node.then_statement
            _mark_subtree(dead_block)
    except Exception:
        pass

    try:
        for _, sw in tree.filter(jt.SwitchStatement):
            sw_val = _eval_const_expr(sw.expression, const_ints, const_strings)
            if sw_val is None:
                continue
            # Track whether a prior live case fell through (no break/return).
            # Fall-through makes the next case live even if its label doesn't match.
            live_and_falling = False
            for case in (sw.cases or []):
                # In javalang, case.case is a list of Literals (empty = default)
                case_literals = case.case if isinstance(case.case, list) else (
                    [case.case] if case.case is not None else []
                )
                if not case_literals:
                    # default: live only if a prior case fell through, else dead
                    if not live_and_falling:
                        _mark_subtree(case)
                    live_and_falling = False
                    continue
                # This case directly matches the constant switch value
                case_direct = any(
                    _eval_const_expr(lit, const_ints, const_strings) == sw_val
                    for lit in case_literals
                )
                is_live = case_direct or live_and_falling
                if not is_live:
                    _mark_subtree(case)
                # A live case falls through if it has no break/return in its body
                stmts = getattr(case, "statements", None) or []
                has_terminator = any(
                    isinstance(s, (jt.BreakStatement, jt.ReturnStatement))
                    for s in stmts
                )
                live_and_falling = is_live and not has_terminator
    except Exception:
        pass

    return dead


# ── taint propagation ──────────────────────────────────────────────────────────

# Methods on Collection/Map objects whose return value is a boolean/integer meta-query
# and does NOT expose the underlying data.  Even when called on a tainted collection,
# these do not propagate taint to their result.
_TAINT_SAFE_QUERY_METHODS = frozenset({
    "size", "length", "isEmpty", "contains", "containsKey", "containsValue",
    "hashCode", "indexOf", "lastIndexOf", "equals", "compareTo",
})

# List-mutation methods that add elements (treated like "add" for taint tracking).
_LIST_ADD_METHODS = frozenset({
    "add", "addLast", "addFirst", "push", "offer",
    "offerLast", "offerFirst",
})

# List retrieval methods that return the last / first element (no index arg).
_LIST_GET_LAST  = frozenset({"getLast", "peekLast", "pollLast"})
_LIST_GET_FIRST = frozenset({"getFirst", "peekFirst", "pollFirst", "peek", "element", "pop", "poll"})

# Collection / map mutation methods where a tainted VALUE arg taints the container.
# Used by Phase 3 to propagate taint into Vector/HashMap/List passed cross-file.
_COLLECTION_MUTATE_METHODS = frozenset({
    "add", "addLast", "addFirst", "push", "offer",
    "offerLast", "offerFirst", "set", "put", "putIfAbsent",
})


def _is_basename_chain(node) -> bool:
    """`new File(x).getName()`: only the last path segment of x is used."""
    if not isinstance(node, jt.ClassCreator) or _type_name(node.type) != "File":
        return False
    return any(isinstance(sel, jt.MethodInvocation) and sel.member in _BASENAME_METHODS
               for sel in (node.selectors or []))


def _san_method_names() -> frozenset:
    ctx = getattr(_java_cf_local, "ctx", None)
    a = getattr(ctx, "sanitizing_methods", None) or ()
    b = getattr(_java_cf_local, "file_san", None) or ()
    return frozenset(a) | frozenset(b) if (a or b) else frozenset()


def _is_tainted(node, tainted: "set[str]", const_ints: "dict | None" = None) -> bool:
    """Recursively check whether a javalang expression node carries taint."""
    if node is None:
        return False
    if isinstance(node, jt.MethodInvocation):
        if _is_request_source(node):
            return True
        # Reduced to a bare file name: FilenameUtils.getName(x) / FilenameUtils.getBaseName(x)
        if node.member in _BASENAME_METHODS and str(node.qualifier or "") == "FilenameUtils":
            return False
        # Known XSS sanitizers: taint is neutralized, do not propagate
        if node.member in _XSS_SANITIZER_METHODS:
            return False
        # Validate-and-return helper (returns the checked input or null): result is clean
        if node.member in _san_method_names():
            return False
        # Boolean/numeric query methods never expose underlying collection data
        if node.member in _TAINT_SAFE_QUERY_METHODS:
            return False
        q = str(node.qualifier or "")
        # Propagate through qualifier chain: taintedVar.getValue(), nextElement(), etc.
        if q and q in tainted:
            return True
        if any(_is_tainted(a, tainted, const_ints) for a in (node.arguments or [])):
            return True
        # Base64.getDecoder().decode(tainted): the argument lives on the chained selector
        if node.member in _BASE64_DECODER_GETTERS and node.selectors:
            for sel in node.selectors:
                if (isinstance(sel, jt.MethodInvocation) and sel.member == "decode"
                        and any(_is_tainted(a, tainted, const_ints) for a in (sel.arguments or []))):
                    return True
        return False
    if isinstance(node, jt.MemberReference):
        if node.member in tainted:
            return True
        q = str(node.qualifier or "")
        if q:
            # obj.field virtual variable: "obj::field" added by post-fixpoint field pass
            if "." not in q and f"{q}::{node.member}" in tainted:
                return True
            # Propagate through chained field access: taintedObj.field1.field2
            # Only triggers when qualifier has a dot (avoids simple obj.field over-tainting).
            if "." in q and q.split(".")[0] in tainted:
                return True
        return False
    if isinstance(node, jt.BinaryOperation):
        return _is_tainted(node.operandl, tainted, const_ints) or _is_tainted(node.operandr, tainted, const_ints)
    if isinstance(node, jt.Literal):
        return False
    if isinstance(node, jt.ClassCreator):
        if _is_basename_chain(node):
            return False
        return any(_is_tainted(a, tainted, const_ints) for a in (node.arguments or []))
    if isinstance(node, jt.ArrayInitializer):
        return any(_is_tainted(x, tainted, const_ints) for x in (node.initializers or []))
    if isinstance(node, jt.ArrayCreator):
        inner = getattr(node, "initializer", None)
        if inner is not None:
            return any(_is_tainted(x, tainted, const_ints) for x in (getattr(inner, "initializers", None) or []))
        return False
    if isinstance(node, jt.Cast):
        return _is_tainted(node.expression, tainted, const_ints)
    if isinstance(node, jt.TernaryExpression):
        if const_ints is not None:
            cond_val = _eval_const_expr(node.condition, const_ints, {})
            if cond_val is not None:
                branch = node.if_true if cond_val != 0 else node.if_false
                return _is_tainted(branch, tainted, const_ints)
        return _is_tainted(node.if_true, tainted, const_ints) or _is_tainted(node.if_false, tainted, const_ints)
    if isinstance(node, jt.This):
        # this.field — javalang: This(selectors=[MemberReference(member="field")])
        # this.method(args) — javalang: This(selectors=[MethodInvocation(member="m")])
        for sel in (node.selectors or []):
            if isinstance(sel, jt.MemberReference) and sel.member in tainted:
                return True
            if isinstance(sel, jt.MethodInvocation):
                if any(_is_tainted(a, tainted, const_ints) for a in (sel.arguments or [])):
                    return True
        return False
    if isinstance(node, jt.Assignment):
        # Chain assignment: o1 = o2 = ... = source; the value is the rhs which may itself
        # be an Assignment — propagate through the chain to the ultimate value.
        return _is_tainted(node.value, tainted, const_ints)
    if hasattr(node, "expression"):
        return _is_tainted(node.expression, tainted, const_ints)
    return False


def _is_tainted_raw(node, tainted_raw: "set[str]", const_ints: "dict | None" = None) -> bool:
    """Like _is_tainted but does NOT treat XSS sanitizers as cleaners.
    Used for trust-boundary checks: HTML encoding doesn't fix session storage violation."""
    if node is None:
        return False
    if isinstance(node, jt.MethodInvocation):
        if _is_request_source(node):
            return True
        if node.member in _TAINT_SAFE_QUERY_METHODS or node.member in _san_method_names():
            return False
        q = str(node.qualifier or "")
        if q and q in tainted_raw:
            return True
        if any(_is_tainted_raw(a, tainted_raw, const_ints) for a in (node.arguments or [])):
            return True
        # Chained selectors: e.g. ESAPI.encoder().encodeForHTML(taintedParam) — the outer
        # node is encoder() with no args; taint lives in the selector's arguments.
        for _sel in (node.selectors or []):
            if isinstance(_sel, jt.MethodInvocation):
                if any(_is_tainted_raw(a, tainted_raw, const_ints) for a in (_sel.arguments or [])):
                    return True
        return False
    if isinstance(node, jt.MemberReference):
        if node.member in tainted_raw:
            return True
        q = str(node.qualifier or "")
        if q and "." not in q and f"{q}::{node.member}" in tainted_raw:
            return True
        return False
    if isinstance(node, jt.BinaryOperation):
        return _is_tainted_raw(node.operandl, tainted_raw, const_ints) or _is_tainted_raw(node.operandr, tainted_raw, const_ints)
    if isinstance(node, jt.Literal):
        return False
    if isinstance(node, jt.ClassCreator):
        return any(_is_tainted_raw(a, tainted_raw, const_ints) for a in (node.arguments or []))
    if isinstance(node, jt.Cast):
        return _is_tainted_raw(node.expression, tainted_raw, const_ints)
    if isinstance(node, jt.TernaryExpression):
        if const_ints is not None:
            cond_val = _eval_const_expr(node.condition, const_ints, {})
            if cond_val is not None:
                branch = node.if_true if cond_val != 0 else node.if_false
                return _is_tainted_raw(branch, tainted_raw, const_ints)
        return _is_tainted_raw(node.if_true, tainted_raw, const_ints) or _is_tainted_raw(node.if_false, tainted_raw, const_ints)
    if hasattr(node, "expression"):
        return _is_tainted_raw(node.expression, tainted_raw, const_ints)
    return False


def _analyze_local_method(
    tree,
    method_name: str,
    call_args: list,
    caller_tainted: "set[str]",
    caller_ci: dict,
) -> "bool | None":
    """Analyze a local (no-qualifier) static method's return taint.

    Returns True  → method returns tainted data given the caller's arg taint
            False → method provably returns safe data
            None  → method not found or analysis inconclusive (fall back to arg propagation)
    """
    try:
        for _, method in tree.filter(jt.MethodDeclaration):
            if method.name != method_name or not method.body:
                continue

            # @sanitizer Javadoc tag marks the method as a sanitizer — always clean output.
            doc = getattr(method, "documentation", None) or ""
            if "@sanitizer" in doc:
                return False

            # Map caller args' taint to method formal params
            params = method.parameters or []
            m_tainted: set = set()
            for i, param in enumerate(params):
                pname = getattr(param, "name", "") or ""
                if not pname:
                    continue
                if i < len(call_args) and _is_tainted(call_args[i], caller_tainted, caller_ci):
                    m_tainted.add(pname)

            # Constant context scoped to this method's body
            m_ci: dict = {}
            m_cs: dict = {}
            try:
                for _, lvd in method.filter(jt.LocalVariableDeclaration):
                    for decl in lvd.declarators:
                        if decl.initializer is None:
                            continue
                        init = decl.initializer
                        if isinstance(init, jt.Literal):
                            v = str(init.value or "")
                            try:
                                m_ci[decl.name] = int(v)
                                continue
                            except ValueError:
                                pass
                            if len(v) >= 3 and v[0] == "'" and v[-1] == "'":
                                inner = v[1:-1]
                                if len(inner) == 1:
                                    m_ci[decl.name] = ord(inner)
                                    continue
                            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                                m_cs[decl.name] = v[1:-1]
                        elif isinstance(init, jt.MethodInvocation) and init.member == "charAt":
                            val = _eval_const_expr(init, m_ci, m_cs)
                            if val is not None:
                                m_ci[decl.name] = val
            except Exception:
                pass

            # Dead lines within method (handles if/switch dead branches)
            m_dead = _collect_dead_lines(method, m_ci, m_cs)

            def _m_line(n) -> int:
                pos = getattr(n, "position", None)
                return pos.line if pos else -1

            # Fixed-point taint propagation within this method's scope
            for _ in range(4):
                chg = False
                try:
                    for _, lvd in method.filter(jt.LocalVariableDeclaration):
                        if _m_line(lvd) in m_dead:
                            continue
                        for decl in lvd.declarators:
                            if decl.name not in m_tainted and decl.initializer:
                                if _is_tainted(decl.initializer, m_tainted, m_ci):
                                    m_tainted.add(decl.name)
                                    chg = True
                except Exception:
                    pass
                try:
                    for _, se in method.filter(jt.StatementExpression):
                        if not isinstance(getattr(se, "expression", None), jt.Assignment):
                            continue
                        if _m_line(se) in m_dead:
                            continue
                        assign = se.expression
                        lhs = assign.expressionl
                        if isinstance(lhs, jt.MemberReference) and lhs.member not in m_tainted:
                            if _is_tainted(assign.value, m_tainted, m_ci):
                                m_tainted.add(lhs.member)
                                chg = True
                except Exception:
                    pass
                if not chg:
                    break

            # Check every return statement for taint
            try:
                for _, ret in method.filter(jt.ReturnStatement):
                    if ret.expression is not None and _is_tainted(ret.expression, m_tainted, m_ci):
                        return True
            except Exception:
                pass
            return False  # All returns are safe
    except Exception:
        pass
    return None  # Method not found → fall back to arg-based propagation


def _analyze_remote_method(
    method_name: str,
    call_args: list,
    caller_tainted: "set[str]",
    caller_ci: dict,
) -> "bool | None":
    """Analyze a method defined in another file using the cross-file context.

    Returns True  → at least one remote candidate returns tainted data
            False → all found candidates return safe data
            None  → method not found in remote context (fall through to arg propagation)
    """
    ctx = _get_java_cf_ctx()
    if ctx is None:
        return None
    entries = ctx.remote_methods.get(method_name)
    if not entries:
        return None

    found_any = False
    for (tree, _fp) in entries:
        result = _analyze_local_method(tree, method_name, call_args, caller_tainted, caller_ci)
        if result is True:
            return True
        if result is False:
            found_any = True
        # result is None → this tree has no matching method (shouldn't happen since we
        # indexed by method name, but guard against parse/filter edge cases)
    return False if found_any else None


def _find_setter_field(tree, method_name: str) -> "str | None":
    """Return the instance field name assigned in a single-arg setter, or None.

    Matches the pattern: void methodName(Type p) { this.field = p; }
    In javalang, `this.field = p` has LHS as This{selectors=[MemberReference{field}]}.
    Results are cached per tree: the fixed-point taint loop asks for the same names many times
    and each lookup walks every method of the file.
    """
    cache = getattr(tree, "_vs_setter_cache", None)
    if cache is None:
        cache = {}
        try:
            tree._vs_setter_cache = cache
        except Exception:
            pass
    if method_name not in cache:
        cache[method_name] = _find_setter_field_uncached(tree, method_name)
    return cache[method_name]


def _find_setter_field_uncached(tree, method_name: str) -> "str | None":
    try:
        for _, method in tree.filter(jt.MethodDeclaration):
            if method.name != method_name:
                continue
            params = method.parameters or []
            if len(params) != 1:
                continue
            param_name = getattr(params[0], "name", None)
            if not param_name:
                continue
            if not method.body:
                continue
            for _, stmt in method.filter(jt.StatementExpression):
                expr = getattr(stmt, "expression", None)
                if not isinstance(expr, jt.Assignment):
                    continue
                lhs = expr.expressionl
                rhs = expr.value
                # javalang represents `this.field = p` as This{selectors=[MemberRef{field}]}
                if isinstance(lhs, jt.This):
                    sels = getattr(lhs, "selectors", None) or []
                    if len(sels) == 1 and isinstance(sels[0], jt.MemberReference):
                        field_name = sels[0].member
                        if isinstance(rhs, jt.MemberReference) and rhs.member == param_name:
                            return field_name
    except Exception:
        pass
    return None


def _collect_tainted(tree) -> "tuple[set[str], set[str]]":
    """Multi-pass fixed-point taint collector with dead-branch elimination.

    Handles:
    - LocalVariableDeclaration  (String param = request.getParameter(...))
    - Assignment                (param = request.getHeader(...), re-assignments)
    - ForStatement w/ EnhancedForControl  (for (Cookie c : taintedCookies))
    - Dead-code branches from constant if/switch conditions are skipped
    """
    tainted: set = set()
    # Parallel set: propagates through XSS sanitizers (for trust-boundary checks where
    # HTML encoding doesn't neutralize the session-storage violation).
    tainted_raw: set = set()

    # Constant context enables dead-branch skipping and constant-condition ternary
    const_ints, const_strings = _collect_const_context(tree)
    dead_lines = _collect_dead_lines(tree, const_ints, const_strings)

    # Key-matched HashMap taint tracking: {map_var_name → set_of_tainted_key_literals}
    # When map.put("key", tainted_val) is seen, "key" is added.
    # When map.get("key") is read with a matching tainted key, the result is tainted.
    map_tainted_keys: dict = {}

    # Ordered list state tracking: {list_var → [is_tainted_at_index_0, ...]}
    # Populated by list.add/remove/set SE calls; read by list.get checks.
    list_contents: dict = {}

    # Getter/setter object field taint: {obj_var → set_of_tainted_field_names}
    # When obj.setX(tainted) matches a setter pattern this.field = param, record field.
    # Objects with any tainted field are merged into tainted so obj.getX() propagates.
    obj_field_tainted: dict = {}

    def _line_of(node) -> int:
        pos = getattr(node, "position", None)
        return pos.line if pos else -1

    def _map_get_tainted(node, map_keys: dict) -> bool:
        """Return True if node is map.get(key_literal) where key is in map_keys[map]."""
        inner = node.expression if isinstance(node, jt.Cast) else node
        if not isinstance(inner, jt.MethodInvocation) or inner.member != "get":
            return False
        q = str(inner.qualifier or "")
        if not q or q not in map_keys:
            return False
        args = inner.arguments or []
        if not args:
            return False
        key = _literal_str(args[0])
        return key is not None and key in map_keys[q]

    # Spring MVC: collect @RequestParam / @PathVariable / @RequestBody annotated
    # method parameters as taint sources before the fixed-point propagation loop.
    try:
        for _, method in tree.filter(jt.MethodDeclaration):
            for param in (method.parameters or []):
                for ann in (getattr(param, "annotations", None) or []):
                    if getattr(ann, "name", "") in _SPRING_PARAM_ANNOTATIONS:
                        pname = getattr(param, "name", "")
                        if pname:
                            tainted.add(pname)
                            tainted_raw.add(pname)
                        break
            for pname in _implicit_spring_params(method):
                tainted.add(pname)
                tainted_raw.add(pname)
    except Exception:
        pass

    # Android AOSP: Binder stub entrypoints (onTransact, handleMessage) receive
    # data from untrusted remote callers via Parcel/Message.
    # Seed the first "data" / "msg" parameter as tainted.
    _BINDER_ENTRY_METHODS = frozenset({"onTransact", "handleMessage", "onReceive"})
    try:
        for _, method in tree.filter(jt.MethodDeclaration):
            if method.name not in _BINDER_ENTRY_METHODS:
                continue
            for param in (method.parameters or []):
                pname = getattr(param, "name", "")
                if pname and pname not in ("reply", "flags"):
                    tainted.add(pname)
                    tainted_raw.add(pname)
    except Exception:
        pass

    # Cross-file callee-param seeding: if this file's methods are called from
    # Spring controllers with tainted args, pre-seed those params as tainted.
    # Enables detection of SQL/CMD sinks in service classes that have no Spring
    # annotations but receive user-controlled data from a controller.
    _cf_ctx = _get_java_cf_ctx()
    if _cf_ctx and _cf_ctx.tainted_callee_params:
        try:
            for _, method in tree.filter(jt.MethodDeclaration):
                tainted_indices = _cf_ctx.tainted_callee_params.get(method.name)
                if not tainted_indices or _is_validator_method(method):
                    continue
                params = method.parameters or []
                for idx in tainted_indices:
                    if idx < len(params):
                        pname = getattr(params[idx], "name", "")
                        if pname:
                            tainted.add(pname)
                            tainted_raw.add(pname)
        except Exception:
            pass

    # Pre-collect ObjectOutputStream var → backing ByteArrayOutputStream var (Fix 12).
    _oos_backing: dict = {}
    try:
        for _, _oos_node in tree.filter(jt.LocalVariableDeclaration):
            for _oos_d in _oos_node.declarators:
                if not isinstance(_oos_d.initializer, jt.ClassCreator):
                    continue
                if _type_name(_oos_d.initializer.type) not in ("ObjectOutputStream", "ObjectOutput"):
                    continue
                _oos_args = _oos_d.initializer.arguments or []
                if (_oos_args and isinstance(_oos_args[0], jt.MemberReference)
                        and not _oos_args[0].qualifier):
                    _oos_backing[_oos_d.name] = _oos_args[0].member
        for _, _oos_se in tree.filter(jt.StatementExpression):
            _oos_asgn = getattr(_oos_se, "expression", None)
            if not isinstance(_oos_asgn, jt.Assignment):
                continue
            _oos_lhs = _oos_asgn.expressionl
            if not isinstance(_oos_lhs, jt.MemberReference) or str(_oos_lhs.qualifier or ""):
                continue
            _oos_rhs = _oos_asgn.value
            if not isinstance(_oos_rhs, jt.ClassCreator):
                continue
            if _type_name(_oos_rhs.type) not in ("ObjectOutputStream", "ObjectOutput"):
                continue
            _oos_cargs = _oos_rhs.arguments or []
            if (_oos_cargs and isinstance(_oos_cargs[0], jt.MemberReference)
                    and not _oos_cargs[0].qualifier):
                _oos_backing[_oos_lhs.member] = _oos_cargs[0].member
    except Exception:
        pass

    for _ in range(6):
        changed = False

        try:
            for _, node in tree.filter(jt.LocalVariableDeclaration):
                if _line_of(node) in dead_lines:
                    continue
                for decl in node.declarators:
                    init = decl.initializer
                    # Reset list state each round when a new ArrayList/LinkedList/Vector is seen
                    if isinstance(init, jt.ClassCreator):
                        _lct = _type_name(init.type)
                        if _lct in ("ArrayList", "LinkedList", "Vector"):
                            list_contents.setdefault(decl.name, [])
                    if decl.name not in tainted and init:
                        # For bare (no-qualifier) static calls, try intra-file return analysis
                        # before falling back to argument propagation.
                        # qualifier=''  → bare call doSomething(...)   → intercept
                        # qualifier=None → chained new X().doSomething() → skip (fall back)
                        # qualifier='x'  → instance call x.doSomething() → skip
                        if (isinstance(init, jt.MethodInvocation)
                                and init.qualifier == ""
                                and not _is_request_source(init)):
                            result = _analyze_local_method(
                                tree, init.member, init.arguments or [],
                                tainted, const_ints,
                            )
                            if result is None:
                                result = _analyze_remote_method(
                                    init.member, init.arguments or [], tainted, const_ints)
                            if result is not None:
                                if result:
                                    tainted.add(decl.name)
                                    changed = True
                                continue  # analysis decided; skip arg-based fallback
                        # this.method(args): javalang represents as This(selectors=[MethodInvocation])
                        if (isinstance(init, jt.This)
                                and init.selectors
                                and isinstance(init.selectors[0], jt.MethodInvocation)):
                            _this_sel = init.selectors[0]
                            if not _is_request_source(_this_sel):
                                _this_result = _analyze_local_method(
                                    tree, _this_sel.member, _this_sel.arguments or [],
                                    tainted, const_ints,
                                )
                                if _this_result is None:
                                    _this_result = _analyze_remote_method(
                                        _this_sel.member, _this_sel.arguments or [],
                                        tainted, const_ints)
                                if _this_result is not None:
                                    if _this_result:
                                        tainted.add(decl.name)
                                        changed = True
                                    continue
                        # Ordered list.get(idx) / getLast() / getFirst() taint propagation.
                        # If the collection itself is in tainted (has any tainted element),
                        # fall through so qualifier-in-tainted can fire (over-approximation).
                        _li_inner = init.expression if isinstance(init, jt.Cast) else init
                        if (isinstance(_li_inner, jt.MethodInvocation)
                                and _li_inner.member in {"get"} | _LIST_GET_LAST | _LIST_GET_FIRST
                                and str(_li_inner.qualifier or "") in list_contents):
                            _liq = str(_li_inner.qualifier)
                            _lia = _li_inner.arguments or []
                            _lii_resolved = False
                            if _li_inner.member in _LIST_GET_LAST:
                                _lst2 = list_contents[_liq]
                                if _lst2:
                                    _lii_resolved = True
                                    if _lst2[-1]:
                                        tainted.add(decl.name); changed = True
                            elif _li_inner.member in _LIST_GET_FIRST:
                                _lst2 = list_contents[_liq]
                                if _lst2:
                                    _lii_resolved = True
                                    if _lst2[0]:
                                        tainted.add(decl.name); changed = True
                            elif _lia:
                                _lii = _eval_const_expr(_lia[0], const_ints, const_strings)
                                if (_lii is not None
                                        and 0 <= _lii < len(list_contents[_liq])):
                                    _lii_resolved = True
                                    if list_contents[_liq][_lii]:
                                        tainted.add(decl.name); changed = True
                            # Index-resolved: definitive result, skip general propagation.
                            # Unresolved but clean list: also skip (no taint to propagate).
                            if _lii_resolved or _liq not in tainted:
                                continue
                        # Key-matched HashMap.get: (Type) map.get("key").
                        # For literal-key access on a tracked map, key-specific result is
                        # final — do not allow qualifier-in-tainted to override clean keys.
                        _init_mi2 = init.expression if isinstance(init, jt.Cast) else init
                        if (isinstance(_init_mi2, jt.MethodInvocation)
                                and _init_mi2.member in ("get", "getOrDefault")
                                and str(_init_mi2.qualifier or "") in map_tainted_keys):
                            _margs2 = _init_mi2.arguments or []
                            if _margs2 and _literal_str(_margs2[0]) is not None:
                                if _map_get_tainted(init, map_tainted_keys):
                                    tainted.add(decl.name); changed = True
                                continue  # literal-key result is definitive
                        if _map_get_tainted(init, map_tainted_keys):
                            tainted.add(decl.name)
                            changed = True
                            continue
                        # Bare (no-qualifier) local method call: try intra-file analysis first.
                        # This handles @sanitizer-annotated helpers and similar wrappers.
                        if (isinstance(init, jt.MethodInvocation)
                                and init.qualifier == ""
                                and not _is_request_source(init)):
                            _loc_r = _analyze_local_method(
                                tree, init.member, init.arguments or [], tainted, const_ints)
                            if _loc_r is None:
                                _loc_r = _analyze_remote_method(
                                    init.member, init.arguments or [], tainted, const_ints)
                            if _loc_r is not None:
                                if _loc_r:
                                    tainted.add(decl.name); changed = True
                                elif decl.name not in tainted_raw and _is_tainted_raw(init, tainted_raw, const_ints):
                                    tainted_raw.add(decl.name); changed = True
                                continue  # analysis was definitive
                        # Cross-file: qualified method call (obj.method() / Class.method())
                        # where the qualifier itself isn't tainted (caught by _is_tainted below).
                        if (isinstance(init, jt.MethodInvocation)
                                and init.qualifier not in (None, "")
                                and not _is_request_source(init)
                                and init.member not in _san_method_names()
                                and str(init.qualifier) not in tainted):
                            _rq = _analyze_remote_method(
                                init.member, init.arguments or [], tainted, const_ints)
                            if _rq is True:
                                tainted.add(decl.name)
                                changed = True
                                continue
                        # new Foo().method(args) — ClassCreator with chained MethodInvocation.
                        # _is_tainted(ClassCreator) only checks constructor args, not selectors.
                        # Analyze the chained method's return taint via intra-file analysis.
                        if (isinstance(init, jt.ClassCreator)
                                and init.selectors
                                and isinstance(init.selectors[-1], jt.MethodInvocation)):
                            _ccs = init.selectors[-1]
                            _cc_r = _analyze_local_method(
                                tree, _ccs.member, _ccs.arguments or [], tainted, const_ints)
                            if _cc_r is None:
                                _cc_r = _analyze_remote_method(
                                    _ccs.member, _ccs.arguments or [], tainted, const_ints)
                            if _cc_r is not None:
                                if _cc_r:
                                    tainted.add(decl.name)
                                    changed = True
                                continue
                        if _is_tainted(init, tainted, const_ints):
                            tainted.add(decl.name)
                            tainted_raw.add(decl.name)
                            changed = True
                        elif (isinstance(init, jt.MethodInvocation)
                              and init.member in _URL_DECODE_METHODS
                              and str(init.qualifier or "").endswith("Decoder")
                              and _is_tainted_raw(init, tainted_raw, const_ints)):
                            tainted.add(decl.name)
                            tainted_raw.add(decl.name)
                            changed = True
                        elif decl.name not in tainted_raw and _is_tainted_raw(init, tainted_raw, const_ints):
                            tainted_raw.add(decl.name)
                            changed = True
        except Exception:
            pass

        # ForControl uses VariableDeclaration (not LocalVariableDeclaration) for loop vars.
        # e.g.: for(Iterator iter = ll.iterator(); ...) { Object o = iter.next(); }
        # Once the collection is tainted, ll.iterator() is tainted so iter is tainted.
        # Skip LocalVariableDeclaration (subclass of VariableDeclaration) — handled above
        # with the bare-method-call fix; re-processing them here would bypass that fix.
        try:
            for _, node in tree.filter(jt.VariableDeclaration):
                if isinstance(node, jt.LocalVariableDeclaration):
                    continue
                if _line_of(node) in dead_lines:
                    continue
                for decl in (node.declarators or []):
                    if decl.name in tainted or decl.initializer is None:
                        continue
                    if _is_tainted(decl.initializer, tainted, const_ints):
                        tainted.add(decl.name)
                        tainted_raw.add(decl.name)
                        changed = True
        except Exception:
            pass

        # Re-assignments like "bar = param;" are StatementExpression(Assignment(...)).
        # The position lives on the StatementExpression, not the inner Assignment, so we
        # iterate StatementExpression nodes to correctly apply the dead-line filter.
        try:
            for _, se in tree.filter(jt.StatementExpression):
                if not isinstance(getattr(se, "expression", None), jt.Assignment):
                    continue
                if _line_of(se) in dead_lines:
                    continue
                node = se.expression
                lhs = node.expressionl
                if not isinstance(lhs, jt.MemberReference):
                    continue
                _lhs_q = str(lhs.qualifier or "")
                if _lhs_q:
                    # Fix 4: field-to-object taint: obj.field = tainted → obj is tainted.
                    # Only for simple (no-dot) qualifiers to avoid chained FPs.
                    if ("." not in _lhs_q and _lhs_q not in tainted):
                        _rhs_ft = node.value
                        if (_is_tainted(_rhs_ft, tainted, const_ints)
                                or _is_request_source(_rhs_ft)):
                            tainted.add(_lhs_q)
                            changed = True
                    continue  # skip field assignments (w.value = x); only track bare locals
                _vname = lhs.member
                rhs = node.value

                # Key-matched HashMap.get: run regardless of current taint state so that
                # a safe-key reassignment (bar = map.get("safeKey")) can override a prior
                # tainted-key assignment (bar = map.get("taintedKey")).
                _rhs_m = rhs.expression if isinstance(rhs, jt.Cast) else rhs
                if (isinstance(_rhs_m, jt.MethodInvocation)
                        and _rhs_m.member == "get"
                        and _rhs_m.qualifier
                        and str(_rhs_m.qualifier) in map_tainted_keys):
                    _mq = str(_rhs_m.qualifier)
                    _margs = _rhs_m.arguments or []
                    if _margs:
                        _mkey = _literal_str(_margs[0])
                        if _mkey is not None:
                            if _mkey in map_tainted_keys[_mq]:
                                if _vname not in tainted:
                                    tainted.add(_vname); changed = True
                            elif _vname in tainted:
                                # Safe-key override: last map.get used a non-tainted key
                                tainted.discard(_vname); changed = True
                            continue

                # General propagation: only add taint (never remove).
                if _vname not in tainted:
                    # Ordered list.get(idx) / getLast() / getFirst() taint propagation.
                    _li_rhs = rhs.expression if isinstance(rhs, jt.Cast) else rhs
                    if (isinstance(_li_rhs, jt.MethodInvocation)
                            and _li_rhs.member in {"get"} | _LIST_GET_LAST | _LIST_GET_FIRST
                            and str(_li_rhs.qualifier or "") in list_contents):
                        _liq2 = str(_li_rhs.qualifier)
                        _lia2 = _li_rhs.arguments or []
                        _lii2_resolved = False
                        if _li_rhs.member in _LIST_GET_LAST:
                            _lst3 = list_contents[_liq2]
                            if _lst3:
                                _lii2_resolved = True
                                if _lst3[-1]:
                                    tainted.add(_vname); changed = True
                        elif _li_rhs.member in _LIST_GET_FIRST:
                            _lst3 = list_contents[_liq2]
                            if _lst3:
                                _lii2_resolved = True
                                if _lst3[0]:
                                    tainted.add(_vname); changed = True
                        elif _lia2:
                            _lii2 = _eval_const_expr(_lia2[0], const_ints, const_strings)
                            if (_lii2 is not None
                                    and 0 <= _lii2 < len(list_contents[_liq2])):
                                _lii2_resolved = True
                                if list_contents[_liq2][_lii2]:
                                    tainted.add(_vname); changed = True
                        # Index-resolved: definitive result, skip general propagation.
                        # Unresolved but clean list: also skip.
                        if _lii2_resolved or _liq2 not in tainted:
                            continue
                    # For bare (no-qualifier) static calls, try intra-file return analysis.
                    # qualifier='' → bare call; qualifier=None → new X().m() chain → skip.
                    if (isinstance(rhs, jt.MethodInvocation)
                            and rhs.qualifier == ""
                            and not _is_request_source(rhs)):
                        result = _analyze_local_method(
                            tree, rhs.member, rhs.arguments or [],
                            tainted, const_ints,
                        )
                        if result is None:
                            result = _analyze_remote_method(
                                rhs.member, rhs.arguments or [], tainted, const_ints)
                        if result is not None:
                            if result:
                                tainted.add(_vname)
                                changed = True
                            elif _vname not in tainted_raw and _is_tainted_raw(rhs, tainted_raw, const_ints):
                                tainted_raw.add(_vname); changed = True
                            continue  # analysis decided; skip arg-based fallback
                    # this.method(args) in assignment RHS
                    if (isinstance(rhs, jt.This)
                            and rhs.selectors
                            and isinstance(rhs.selectors[0], jt.MethodInvocation)):
                        _this_rhs = rhs.selectors[0]
                        if not _is_request_source(_this_rhs):
                            _this_r = _analyze_local_method(
                                tree, _this_rhs.member, _this_rhs.arguments or [],
                                tainted, const_ints,
                            )
                            if _this_r is None:
                                _this_r = _analyze_remote_method(
                                    _this_rhs.member, _this_rhs.arguments or [],
                                    tainted, const_ints)
                            if _this_r is not None:
                                if _this_r:
                                    tainted.add(_vname)
                                    changed = True
                                continue
                    # Cross-file: qualified method call (obj.method() / Class.method())
                    if (isinstance(rhs, jt.MethodInvocation)
                            and rhs.qualifier not in (None, "")
                            and not _is_request_source(rhs)
                            and str(rhs.qualifier) not in tainted):
                        _rq2 = _analyze_remote_method(
                            rhs.member, rhs.arguments or [], tainted, const_ints)
                        if _rq2 is True:
                            tainted.add(_vname)
                            changed = True
                            continue
                    # new Foo().method(args) — ClassCreator with chained MethodInvocation.
                    if (isinstance(rhs, jt.ClassCreator)
                            and rhs.selectors
                            and isinstance(rhs.selectors[-1], jt.MethodInvocation)):
                        _ccs2 = rhs.selectors[-1]
                        _cc_r2 = _analyze_local_method(
                            tree, _ccs2.member, _ccs2.arguments or [], tainted, const_ints)
                        if _cc_r2 is None:
                            _cc_r2 = _analyze_remote_method(
                                _ccs2.member, _ccs2.arguments or [], tainted, const_ints)
                        if _cc_r2 is not None:
                            if _cc_r2:
                                tainted.add(_vname)
                                changed = True
                            continue
                    if _is_tainted(rhs, tainted, const_ints):
                        tainted.add(_vname)
                        tainted_raw.add(_vname)
                        changed = True
                        # Chain assignment: o1 = o2 = ... = src — taint every intermediate lhs.
                        _inner = rhs
                        while isinstance(_inner, jt.Assignment):
                            _ilhs = _inner.expressionl
                            if (isinstance(_ilhs, jt.MemberReference)
                                    and not str(_ilhs.qualifier or "")):
                                tainted.add(_ilhs.member)
                                tainted_raw.add(_ilhs.member)
                            _inner = _inner.value
                    elif (isinstance(rhs, jt.MethodInvocation)
                          and rhs.member in _URL_DECODE_METHODS
                          and str(rhs.qualifier or "").endswith("Decoder")
                          and _is_tainted_raw(rhs, tainted_raw, const_ints)):
                        # URLDecoder.decode() reverses URL encoding; if the encoded input was
                        # user-controlled (tracked in tainted_raw), the decoded result is tainted.
                        tainted.add(_vname)
                        tainted_raw.add(_vname)
                        changed = True
                    elif _vname not in tainted_raw and _is_tainted_raw(rhs, tainted_raw, const_ints):
                        tainted_raw.add(_vname)
                        changed = True
        except Exception:
            pass

        # Track map.put("key", tainted_val) → record tainted key in map_tainted_keys
        try:
            for _, se in tree.filter(jt.StatementExpression):
                if _line_of(se) in dead_lines:
                    continue
                expr = getattr(se, "expression", None)
                if not isinstance(expr, jt.MethodInvocation):
                    continue
                if expr.member not in ("put", "putIfAbsent"):
                    continue
                q = str(expr.qualifier or "")
                if not q:
                    continue
                args = expr.arguments or []
                if len(args) < 2:
                    continue
                key_lit = _literal_str(args[0])
                if _is_tainted(args[1], tainted, const_ints):
                    if key_lit is not None:
                        # String-key tracking for precise get() propagation
                        if q not in map_tainted_keys:
                            map_tainted_keys[q] = set()
                        if key_lit not in map_tainted_keys[q]:
                            map_tainted_keys[q].add(key_lit)
                            changed = True
                    # Fix 5: non-string key (int, var) → treat the map itself as tainted
                    # so (new X()).badSink(map) is caught by Pattern A via sink_registry.
                    if q not in tainted:
                        tainted.add(q)
                        changed = True
        except Exception:
            pass

        # Fix 12: writeObject(tainted_arg) → mark ObjectOutputStream + backing ByteArrayOutputStream.
        try:
            for _, _wo_se in tree.filter(jt.StatementExpression):
                if _line_of(_wo_se) in dead_lines:
                    continue
                _wo_expr = getattr(_wo_se, "expression", None)
                if not isinstance(_wo_expr, jt.MethodInvocation):
                    continue
                if _wo_expr.member != "writeObject":
                    continue
                _wo_q = str(_wo_expr.qualifier or "")
                if not _wo_q:
                    continue
                _wo_args = _wo_expr.arguments or []
                if not _wo_args:
                    continue
                if not _is_tainted(_wo_args[0], tainted, const_ints):
                    continue
                if _wo_q not in tainted:
                    tainted.add(_wo_q)
                    changed = True
                _wo_back = _oos_backing.get(_wo_q)
                if _wo_back and _wo_back not in tainted:
                    tainted.add(_wo_back)
                    changed = True
        except Exception:
            pass

        # Track obj.setX(tainted_arg) → obj_field_tainted when setX is a setter pattern.
        try:
            for _, se in tree.filter(jt.StatementExpression):
                if _line_of(se) in dead_lines:
                    continue
                expr = getattr(se, "expression", None)
                if not isinstance(expr, jt.MethodInvocation):
                    continue
                q = str(expr.qualifier or "")
                if not q:
                    continue
                args = expr.arguments or []
                if len(args) != 1:
                    continue
                if not _is_tainted(args[0], tainted, const_ints):
                    continue
                field = _find_setter_field(tree, expr.member)
                if field is not None:
                    obj_fields = obj_field_tainted.setdefault(q, set())
                    if field not in obj_fields:
                        obj_fields.add(field)
                        changed = True
        except Exception:
            pass

        # Rebuild list_contents from scratch so indices stay correct across rounds.
        # Reset each tracked list, then replay all mutation calls in document order.
        try:
            _old_lists = {k: list(v) for k, v in list_contents.items()}
            for k in list_contents:
                list_contents[k] = []
            for _, se in tree.filter(jt.StatementExpression):
                if _line_of(se) in dead_lines:
                    continue
                expr = getattr(se, "expression", None)
                if not isinstance(expr, jt.MethodInvocation):
                    continue
                q = str(expr.qualifier or "")
                if q not in list_contents:
                    continue
                lst = list_contents[q]
                args = expr.arguments or []
                if expr.member in _LIST_ADD_METHODS:
                    if len(args) == 1:
                        _elem_tainted = _is_tainted(args[0], tainted, const_ints)
                        if len(lst) <= 32:
                            lst.append(_elem_tainted)
                        else:
                            _elem_tainted = True  # conservative once tracking overflows
                        # Mark the list variable as tainted when any element is tainted.
                        # This allows getLast()/iterator().next() as direct sink args to
                        # propagate via the qualifier-in-tainted path in _is_tainted.
                        # Assignment-path retrievals (String s = c.get(0)) still resolve
                        # precisely via _lii_resolved → continue, preventing FPs there.
                        if _elem_tainted and q not in tainted:
                            tainted.add(q); changed = True
                    elif len(args) == 2 and expr.member == "add":
                        # add(index, element)
                        idx = _eval_const_expr(args[0], const_ints, const_strings)
                        if idx is not None and 0 <= idx <= len(lst) <= 32:
                            lst.insert(idx, _is_tainted(args[1], tainted, const_ints))
                elif expr.member == "addAll":
                    # addAll(otherColl): propagate if source collection is tainted
                    if args:
                        src_name = args[0].member if isinstance(args[0], jt.MemberReference) else ""
                        src_tainted = (
                            _is_tainted(args[0], tainted, const_ints)
                            or (src_name and any(list_contents.get(src_name, [])))
                        )
                        if src_tainted and len(lst) <= 32:
                            lst.append(True)
                        if src_tainted and q not in tainted:
                            tainted.add(q); changed = True
                elif expr.member == "remove":
                    if len(args) == 1:
                        idx = _eval_const_expr(args[0], const_ints, const_strings)
                        if idx is not None and 0 <= idx < len(lst):
                            lst.pop(idx)
                elif expr.member == "set":
                    if len(args) == 2:
                        idx = _eval_const_expr(args[0], const_ints, const_strings)
                        if idx is not None and 0 <= idx < len(lst):
                            lst[idx] = _is_tainted(args[1], tainted, const_ints)
            if list_contents != _old_lists:
                changed = True
        except Exception:
            pass

        try:
            for _, node in tree.filter(jt.ForStatement):
                ctrl = node.control
                if hasattr(ctrl, "var") and hasattr(ctrl, "iterable"):
                    # EnhancedForControl: for (Type var : iterable)
                    if _is_tainted(ctrl.iterable, tainted, const_ints):
                        var_decl = ctrl.var
                        declarators = getattr(var_decl, "declarators", None)
                        if declarators:
                            for d in declarators:
                                if d.name not in tainted:
                                    tainted.add(d.name)
                                    changed = True
                        elif hasattr(var_decl, "name") and var_decl.name not in tainted:
                            tainted.add(var_decl.name)
                            changed = True
        except Exception:
            pass

        # Merge collection vars that contain any tainted element into the main tainted set.
        # This enables _is_tainted to propagate through coll.getLast(), coll.iterator(),
        # coll.toArray(), etc. in subsequent iterations and inline sink argument checks.
        for k, v in list_contents.items():
            if any(v) and k not in tainted:
                tainted.add(k)
                changed = True

        # Merge objects with any tainted field into tainted so obj.getX() propagates.
        for obj_var, fields in obj_field_tainted.items():
            if fields and obj_var not in tainted:
                tainted.add(obj_var)
                changed = True

        # Merge maps with any tainted value into tainted so m.entrySet().iterator() propagates.
        for m_var, m_keys in map_tainted_keys.items():
            if m_keys and m_var not in tainted:
                tainted.add(m_var)
                changed = True

        if not changed:
            break

    list_tainted_vars: set = {k for k, v in list_contents.items() if any(v)}

    # Strong update cleanup: if a LOCAL variable's last recorded assignment is a clean
    # literal, it is no longer tainted.  Only applies to local variables — instance
    # fields may be concurrently written by other threads so we never clean them.
    #
    # Cross-method guard: only discard when the clean assignment and the taint
    # assignment are in the same method scope.  A clean `data = "foo"` in good()
    # must not cancel taint established by `data = request.getParameter()` in bad().
    try:
        _su_mstarts = sorted(
            pos.line
            for _, _m in tree.filter(jt.MethodDeclaration)
            if (pos := getattr(_m, "position", None)) is not None
        )
    except Exception:
        _su_mstarts = []

    def _su_method_idx(ln: int) -> int:
        """Return which method (0-based index) the given line falls in."""
        idx = -1
        for i, s in enumerate(_su_mstarts):
            if ln >= s:
                idx = i
            else:
                break
        return idx

    try:
        local_vars: set = set()
        last_taint_line: dict = {}
        last_clean_line: dict = {}
        for _, lvd in tree.filter(jt.LocalVariableDeclaration):
            ln = _line_of(lvd)
            for decl in lvd.declarators:
                vn = decl.name
                local_vars.add(vn)
                # Only count as a taint line when the LVD has a tainted initializer.
                # A bare `String data;` with no init is NOT a taint assignment; treating
                # it as one causes scope-insensitive contamination to poison last_taint_line
                # with the declaration line of the good()-method variable, which then
                # makes the strong update incorrectly discard taint from bad().
                if (vn in tainted and decl.initializer is not None
                        and _is_tainted(decl.initializer, tainted, const_ints)):
                    last_taint_line[vn] = ln

        # Collect SE lines inside IfStatement branches: conditional assignments must not
        # count as "last clean line" — they only execute on one path, so they cannot
        # guarantee the variable is clean after the if-statement.
        # This fixes two patterns from OWASP Benchmark:
        #   (1) if (param == null) param = "";   — null-guard after request.getParameter()
        #   (2) else bar = "literal";            — dead else branch of a constant condition
        _cond_se_lines: set = set()
        try:
            for _, _if in tree.filter(jt.IfStatement):
                for _blk in (_if.then_statement, _if.else_statement):
                    if _blk is None:
                        continue
                    if isinstance(_blk, jt.StatementExpression):
                        _bl = _line_of(_blk)
                        if _bl > 0:
                            _cond_se_lines.add(_bl)
                    else:
                        try:
                            for _, _se2 in _blk.filter(jt.StatementExpression):
                                _bl = _line_of(_se2)
                                if _bl > 0:
                                    _cond_se_lines.add(_bl)
                        except Exception:
                            pass
        except Exception:
            pass

        for _, se in tree.filter(jt.StatementExpression):
            if not isinstance(getattr(se, "expression", None), jt.Assignment):
                continue
            assign = se.expression
            lhs = assign.expressionl
            if not isinstance(lhs, jt.MemberReference):
                continue
            vn = lhs.member
            if vn not in local_vars:
                continue  # Only apply strong update to local variables
            ln = _line_of(se)
            # Skip dead branches and conditional branches for clean-assignment tracking.
            # Dead branches (dead_lines) were never executed; conditional branches only
            # execute on one path — neither can guarantee the variable ends up clean.
            is_conditional = ln in _cond_se_lines or ln in dead_lines
            if isinstance(assign.value, jt.Literal):
                if not is_conditional:
                    last_clean_line[vn] = max(last_clean_line.get(vn, 0), ln)
            elif not _is_tainted(assign.value, tainted, const_ints):
                # RHS is provably clean (e.g. iter = cleanColl.iterator())
                if not is_conditional:
                    last_clean_line[vn] = max(last_clean_line.get(vn, 0), ln)
            else:
                last_taint_line[vn] = max(last_taint_line.get(vn, 0), ln)
        for vn in list(tainted):
            if vn not in local_vars:
                continue
            c_line = last_clean_line.get(vn, -1)
            t_line = last_taint_line.get(vn, -1)
            # Apply strong update only when both assignments are in the same method scope.
            if c_line > t_line and _su_method_idx(c_line) == _su_method_idx(t_line):
                tainted.discard(vn)
    except Exception:
        pass

    return tainted, list_tainted_vars, dead_lines, tainted_raw


def _build_method_scope_tainted(method_node, tree, const_ints: dict, dead_lines: set) -> set:
    """Compute which variables are tainted by sources WITHIN a single method (fresh start).

    Runs an independent fixpoint for the given method, starting with an empty tainted
    set. Only variables that receive taint from explicit sources (readLine, getParameter,
    etc.) WITHIN this method's own body end up in the returned set.

    This is used to distinguish scope-contamination FPs (Juliet _31/_42 variants) from
    genuine taint: in goodG2B() the scanner might report data as tainted due to bad()'s
    global taint, but per-method analysis starting fresh shows data is clean in goodG2B().
    """
    m_tainted: set = set()

    # Seed Spring-annotated parameters as local taint sources so that Pass 3
    # of _compute_method_local_clean does not classify derived LVD vars as clean.
    try:
        for param in (method_node.parameters or []):
            for ann in (getattr(param, "annotations", None) or []):
                if getattr(ann, "name", "") in _SPRING_PARAM_ANNOTATIONS:
                    pname = getattr(param, "name", "")
                    if pname:
                        m_tainted.add(pname)
                    break
        m_tainted.update(_implicit_spring_params(method_node))
    except Exception:
        pass

    # Android: Binder stub / BroadcastReceiver entry methods receive untrusted
    # data from remote callers.  Seed their input params so that Pass 3 does not
    # incorrectly classify downstream variables as locally clean.
    _BINDER_ENTRY_SCOPE = frozenset({"onTransact", "handleMessage", "onReceive"})
    try:
        if getattr(method_node, "name", "") in _BINDER_ENTRY_SCOPE:
            for param in (method_node.parameters or []):
                pname = getattr(param, "name", "")
                if pname and pname not in ("reply", "flags"):
                    m_tainted.add(pname)
    except Exception:
        pass

    def _m_line(n) -> int:
        pos = getattr(n, "position", None)
        return pos.line if pos else -1

    m_ci: dict = {}
    try:
        for _, lvd in method_node.filter(jt.LocalVariableDeclaration):
            for decl in lvd.declarators:
                if decl.initializer is None:
                    continue
                init = decl.initializer
                if isinstance(init, jt.Literal):
                    v = str(init.value or "")
                    try:
                        m_ci[decl.name] = int(v)
                    except ValueError:
                        pass
    except Exception:
        pass

    m_dead = _collect_dead_lines(method_node, m_ci, {})

    for _ in range(8):
        chg = False
        try:
            for _, lvd in method_node.filter(jt.LocalVariableDeclaration):
                if _m_line(lvd) in m_dead:
                    continue
                for decl in lvd.declarators:
                    vn = decl.name
                    if vn in m_tainted:
                        continue
                    init = decl.initializer
                    if init is None:
                        continue
                    if isinstance(init, jt.MethodInvocation):
                        if _is_request_source(init):
                            m_tainted.add(vn); chg = True; continue
                        # Unqualified local method call: analyze it fresh
                        if not (init.qualifier or ""):
                            _loc = _analyze_local_method(
                                tree, init.member, init.arguments or [], m_tainted, m_ci)
                            if _loc is True:
                                m_tainted.add(vn); chg = True; continue
                            elif _loc is False:
                                continue  # definitively clean
                        else:
                            # Qualified call: check cross-file taint source registry
                            _rmr = _analyze_remote_method(
                                init.member, init.arguments or [], m_tainted, m_ci)
                            if _rmr is True:
                                m_tainted.add(vn); chg = True; continue
                    # ClassCreator+selector: (new Foo()).source(args) — _is_tainted only
                    # checks constructor args and misses selector-based taint sources.
                    if (isinstance(init, jt.ClassCreator)
                            and init.selectors
                            and isinstance(init.selectors[-1], jt.MethodInvocation)):
                        _ccs_mi = init.selectors[-1]
                        _rcc = _analyze_remote_method(
                            _ccs_mi.member, _ccs_mi.arguments or [], m_tainted, m_ci)
                        if _rcc is True:
                            m_tainted.add(vn); chg = True; continue
                    if _is_tainted(init, m_tainted, m_ci):
                        m_tainted.add(vn); chg = True
        except Exception:
            pass
        try:
            for _, se in method_node.filter(jt.StatementExpression):
                if not isinstance(getattr(se, "expression", None), jt.Assignment):
                    continue
                if _m_line(se) in m_dead:
                    continue
                assign = se.expression
                lhs = assign.expressionl
                if not isinstance(lhs, jt.MemberReference) or str(lhs.qualifier or ""):
                    continue
                vn = lhs.member
                if vn in m_tainted:
                    continue
                rhs = assign.value
                if isinstance(rhs, jt.MethodInvocation) and _is_request_source(rhs):
                    m_tainted.add(vn); chg = True; continue
                # Unqualified local method call: data = bad_source(args)
                if (isinstance(rhs, jt.MethodInvocation)
                        and rhs.qualifier == ""
                        and not _is_request_source(rhs)):
                    _loc_se = _analyze_local_method(
                        tree, rhs.member, rhs.arguments or [], m_tainted, m_ci)
                    if _loc_se is True:
                        m_tainted.add(vn); chg = True; continue
                if (isinstance(rhs, jt.ClassCreator)
                        and rhs.selectors
                        and isinstance(rhs.selectors[-1], jt.MethodInvocation)):
                    _ccs_a = rhs.selectors[-1]
                    _rcc2 = _analyze_remote_method(
                        _ccs_a.member, _ccs_a.arguments or [], m_tainted, m_ci)
                    if _rcc2 is True:
                        m_tainted.add(vn); chg = True; continue
                if _is_tainted(rhs, m_tainted, m_ci):
                    m_tainted.add(vn); chg = True
        except Exception:
            pass
        # Collection add/put tracking: coll.add(tainted) → coll becomes tainted,
        # enabling coll.get(i) to propagate in the next fixpoint iteration.
        try:
            for _, se in method_node.filter(jt.StatementExpression):
                if not isinstance(getattr(se, "expression", None), jt.MethodInvocation):
                    continue
                if _m_line(se) in m_dead:
                    continue
                mi = se.expression
                if mi.member not in ("add", "addAll", "set", "put", "putAll", "offer", "push"):
                    continue
                q = str(mi.qualifier or "")
                if not q or q in m_tainted:
                    continue
                args = mi.arguments or []
                chk_idx = 1 if mi.member in ("add", "set") and len(args) == 2 else 0
                if chk_idx < len(args) and _is_tainted(args[chk_idx], m_tainted, m_ci):
                    m_tainted.add(q); chg = True
        except Exception:
            pass
        if not chg:
            break

    return m_tainted


def _is_plain_untainted_composite(node, tainted: set) -> bool:
    """Literals / plain variables / concatenations / array literals none of which is tainted."""
    if isinstance(node, jt.Literal):
        return True
    if isinstance(node, jt.MemberReference):
        return not node.qualifier and not node.selectors and node.member not in tainted
    if isinstance(node, jt.BinaryOperation):
        return (_is_plain_untainted_composite(node.operandl, tainted)
                and _is_plain_untainted_composite(node.operandr, tainted))
    if isinstance(node, jt.ArrayInitializer):
        return all(_is_plain_untainted_composite(x, tainted) for x in (node.initializers or []))
    if isinstance(node, jt.ArrayCreator):
        inner = getattr(node, "initializer", None)
        return inner is not None and _is_plain_untainted_composite(inner, tainted)
    return False


def _compute_method_local_clean(
    tree, tainted: set, const_ints: dict, dead_lines: set
) -> "tuple[dict[int, set[str]], list[int]]":
    """Compute per-method local clean status for globally tainted variables.

    Returns (method_local_clean, mstarts) where:
      method_local_clean[method_idx] = set of var names that are locally clean
        in that method — meaning all local assignments to them are clean literals
        (or provably non-tainted) with NO taint assignment anywhere in the method.

    A variable is locally clean in method M when:
    - It is in the global tainted set (due to scope contamination from another method)
    - But within M, every assignment is a literal or provably-clean value
    - AND M has no taint assignment (request source, readLine, etc.) for that variable

    This handles the Juliet goodG2B() pattern: `data = "foo"` after scope contamination
    from bad()'s `data = request.getParameter("name")`.  The per-method check suppresses
    the sink finding in goodG2B() while keeping the TP in bad().
    """
    try:
        mstarts: list = sorted(
            pos.line
            for _, m in tree.filter(jt.MethodDeclaration)
            if (pos := getattr(m, "position", None)) is not None
        )
    except Exception:
        return {}, []

    if not mstarts:
        return {}, []

    def _midx(ln: int) -> int:
        idx = -1
        for i, s in enumerate(mstarts):
            if ln >= s:
                idx = i
            else:
                break
        return idx

    _has_literal_pm: dict = {}   # (vn, midx) -> True if any literal assignment
    _has_taint_pm: dict = {}     # (vn, midx) -> True if any taint assignment
    _taint_inits: dict = {}      # (vn, midx) -> list[node] — init nodes that triggered taint

    try:
        for _, lvd in tree.filter(jt.LocalVariableDeclaration):
            ln = getattr(getattr(lvd, "position", None), "line", -1)
            if ln < 0 or ln in dead_lines:
                continue
            m = _midx(ln)
            if m < 0:
                continue
            for decl in lvd.declarators:
                vn = decl.name
                if vn not in tainted:
                    continue
                init = decl.initializer
                if init is None:
                    continue
                if isinstance(init, jt.Literal) and str(getattr(init, "value", "") or "") != "null":
                    _has_literal_pm[(vn, m)] = True
                elif _is_tainted(init, tainted, const_ints):
                    _has_taint_pm[(vn, m)] = True
                    _taint_inits.setdefault((vn, m), []).append(init)
                elif (not isinstance(init, (jt.Literal, jt.MemberReference))
                        and _is_plain_untainted_composite(init, tainted)):
                    # `String[] cmd = {"ls", dir}` where `dir` was never tainted in this file:
                    # the globally tainted name is reassigned an untainted value here.
                    _has_literal_pm[(vn, m)] = True
                elif (isinstance(init, jt.ClassCreator)
                        and init.selectors
                        and isinstance(init.selectors[-1], jt.MethodInvocation)):
                    # ClassCreator+selector: new Foo().method(args)
                    # _is_tainted(ClassCreator, ...) only checks constructor args and misses
                    # taint from the fixpoint ClassCreator+selector path. Use CROSS-FILE
                    # analysis only — same-file methods may rely on list tracking that
                    # _analyze_local_method's simplified pass does not model.
                    _ccs_m = init.selectors[-1]
                    _rcc = _analyze_remote_method(
                        _ccs_m.member, _ccs_m.arguments or [], tainted, const_ints)
                    if _rcc is True:
                        _has_taint_pm[(vn, m)] = True
                    elif _rcc is False:
                        _has_literal_pm[(vn, m)] = True
                    # None → unknown; leave unset (conservative: taint not cleaned)
    except Exception:
        pass

    # Conditional SE lines: assignments inside if/else branches cannot guarantee
    # the variable is clean (only one path executes). Mirror the logic from the
    # strong-update cleanup in _collect_tainted so that "data = null" inside an
    # else branch does NOT mark data as locally-clean (fix for variant_21/41/45).
    _mlc_cond_se: set = set()
    try:
        for _, _mif in tree.filter(jt.IfStatement):
            for _blk in (_mif.then_statement, _mif.else_statement):
                if _blk is None:
                    continue
                if isinstance(_blk, jt.StatementExpression):
                    _bl = getattr(getattr(_blk, "position", None), "line", -1)
                    if _bl > 0:
                        _mlc_cond_se.add(_bl)
                else:
                    try:
                        for _, _se2 in _blk.filter(jt.StatementExpression):
                            _bl = getattr(getattr(_se2, "position", None), "line", -1)
                            if _bl > 0:
                                _mlc_cond_se.add(_bl)
                    except Exception:
                        pass
    except Exception:
        pass

    try:
        for _, se in tree.filter(jt.StatementExpression):
            if not isinstance(getattr(se, "expression", None), jt.Assignment):
                continue
            ln = getattr(getattr(se, "position", None), "line", -1)
            if ln < 0 or ln in dead_lines:
                continue
            m = _midx(ln)
            if m < 0:
                continue
            assign = se.expression
            lhs = assign.expressionl
            if not isinstance(lhs, jt.MemberReference) or str(lhs.qualifier or ""):
                continue
            vn = lhs.member
            if vn not in tainted:
                continue
            rhs = assign.value
            if isinstance(rhs, jt.Literal):
                # Skip conditional assignments — they only execute on one path and
                # cannot prove the variable is clean at the sink.
                if ln not in _mlc_cond_se:
                    _has_literal_pm[(vn, m)] = True
            elif _is_tainted(rhs, tainted, const_ints):
                _has_taint_pm[(vn, m)] = True
                _taint_inits.setdefault((vn, m), []).append(rhs)
    except Exception:
        pass

    # Spring @RequestParam / @PathVariable: treat the method's own annotation-seeded
    # params as having a taint source in that method.
    try:
        for _, method in tree.filter(jt.MethodDeclaration):
            m_ln = getattr(getattr(method, "position", None), "line", -1)
            if m_ln < 0:
                continue
            m = _midx(m_ln)
            if m < 0:
                continue
            for param in (method.parameters or []):
                for ann in (getattr(param, "annotations", None) or []):
                    if getattr(ann, "name", "") in _SPRING_PARAM_ANNOTATIONS:
                        pname = getattr(param, "name", "")
                        if pname and pname in tainted:
                            _has_taint_pm[(pname, m)] = True
                            # No _taint_inits entry → direct source, never re-classifiable
                        break
            for pname in _implicit_spring_params(method):
                if pname in tainted:
                    _has_taint_pm[(pname, m)] = True
    except Exception:
        pass

    method_local_clean: dict = {}
    all_keys = set(_has_literal_pm) | set(_has_taint_pm)
    for (vn, m) in all_keys:
        if _has_taint_pm.get((vn, m)):
            continue  # taint present in this method → re-evaluated below
        if _has_literal_pm.get((vn, m)):
            method_local_clean.setdefault(m, set()).add(vn)

    # Transitive propagation: if a var's taint init nodes are only tainted via
    # other locally-clean vars in the same method, it is also locally clean.
    # Example: data="foo" (clean) → file=new File(root+data) should also be clean.
    # Only (vn,m) pairs in _taint_inits are candidates; Spring annotations are excluded
    # because they have no _taint_inits entry (direct source, always tainted).
    try:
        changed = True
        _max_iters = 20  # safety cap (fixpoint reached in O(chain-depth) iters)
        while changed and _max_iters > 0:
            changed = False
            _max_iters -= 1
            for (vn, m), nodes_list in _taint_inits.items():
                if vn in method_local_clean.get(m, set()):
                    continue  # already locally clean
                local_clean_m = method_local_clean.get(m, set())
                effective_tainted = tainted - local_clean_m
                if not any(_is_tainted(n, effective_tainted, const_ints)
                           for n in nodes_list):
                    method_local_clean.setdefault(m, set()).add(vn)
                    changed = True
    except Exception:
        pass

    # Pass 2 — Collection clean: a collection variable freshly initialized in a method
    # (new ArrayList<>() etc.) with no tainted add() in that method scope is locally clean.
    # Uses the per-method clean set from Pass 1 to correctly classify add() arguments.
    # Collection type names that qualify for the "fresh collection" clean check.
    _COLL_TYPE_NAMES = frozenset({
        "ArrayList", "LinkedList", "Vector", "HashSet", "LinkedHashSet", "TreeSet",
        "ArrayDeque", "PriorityQueue", "HashMap", "LinkedHashMap", "TreeMap",
        "Hashtable", "ConcurrentHashMap", "CopyOnWriteArrayList",
    })
    _fresh_coll: dict[tuple, bool] = {}
    try:
        for _, lvd in tree.filter(jt.LocalVariableDeclaration):
            ln = getattr(getattr(lvd, "position", None), "line", -1)
            if ln < 0 or ln in dead_lines:
                continue
            m = _midx(ln)
            if m < 0:
                continue
            for decl in lvd.declarators:
                vn = decl.name
                if vn not in tainted:
                    continue
                init = decl.initializer
                if (isinstance(init, jt.ClassCreator)
                        and _type_name(init.type) in _COLL_TYPE_NAMES
                        and not _is_tainted(init, tainted, const_ints)):
                    _fresh_coll[(vn, m)] = True
    except Exception:
        pass

    _tainted_adds: dict[tuple, bool] = {}
    try:
        for _, se in tree.filter(jt.StatementExpression):
            if not isinstance(getattr(se, "expression", None), jt.MethodInvocation):
                continue
            mi = se.expression
            if mi.member not in ("add", "addAll", "set", "put",
                                 "addFirst", "addLast", "push",
                                 "offer", "offerFirst", "offerLast"):
                continue
            ln = getattr(getattr(se, "position", None), "line", -1)
            if ln < 0 or ln in dead_lines:
                continue
            m = _midx(ln)
            if m < 0:
                continue
            q = str(mi.qualifier or "")
            if not q or (q, m) not in _fresh_coll:
                continue
            args = mi.arguments or []
            # put(key,val)/set(idx,val)/add(idx,val): value is arg[1]; add(val): arg[0]
            chk_idx = 1 if (mi.member in ("add", "put", "set") and len(args) == 2) else 0
            if chk_idx >= len(args):
                continue
            eff_tainted_m = tainted - method_local_clean.get(m, set())
            if _is_tainted(args[chk_idx], eff_tainted_m, const_ints):
                _tainted_adds[(q, m)] = True
    except Exception:
        pass

    for (vn, m) in _fresh_coll:
        if not _tainted_adds.get((vn, m)) and not _has_taint_pm.get((vn, m)):
            method_local_clean.setdefault(m, set()).add(vn)

    # Pass 3: per-method scope analysis — catch scope-contamination FPs that Passes 1+2
    # cannot resolve due to circular dependencies in the global tainted set.
    # (Juliet _31: dataCopy=data(literal) forms a mutual-taint cycle with global tainted;
    #  Juliet _42: data=goodG2BSource() is locally clean but global tainted from badSource())
    # Only suppresses LOCAL VARIABLES (LVD names within the method body) — never instance
    # fields, to avoid suppressing legitimate inter-method field-taint (e.g., SecuriBench Inter4).

    # Pre-compute class fields that receive ACTUAL taint (via per-method scope analysis).
    # Used in Pass 3 to avoid suppressing LVDs initialized from those fields.
    # (Juliet _45: badSink() does `data = dataBad` where dataBad is set by bad() from readLine.
    #  _build_method_scope_tainted runs fresh so it can't see dataBad is tainted, causing FN.)
    _class_field_taints: set = set()
    try:
        _cft_declared: set = set()
        for _, _fd in tree.filter(jt.FieldDeclaration):
            for _fdecl in (_fd.declarators or []):
                _cft_declared.add(_fdecl.name)
        if _cft_declared:
            for _, _cft_m in tree.filter(jt.MethodDeclaration):
                _cft_scope = _build_method_scope_tainted(_cft_m, tree, const_ints, dead_lines)
                if not _cft_scope:
                    continue
                for _, _cft_se in _cft_m.filter(jt.StatementExpression):
                    if not isinstance(getattr(_cft_se, "expression", None), jt.Assignment):
                        continue
                    _cft_lhs = _cft_se.expression.expressionl
                    _cft_rhs = _cft_se.expression.value
                    if (isinstance(_cft_lhs, jt.MemberReference)
                            and not str(_cft_lhs.qualifier or "")
                            and _cft_lhs.member in _cft_declared
                            and _is_tainted(_cft_rhs, _cft_scope, const_ints)):
                        _class_field_taints.add(_cft_lhs.member)
    except Exception:
        pass

    _callers_cache: list = []

    def _caller_invocations() -> list:
        """(line, [MethodInvocation, ...]) per method, built once: walking every method's body for
        every callee made this pass quadratic in the number of methods."""
        if not _callers_cache:
            built = []
            for _, _caller in tree.filter(jt.MethodDeclaration):
                _c_ln = getattr(getattr(_caller, "position", None), "line", -1)
                if _c_ln < 0:
                    continue
                built.append((_c_ln, [mi for _, mi in _caller.filter(jt.MethodInvocation)]))
            _callers_cache.append(built)
        return _callers_cache[0]

    try:
        sorted_methods = sorted(
            (m for _, m in tree.filter(jt.MethodDeclaration)),
            key=lambda m: getattr(getattr(m, "position", None), "line", 0)
        )
        for method_node in sorted_methods:
            m_ln = getattr(getattr(method_node, "position", None), "line", -1)
            if m_ln < 0:
                continue
            m_idx = _midx(m_ln)
            if m_idx < 0:
                continue
            # Collect LVD names in this method that are globally tainted
            local_lvd_vars: set = set()
            try:
                for _, lvd in method_node.filter(jt.LocalVariableDeclaration):
                    for decl in lvd.declarators:
                        if decl.name in tainted:
                            local_lvd_vars.add(decl.name)
            except Exception:
                pass
            if not local_lvd_vars:
                continue
            # Build per-method scope tainted (fresh, independent of global contamination)
            m_scope_tainted = _build_method_scope_tainted(method_node, tree, const_ints, dead_lines)
            # Only suppress when the method has NO local taint sources at all.
            # If the method has genuine local taint (request params, cookies, collection
            # chains etc.), our simplified analysis may not fully track all propagation
            # paths (e.g., enhanced-for variables, nested constructors). Being conservative:
            # if any local taint was found, don't suppress anything in this method.
            if not m_scope_tainted:
                # Don't suppress LVDs initialized from class fields that carry actual taint.
                # Juliet _45: `data = dataBad` where dataBad was set from readLine() in bad().
                _field_seeded: set = set()
                if _class_field_taints:
                    try:
                        for _, _fs_lvd in method_node.filter(jt.LocalVariableDeclaration):
                            for _fs_decl in _fs_lvd.declarators:
                                if _fs_decl.name not in local_lvd_vars:
                                    continue
                                _fs_init = _fs_decl.initializer
                                if (isinstance(_fs_init, jt.MemberReference)
                                        and not str(_fs_init.qualifier or "")
                                        and _fs_init.member in _class_field_taints):
                                    _field_seeded.add(_fs_decl.name)
                    except Exception:
                        pass
                # Don't suppress LVDs initialized from cross-file tainted static fields
                # (v68 pattern: `data = OtherClass.data` where OtherClass.data is tainted).
                _static_seeded: set = set()
                try:
                    _cf_for_pass3 = _get_java_cf_ctx()
                    if _cf_for_pass3 and _cf_for_pass3.tainted_static_fields:
                        for _, _ss_lvd in method_node.filter(jt.LocalVariableDeclaration):
                            for _ss_decl in _ss_lvd.declarators:
                                if _ss_decl.name not in local_lvd_vars:
                                    continue
                                _ss_init = _ss_decl.initializer
                                if not isinstance(_ss_init, jt.MemberReference):
                                    continue
                                _ss_cls = str(_ss_init.qualifier or "")
                                _ss_fld = _ss_init.member
                                if (not _ss_cls or not _ss_cls[0].isupper()):
                                    continue
                                if _ss_fld in _cf_for_pass3.tainted_static_fields.get(
                                        _ss_cls, set()):
                                    _static_seeded.add(_ss_decl.name)
                except Exception:
                    pass
                # Don't suppress LVDs that derive from parameters that receive taint
                # at intra-file call sites.  Use caller-effective tainted
                # (global − mlc[caller]) to distinguish badSink(tainted_data) from
                # goodB2GSink(clean_literal).  Fixes Juliet _21/41/45 executeBatch FNs.
                _param_seeded: set = set()
                _m_name = getattr(method_node, "name", "")
                _m_params = method_node.parameters or []
                if _m_params and _m_name:
                    _receives_taint_params: set = set()
                    try:
                        for _c_ln, _c_invs in _caller_invocations():
                            _c_idx = _midx(_c_ln)
                            _c_clean = method_local_clean.get(_c_idx, set())
                            _c_eff = tainted - _c_clean
                            for _cmi in _c_invs:
                                if _cmi.member != _m_name:
                                    continue
                                _cq = str(_cmi.qualifier or "")
                                if _cq and _cq not in ("this",):
                                    continue
                                for _pi, _pa in enumerate(_cmi.arguments or []):
                                    if _pi >= len(_m_params):
                                        break
                                    if _is_tainted(_pa, _c_eff, const_ints):
                                        _receives_taint_params.add(
                                            _m_params[_pi].name)
                    except Exception:
                        pass
                    if _receives_taint_params:
                        try:
                            for _, _ps_lvd in method_node.filter(
                                    jt.LocalVariableDeclaration):
                                for _ps_decl in _ps_lvd.declarators:
                                    if _ps_decl.name not in local_lvd_vars:
                                        continue
                                    if _is_tainted(_ps_decl.initializer,
                                                   _receives_taint_params,
                                                   const_ints):
                                        _param_seeded.add(_ps_decl.name)
                        except Exception:
                            pass
                # Transitively extend: any LVD whose init depends on a seeded var
                # is also seeded (e.g. _45: names = data.split("-") where data
                # is field-seeded).
                _seeded = _field_seeded | _param_seeded | _static_seeded
                if _seeded:
                    _seed_changed = True
                    while _seed_changed:
                        _seed_changed = False
                        try:
                            for _, _ts_lvd in method_node.filter(
                                    jt.LocalVariableDeclaration):
                                for _ts_decl in _ts_lvd.declarators:
                                    if (_ts_decl.name not in local_lvd_vars
                                            or _ts_decl.name in _seeded):
                                        continue
                                    if _is_tainted(_ts_decl.initializer,
                                                   _seeded, const_ints):
                                        _seeded.add(_ts_decl.name)
                                        _seed_changed = True
                        except Exception:
                            break
                for vn in local_lvd_vars - _seeded:
                    method_local_clean.setdefault(m_idx, set()).add(vn)
    except Exception:
        pass

    return method_local_clean, mstarts


def _collect_writers(tree) -> set[str]:
    """Find PrintWriter variable names from response.getWriter() assignments."""
    writers: set[str] = set()
    try:
        for _, node in tree.filter(jt.LocalVariableDeclaration):
            for decl in node.declarators:
                init = decl.initializer
                if isinstance(init, jt.MethodInvocation):
                    if init.member == "getWriter" and str(init.qualifier or "") in _RESPONSE_OBJECTS:
                        writers.add(decl.name)
    except Exception:
        pass
    # Also catch instance field assignments: writer = resp.getWriter();
    try:
        for _, se in tree.filter(jt.StatementExpression):
            expr = getattr(se, "expression", None)
            if not isinstance(expr, jt.Assignment):
                continue
            lhs = expr.expressionl
            rhs = expr.value
            if not isinstance(lhs, jt.MemberReference) or str(lhs.qualifier or ""):
                continue  # only simple bare names (no qualifier = not this.field explicitly)
            if isinstance(rhs, jt.MethodInvocation):
                if rhs.member == "getWriter" and str(rhs.qualifier or "") in _RESPONSE_OBJECTS:
                    writers.add(lhs.member)
    except Exception:
        pass
    return writers


def _literal_str(node) -> str | None:
    """Return the string value of a string Literal node (without surrounding quotes)."""
    if not isinstance(node, jt.Literal):
        return None
    v = node.value
    if v and v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    return None


def _algo_str(node, const_strings: dict) -> str | None:
    """Resolve an algorithm string from a literal node or a const-tracked variable."""
    lit = _literal_str(node)
    if lit is not None:
        return lit
    if isinstance(node, jt.MemberReference):
        return const_strings.get(node.member)
    return None


def _load_properties_files(file_path_str: str) -> dict:
    """Load key→value pairs from .properties files found near file_path.

    Walks up from file_path until a project root marker is found (pom.xml,
    build.gradle, or src/), then rglob-scans for *.properties files.
    Returns a merged dict; later files' keys override earlier ones.

    Returns an empty dict if file_path_str does not resolve to a real file
    (e.g. when the scanner passes a relative path stripped of the project root).
    """
    props: dict = {}
    try:
        resolved = Path(file_path_str).resolve()
        if not resolved.is_file():
            return props
        search_root = resolved.parent
        for _ in range(12):
            if any((search_root / m).exists() for m in ("pom.xml", "build.gradle", "src")):
                break
            parent = search_root.parent
            if parent == search_root:
                break
            search_root = parent
        for pf in search_root.rglob("*.properties"):
            try:
                for raw_line in pf.read_text(encoding="utf-8", errors="replace").splitlines():  # vulnscanner: ignore[AST-PATH-004]
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    props[k.strip()] = v.strip()
            except Exception:
                pass
    except Exception:
        pass
    return props



# ── Defensive (validator / sanitizer) methods ──────────────────────────────────
# A method whose own job is to validate or sanitize its argument is the DEFENCE, not a sink: the
# value is passed to it precisely so that it can be inspected.  Taint is therefore not seeded into
# its parameters from call sites and not propagated out of its body (url2host(url) called only by
# isInternalIpByUrl(url) is not an SSRF sink either).
_VALIDATOR_BOOL_NAME_RE = re.compile(
    r"(?i)^(check|is|has|can|valid|verify|safe|ensure|assert|allow|block|deny|reject|"
    r"white|black|match|contains)|(valid|verify|sanitiz|check|safe)")
_VALIDATOR_VALUE_NAME_RE = re.compile(r"(?i)(sanitiz|filter|escape|clean|strip|normaliz|encode)")
_VALIDATOR_VOID_NAME_RE = re.compile(r"(?i)^(check|valid|verify|assert|ensure|require)")


_DNS_TTL_ZERO_RE = re.compile(
    r"networkaddress\.cache\.(?:negative\.)?ttl[\"'\s,]+[\"']?0[\"']?\s*\)")


def _is_validator_method(m) -> bool:
    """True for check*/is*/valid*/safe*/filter*/sanitize* methods that are not request handlers."""
    try:
        for a in (getattr(m, "annotations", None) or []):
            if str(getattr(a, "name", "")).endswith("Mapping"):
                return False
        name = m.name or ""
        rt = m.return_type
        if rt is None:
            return bool(_VALIDATOR_VOID_NAME_RE.search(name))
        rname = getattr(rt, "name", "")
        if rname in ("boolean", "Boolean") and not getattr(rt, "dimensions", None):
            return bool(_VALIDATOR_BOOL_NAME_RE.search(name))
        return bool(_VALIDATOR_VALUE_NAME_RE.search(name))
    except Exception:
        return False


def _is_sanitizing_method(m) -> bool:
    """Validate-and-return helper: `if (!ok(p)) return null/throw; ... return p;`.

    Every return yields a literal or an unmodified parameter, and a reject guard on a parameter
    exits before the final return, so the returned value is either the validated input or nothing.
    """
    try:
        if m.return_type is None or not m.body or not m.parameters:
            return False
        pnames = {p.name for p in m.parameters}
        rets = [n for _, n in m.filter(jt.ReturnStatement)]
        if not rets:
            return False
        returns_param = False
        for r in rets:
            e = r.expression
            if isinstance(e, jt.Literal):
                continue
            if isinstance(e, jt.MemberReference) and not e.qualifier and e.member in pnames \
                    and not e.selectors:
                returns_param = True
                continue
            return False
        if not returns_param:
            return False
        for _, ifn in m.filter(jt.IfStatement):
            if ifn.else_statement:
                continue
            then = ifn.then_statement
            stmts = getattr(then, "statements", None)
            exits = (any(isinstance(x, (jt.ThrowStatement, jt.ReturnStatement)) for x in stmts)
                     if stmts is not None else isinstance(then, (jt.ThrowStatement, jt.ReturnStatement)))
            if exits and (_guard_reject_vars(ifn.condition) & pnames):
                return True
        return False
    except Exception:
        return False


def _sanitizing_names(tree) -> "set[str]":
    """Method names in `tree` all of whose declarations are validate-and-return helpers."""
    verdict: dict = {}
    try:
        for _, m in tree.filter(jt.MethodDeclaration):
            verdict[m.name] = verdict.get(m.name, True) and _is_sanitizing_method(m)
    except Exception:
        pass
    return {n for n, ok in verdict.items() if ok}


# ── analyzer ───────────────────────────────────────────────────────────────────

def _collect_java_guards(tree) -> "set[str]":
    """Return names of variables format-validated by early-exit IfStatement guards.

    Recognized patterns (body must throw or return; no else allowed):
      if (!var.matches("[a-zA-Z0-9]+"))  { throw ... }  — whitelist regex
      if (!StringUtils.isNumeric(var))   { throw ... }  — numeric utility
      if (var == null || !var.matches(r)) { return; }   — combined null+regex

    Only format-validation methods from _JAVA_GUARD_VALIDATION_METHODS suppress
    taint.  Null/empty-only checks do not count as sanitization.
    """
    if not _HAS_JAVALANG:
        return set()
    guarded: set = set()

    def _has_exit(then_stmt) -> bool:
        """True if then_stmt is or contains a throw or return."""
        if then_stmt is None:
            return False
        stmts = getattr(then_stmt, "statements", None)
        if stmts is not None:
            return any(isinstance(s, (jt.ThrowStatement, jt.ReturnStatement)) for s in stmts)
        return isinstance(then_stmt, (jt.ThrowStatement, jt.ReturnStatement))

    def _vars_from_cond(cond) -> "set[str]":
        """Recursively collect validated variable names from an IfStatement condition."""
        if cond is None:
            return set()
        result: set = set()
        if isinstance(cond, jt.MethodInvocation):
            q = str(cond.qualifier or "")
            if q and cond.member in _JAVA_GUARD_VALIDATION_METHODS:
                result.add(q)
            # Also check if the method itself is a static validator: isNumeric(var)
            for arg in (cond.arguments or []):
                if isinstance(arg, jt.MemberReference) and not arg.qualifier:
                    if cond.member in _JAVA_GUARD_VALIDATION_METHODS:
                        result.add(arg.member)
        elif isinstance(cond, jt.BinaryOperation) and cond.operator in ("||", "&&"):
            result.update(_vars_from_cond(cond.operandl))
            result.update(_vars_from_cond(cond.operandr))
        return result

    try:
        for _, if_node in tree.filter(jt.IfStatement):
            if if_node.else_statement:
                continue
            if not _has_exit(if_node.then_statement):
                continue
            guarded.update(_vars_from_cond(if_node.condition))
    except Exception:
        pass

    return guarded


# ── Method-scoped validation guards (allow-list / host / format checks) ─────────
# A tainted value that is checked by a validator before the sink, inside the SAME method, is
# treated as clean for that region.  Unlike _collect_java_guards (file-wide, format methods only)
# this is scoped to one method and to the lines the guard actually covers, so a vulnerable
# handler and a safe handler that reuse the same parameter name in one class stay independent.
_GUARD_UNSAFE_NAME_RE = re.compile(
    r"(?i)(invalid|internal|private|loopback|sitelocal|linklocal|anylocal|block|danger|malicious|"
    r"illegal|forbidden|black|unsafe|denied|deny|reserved)")
_GUARD_SAFE_NAME_RE = re.compile(
    r"(?i)(check|verify|sanitiz|safe|allow|white|trust|permit|accept)")  # not "valid": isUrlValid() is syntax only
_GUARD_ALLOWISH_RE = re.compile(r"(?:(?i:allow|white|valid|trusted|permitted|known))|^[A-Z][A-Z0-9_]+$")
_GUARD_STR_METHODS = frozenset({
    "matches", "contains", "containsKey", "startsWith", "endsWith", "equals", "equalsIgnoreCase",
})
_GUARD_SKIP_NAMES = frozenset({"request", "req", "response", "resp", "res", "this"})


def _guard_names_in(node) -> "set[str]":
    """Simple identifiers referenced inside a guard term (arguments and call qualifiers)."""
    names: set = set()
    if node is None:
        return names
    try:
        for _, n in node.filter(jt.MemberReference):
            if not n.qualifier and n.member:
                names.add(n.member)
            elif n.qualifier:
                names.add(str(n.qualifier).split(".")[0])
        for _, n in node.filter(jt.MethodInvocation):
            if n.qualifier:
                names.add(str(n.qualifier).split(".")[0])
    except Exception:
        pass
    return {n for n in names if n and n not in _GUARD_SKIP_NAMES}


def _guard_reject_vars(term) -> "set[str]":
    """Names validated by `term` when `term` being true means the value is REJECTED.

    Recognised: !validator(x), !x.matches(..), !pattern.matcher(x).matches(), !allow.contains(x),
    validator(x) == null / == false, isInternal*/isPrivate*/isBlocked*(x) (unsafe predicates), and
    `||` chains of those.  `&&` chains are not guards (a null/other precondition would bypass them).
    """
    if term is None:
        return set()
    if isinstance(term, jt.BinaryOperation):
        op = term.operator
        if op == "||":
            return _guard_reject_vars(term.operandl) | _guard_reject_vars(term.operandr)
        if op in ("==", "!="):
            for call, other in ((term.operandl, term.operandr), (term.operandr, term.operandl)):
                if isinstance(call, jt.MethodInvocation) and isinstance(other, jt.Literal):
                    lit = str(other.value)
                    inner_neg = "!" in (call.prefix_operators or ())
                    if inner_neg or lit not in ("null", "false", "true"):
                        continue
                    rejects_on_eq = lit in ("null", "false")
                    if (op == "==") != rejects_on_eq:
                        continue
                    if _guard_pred_kind(call) == "safe":
                        return _guard_names_in(call)
        return set()
    if isinstance(term, jt.MethodInvocation):
        neg = "!" in (term.prefix_operators or ())
        kind = _guard_pred_kind(term)
        if kind == "safe" and neg:
            return _guard_names_in(term)
        if kind == "unsafe" and not neg:
            return _guard_names_in(term)
    return set()


def _dns_ttl_zero_voids(call) -> bool:
    """A name/IP check that resolves DNS is no guard when the file disables the JVM DNS cache.

    With a zero TTL the fetch resolves the host name again after the check passed (DNS rebinding),
    so the check and the use can see different addresses.  Library checks we cannot see into are
    treated like resolving ones only when no repo method of that name exists.
    """
    if not getattr(_java_cf_local, "ttl_zero", False):
        return False
    ctx = getattr(_java_cf_local, "ctx", None)
    known = getattr(ctx, "remote_methods", None) or {}
    dns = getattr(ctx, "dns_resolving_methods", None) or ()
    names = [call.member] + [s.member for s in (call.selectors or ()) if isinstance(s, jt.MethodInvocation)]
    return any(n in dns or (n not in known and n not in _GUARD_STR_METHODS) for n in names if n)


def _guard_pred_kind(call) -> "str | None":
    if _dns_ttl_zero_voids(call):
        return None
    names = [call.member] + [s.member for s in (call.selectors or ())
                             if isinstance(s, jt.MethodInvocation)]
    if any(_GUARD_UNSAFE_NAME_RE.search(n or "") for n in names):
        return "unsafe"
    _plain_str = [n for n in names if n in _GUARD_STR_METHODS and n != "matches"]
    if (_plain_str and not any(_GUARD_SAFE_NAME_RE.search(n or "") for n in names)
            and not any(n == "matches" for n in names)):
        # equals/contains/startsWith ...: a check against a literal or an allow-list / constant.
        # Comparing one request value with another (pass.equals(confirmPass)) validates nothing.
        _ops = list(call.arguments or []) + [call.qualifier or ""]
        if not any(isinstance(o, jt.Literal)
                   or (isinstance(o, jt.MemberReference) and _GUARD_ALLOWISH_RE.search(o.member or "")
                       and not o.qualifier)
                   or (isinstance(o, str) and o and _GUARD_ALLOWISH_RE.search(o.split(".")[-1]))
                   for o in _ops):
            return None
    if any(_GUARD_SAFE_NAME_RE.search(n or "") or n in _GUARD_STR_METHODS for n in names):
        if call.member == "startsWith" or any(
                isinstance(s, jt.MethodInvocation) and s.member == "startsWith" for s in (call.selectors or ())):
            # startsWith("/") alone still admits "//host": require a longer fixed prefix
            lits = [a.value for _, a in call.filter(jt.Literal) if isinstance(a.value, str)]
            if lits and all(len(v.strip('"')) <= 1 for v in lits):
                return None
        return "safe"
    return None


def _guard_accept_vars(term) -> "set[str]":
    """Names validated by `term` when `term` being true means the value is ACCEPTED."""
    if isinstance(term, jt.MethodInvocation):
        neg = "!" in (term.prefix_operators or ())
        kind = _guard_pred_kind(term)
        if kind == "safe" and not neg:
            return _guard_names_in(term)
        if kind == "unsafe" and neg:
            return _guard_names_in(term)
    elif isinstance(term, jt.BinaryOperation) and term.operator == "&&":
        return _guard_accept_vars(term.operandl) | _guard_accept_vars(term.operandr)
    return set()


def _collect_scoped_guards(tree) -> "list[tuple[int, int, frozenset]]":
    """(first_line, last_line, validated names) regions, one set of regions per method."""
    regions: list = []
    try:
        methods = []
        for _, m in tree.filter(jt.MethodDeclaration):
            p = getattr(m, "position", None)
            if p:
                methods.append((p.line, m))
        methods.sort(key=lambda t: t[0])
        for idx, (start, m) in enumerate(methods):
            end = methods[idx + 1][0] - 1 if idx + 1 < len(methods) else 10 ** 9
            # name -> names it was derived from (host = new URI(url).getHost(); u = new URL(url))
            deps: dict = {}
            for _, d in m.filter(jt.VariableDeclarator):
                if d.initializer is not None and not isinstance(d.initializer, jt.BinaryOperation):
                    deps.setdefault(d.name, set()).update(_guard_names_in(d.initializer))

            def _closure(names: set) -> frozenset:
                out = set(names)
                for _ in range(4):
                    for n in list(out):
                        out |= deps.get(n, set())
                return frozenset(out)

            for _, ifn in m.filter(jt.IfStatement):
                ip = getattr(ifn, "position", None)
                if not ip:
                    continue
                then = ifn.then_statement
                stmts = getattr(then, "statements", None)
                exits = (any(isinstance(s, (jt.ThrowStatement, jt.ReturnStatement)) for s in stmts)
                         if stmts is not None else isinstance(then, (jt.ThrowStatement, jt.ReturnStatement)))
                rej = _guard_reject_vars(ifn.condition)
                if rej and exits and not ifn.else_statement:
                    # the reject branch itself (logging / echoing the bad value) is not covered
                    then_last = ip.line
                    try:
                        for _, n in (then.filter(javalang.ast.Node) if hasattr(then, "filter") else ()):
                            pp = getattr(n, "position", None)
                            if pp and pp.line > then_last:
                                then_last = pp.line
                    except Exception:
                        pass
                    regions.append((then_last + 1, end, _closure(rej)))
                    continue
                acc = _guard_accept_vars(ifn.condition)
                if acc:
                    last = ip.line
                    try:
                        for _, n in (then.filter(javalang.ast.Node) if hasattr(then, "filter") else ()):
                            pp = getattr(n, "position", None)
                            if pp and pp.line > last:
                                last = pp.line
                    except Exception:
                        pass
                    regions.append((ip.line, max(last, ip.line + 1), _closure(acc)))
    except Exception:
        return []
    return regions


class JavaASTAnalyzer(BaseAnalyzer):
    """AST-level analyzer for .java files using javalang."""

    supported_extensions = (".java",)

    def analyze(self, file_path: str, content: str, repo_url: str = "") -> list[Finding]:
        if not _HAS_JAVALANG:
            return []
        try:
            tree = javalang.parse.parse(content)
            _mark_receiver_sources(tree)
        except Exception:
            return []

        lines = content.splitlines()
        _props = _load_properties_files(file_path)
        _java_cf_local.file_san = _sanitizing_names(tree)
        _java_cf_local.ttl_zero = bool(_DNS_TTL_ZERO_RE.search(content))
        tainted, list_tainted_vars, dead_lines, tainted_raw = _collect_tainted(tree)
        # Remove format-validated variables (guarded by early-exit if-throw/return).
        # These are provably safe after the guard; keeping them in tainted causes FP.
        tainted -= _collect_java_guards(tree)
        # Seed taint from cross-file static fields (v68 pattern: ClassName.data = readLine()
        # in one file; String data = ClassName.data in another).
        _cf_for_sf = _get_java_cf_ctx()
        if _cf_for_sf and _cf_for_sf.tainted_static_fields:
            try:
                for _ in range(3):
                    _sf_chg = False
                    for _, _sf_lvd in tree.filter(jt.LocalVariableDeclaration):
                        for _sf_decl in _sf_lvd.declarators:
                            if _sf_decl.name in tainted:
                                continue
                            _sf_init = _sf_decl.initializer
                            if not isinstance(_sf_init, jt.MemberReference):
                                continue
                            _sf_cls = str(_sf_init.qualifier or "")
                            _sf_fld = _sf_init.member
                            if (not _sf_cls or not _sf_cls[0].isupper()):
                                continue
                            if _sf_fld in _cf_for_sf.tainted_static_fields.get(_sf_cls, set()):
                                tainted.add(_sf_decl.name); _sf_chg = True
                    if not _sf_chg:
                        break
            except Exception:
                pass
        writers = _collect_writers(tree)
        _const_ints, _const_strings = _collect_const_context(tree, _props)

        # Per-method local clean set: suppress findings where a tainted variable has
        # only clean (literal) assignments in the sink's method and no taint source.
        # This handles scope-insensitive contamination across bad()/good() methods.
        _mlc, _mstarts_mlc = _compute_method_local_clean(
            tree, tainted, _const_ints, dead_lines
        )
        _eff_cache: dict = {}

        # Validator / sanitizer methods: their own parameters (and locals derived from them) are
        # the thing being inspected, so a same-named tainted variable elsewhere in the file does
        # not make the inside of the checker a sink.
        _val_clean: dict = {}
        try:
            for _, _vm in tree.filter(jt.MethodDeclaration):
                _vpos = getattr(_vm, "position", None)
                if _vpos is None or not _mstarts_mlc or not _is_validator_method(_vm):
                    continue
                _vidx = -1
                for _vi, _vs in enumerate(_mstarts_mlc):
                    if _vpos.line >= _vs:
                        _vidx = _vi
                    else:
                        break
                _vset = {p.name for p in (_vm.parameters or []) if p.name}
                for _ in range(3):
                    for _, _vd in _vm.filter(jt.VariableDeclarator):
                        if (_vd.name not in _vset and _vd.initializer is not None
                                and _is_tainted(_vd.initializer, _vset)):
                            _vset.add(_vd.name)
                _val_clean.setdefault(_vidx, set()).update(_vset)
        except Exception:
            _val_clean = {}

        # Per-method literal-only variable set: variables assigned ONLY from literals
        # (string/number constants) with NO method-call assignments in that method.
        # Used to emit JAST-SQL-SAFE for goodG2B patterns where data = "foo" (literal)
        # is used in a raw SQL call even though no global taint exists (Environment source
        # files where the source is policy-excluded).
        def _midx_of(ln: int) -> int:
            idx = -1
            for _i, _s in enumerate(_mstarts_mlc):
                if ln >= _s:
                    idx = _i
                else:
                    break
            return idx

        _lit_only_m: dict[int, set] = {}   # midx → vars with at least one literal assign
        _nonlit_m: dict[int, set] = {}     # midx → vars with at least one non-literal assign
        try:
            for _, _lo_lvd in tree.filter(jt.LocalVariableDeclaration):
                _lo_ln = getattr(getattr(_lo_lvd, "position", None), "line", -1)
                if _lo_ln < 0 or _lo_ln in dead_lines:
                    continue
                _lo_midx = _midx_of(_lo_ln)
                if _lo_midx < 0:
                    continue
                for _lo_d in _lo_lvd.declarators:
                    _lo_vn = _lo_d.name
                    _lo_init = _lo_d.initializer
                    if _lo_init is None:
                        continue
                    if isinstance(_lo_init, jt.Literal):
                        _lit_only_m.setdefault(_lo_midx, set()).add(_lo_vn)
                    else:
                        _nonlit_m.setdefault(_lo_midx, set()).add(_lo_vn)
        except Exception:
            pass
        try:
            for _, _lo_se in tree.filter(jt.StatementExpression):
                _lo_asgn = getattr(_lo_se, "expression", None)
                if not isinstance(_lo_asgn, jt.Assignment):
                    continue
                _lo_lhs = _lo_asgn.expressionl
                if not isinstance(_lo_lhs, jt.MemberReference) or str(_lo_lhs.qualifier or ""):
                    continue
                _lo_se_ln = getattr(getattr(_lo_se, "position", None), "line", -1)
                if _lo_se_ln < 0 or _lo_se_ln in dead_lines:
                    continue
                _lo_se_midx = _midx_of(_lo_se_ln)
                if _lo_se_midx < 0:
                    continue
                _lo_vn = _lo_lhs.member
                _lo_rhs = _lo_asgn.value
                if isinstance(_lo_rhs, jt.Literal):
                    _lit_only_m.setdefault(_lo_se_midx, set()).add(_lo_vn)
                else:
                    _nonlit_m.setdefault(_lo_se_midx, set()).add(_lo_vn)
        except Exception:
            pass
        # Confirmed literal-only: has literal assign AND no non-literal assign in same method
        _confirmed_lit: dict[int, set] = {
            midx: (lits - _nonlit_m.get(midx, set()))
            for midx, lits in _lit_only_m.items()
        }
        # Extend confirmed-lit with vars derived from confirmed-lit vars via method calls.
        # e.g. data = "foo"; names = data.split("-") → names is derived-literal-only.
        # This handles goodG2B() patterns where the safe value is split into an array.
        # Important: only extend if the qualifier IS confirmed-lit (data="foo") — not when
        # the qualifier itself comes from a taint source (data=getenv → names=data.split).
        try:
            for _, _dl_lvd in tree.filter(jt.LocalVariableDeclaration):
                _dl_ln = getattr(getattr(_dl_lvd, "position", None), "line", -1)
                if _dl_ln < 0 or _dl_ln in dead_lines:
                    continue
                _dl_midx = _midx_of(_dl_ln)
                if _dl_midx < 0:
                    continue
                _dl_cl = _confirmed_lit.get(_dl_midx)
                if not _dl_cl:
                    continue
                for _dl_d in _dl_lvd.declarators:
                    _dl_vn = _dl_d.name
                    if _dl_vn in _dl_cl:
                        continue
                    _dl_init = _dl_d.initializer
                    if not isinstance(_dl_init, jt.MethodInvocation):
                        continue
                    _dl_q = str(_dl_init.qualifier or "")
                    if _dl_q and _dl_q in _dl_cl and not _is_request_source(_dl_init):
                        _dl_cl.add(_dl_vn)
        except Exception:
            pass

        def _sql_arg_is_literal_only(node, midx: int) -> bool:
            """True if node consists entirely of literals and confirmed-literal-only vars."""
            if node is None:
                return True
            if isinstance(node, jt.Literal):
                return True
            if isinstance(node, jt.MemberReference) and not node.qualifier:
                return node.member in _confirmed_lit.get(midx, set())
            if isinstance(node, jt.BinaryOperation):
                return (_sql_arg_is_literal_only(node.operandl, midx)
                        and _sql_arg_is_literal_only(node.operandr, midx))
            return False

        # A-1: In-file interprocedural extra taint — callee params seeded from call sites.
        # Populated below before any _eff_tainted call; read by closure.
        _infile_extra_taint: dict[int, set] = {}

        def _eff_tainted_base(node_or_line) -> set:
            """Return effective tainted set for the enclosing method.

            = (global_tainted − locally_clean_vars) ∪ interprocedural_callee_params

            Accepts either a javalang node (line extracted via _node_line) or
            an integer line number directly (for ClassCreator which needs the
            pre-computed ancestor-walk line).
            """
            ln = node_or_line if isinstance(node_or_line, int) else _node_line(node_or_line)
            if ln < 0:
                return tainted
            midx = -1
            for i, s in enumerate(_mstarts_mlc):
                if ln >= s:
                    midx = i
                else:
                    break
            if midx < 0:
                return tainted
            if midx not in _eff_cache:
                base = tainted - _mlc.get(midx, frozenset()) - _val_clean.get(midx, frozenset())
                extra = _infile_extra_taint.get(midx, frozenset())
                _eff_cache[midx] = base | extra
            return _eff_cache[midx]

        # Method-scoped validation guards (allow-list / host / format checks before the sink).
        _scoped_guards = _collect_scoped_guards(tree)

        def _eff_tainted(node_or_line) -> set:
            res = _eff_tainted_base(node_or_line)
            if not _scoped_guards:
                return res
            ln = node_or_line if isinstance(node_or_line, int) else _node_line(node_or_line)
            cleaned = set()
            for g_from, g_to, g_names in _scoped_guards:
                if g_from <= ln <= g_to:
                    cleaned |= g_names
            return (res - cleaned) if cleaned & res else res

        # Enclosing-method helpers (line ranges from MethodDeclaration starts).
        _gm_methods: list = []
        try:
            _gm_raw = sorted(
                ((m.position.line, m) for _, m in tree.filter(jt.MethodDeclaration) if m.position),
                key=lambda t: t[0])
            for _gi, (_gs, _gm) in enumerate(_gm_raw):
                _ge = _gm_raw[_gi + 1][0] - 1 if _gi + 1 < len(_gm_raw) else len(lines)
                _gm_methods.append((_gs, _ge, _gm))
        except Exception:
            _gm_methods = []

        def _enclosing_method(ln: int):
            for _gs, _ge, _gm in _gm_methods:
                if _gs <= ln <= _ge:
                    return _gs, _ge, _gm
            return None

        def _method_text(ln: int) -> str:
            em = _enclosing_method(ln)
            return "\n".join(lines[em[0] - 1:em[1]]) if em else ""

        # ── A-1: Build in-file interprocedural callee-param taint map ────────
        # For each call site foo(tainted_arg) where foo is defined in this file,
        # seed the corresponding formal param name in _infile_extra_taint[callee_midx].
        # _eff_tainted then includes these seeds so that sinks inside the callee body
        # are flagged when detected by the main sink-detection loops.
        try:
            # Map: method_name → list of (callee_midx, [param_names])
            _ipt_local: dict[str, list[tuple[int, list[str]]]] = {}
            _ipt_nodes: dict[int, list] = {}
            for _, _ipt_m in tree.filter(jt.MethodDeclaration):
                _ipt_pos = getattr(_ipt_m, "position", None)
                _ipt_ln = _ipt_pos.line if _ipt_pos else -1
                if _ipt_ln < 0 or not _mstarts_mlc:
                    continue
                _ipt_midx = 0
                for _ii, _is in enumerate(_mstarts_mlc):
                    if _ipt_ln >= _is:
                        _ipt_midx = _ii
                    else:
                        break
                if _is_validator_method(_ipt_m):
                    continue
                _ipt_params = [getattr(p, "name", "") for p in (_ipt_m.parameters or [])]
                _ipt_local.setdefault(_ipt_m.name, []).append((_ipt_midx, _ipt_params))
                _ipt_nodes.setdefault(_ipt_midx, []).append(_ipt_m)

            for _, _ipc in tree.filter(jt.MethodInvocation):
                if _node_line(_ipc) in dead_lines or _ipc.member not in _ipt_local:
                    continue
                _ipc_em = _enclosing_method(_node_line(_ipc))
                if _ipc_em is not None and _is_validator_method(_ipc_em[2]):
                    continue
                _ipc_args = _ipc.arguments or []
                for _ipc_cm, _ipc_ps in _ipt_local[_ipc.member]:
                    for _ipc_ai, _ipc_arg in enumerate(_ipc_args):
                        if _ipc_ai < len(_ipc_ps) and _is_tainted(_ipc_arg, tainted):
                            _pn = _ipc_ps[_ipc_ai]
                            if _pn:
                                _infile_extra_taint.setdefault(_ipc_cm, set()).add(_pn)

            # A seeded parameter also taints the locals derived from it inside the callee
            # (`query = "..." + name;` then `stmt.executeQuery(query)`), including a local
            # pre-initialised with a literal and reassigned later in a try/resource body.
            for _ipd_midx, _ipd_seeds in _infile_extra_taint.items():
                for _ipd_m in _ipt_nodes.get(_ipd_midx, []):
                    for _ in range(6):
                        _ipd_chg = False
                        for _, _ipd_lvd in _ipd_m.filter(jt.LocalVariableDeclaration):
                            if _node_line(_ipd_lvd) in dead_lines:
                                continue
                            for _ipd_d in _ipd_lvd.declarators:
                                if (_ipd_d.name not in _ipd_seeds and _ipd_d.initializer is not None
                                        and _is_tainted(_ipd_d.initializer, _ipd_seeds, _const_ints)):
                                    _ipd_seeds.add(_ipd_d.name)
                                    _ipd_chg = True
                        for _, _ipd_se in _ipd_m.filter(jt.StatementExpression):
                            _ipd_a = getattr(_ipd_se, "expression", None)
                            if not isinstance(_ipd_a, jt.Assignment) or _node_line(_ipd_se) in dead_lines:
                                continue
                            _ipd_l = _ipd_a.expressionl
                            if (isinstance(_ipd_l, jt.MemberReference) and not str(_ipd_l.qualifier or "")
                                    and _ipd_l.member not in _ipd_seeds
                                    and _is_tainted(_ipd_a.value, _ipd_seeds, _const_ints)):
                                _ipd_seeds.add(_ipd_l.member)
                                _ipd_chg = True
                        if not _ipd_chg:
                            break
        except Exception:
            pass

        # ── Post-fixpoint: field-level taint with strong updates ──────────────
        # Process obj.field = expr in AST (source) order so that
        # "w.value = tainted; w.value = clean" nets out as clean.
        # Uses "obj::field" virtual names in tainted — matched by _is_tainted.
        try:
            for _, _se in tree.filter(jt.StatementExpression):
                if _node_line(_se) in dead_lines:
                    continue
                _fexpr = getattr(_se, "expression", None)
                if not isinstance(_fexpr, jt.Assignment):
                    continue
                _flhs = _fexpr.expressionl
                if not isinstance(_flhs, jt.MemberReference):
                    continue
                _fq = str(_flhs.qualifier or "")
                if not _fq or "." in _fq:
                    continue  # only simple one-level obj.field
                _vkey = f"{_fq}::{_flhs.member}"
                if _is_tainted(_fexpr.value, tainted, _const_ints):
                    tainted.add(_vkey)
                elif _vkey in tainted:
                    tainted.discard(_vkey)  # strong update: overwritten with clean value
        except Exception:
            pass

        findings: list[Finding] = []

        def _add(node, vuln_type, severity, rule_id, desc, *, line_override: int = 0):
            ln = line_override or _node_line(node)
            _am = _enclosing_method(ln)
            if (_am is not None and _am[2].name == "main" and len(_am[2].parameters or []) == 1
                    and getattr(_am[2].parameters[0].type, "name", "") == "String"):
                return  # demo / test entry point, not reachable from a request
            findings.append(Finding(
                vuln_type=vuln_type,
                severity=severity,
                file_path=file_path,
                line_number=ln,
                line_content=lines[ln - 1].strip() if 0 < ln <= len(lines) else "",
                description=desc,
                rule_id=rule_id,
                repo_url=repo_url,
                snippet=self._extract_snippet(lines, ln),
            ))

        # ── SQL injection ──────────────────────────────────────────────────────
        try:
            _decl_types = _declared_types(tree)
            _own_method_names = {m.name for _, m in tree.filter(jt.MethodDeclaration)}
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                q = str(node.qualifier or "")
                if node.member == "execute" and "ExpressRunner" in _decl_types.get(q, ()):
                    continue  # QLExpress expression evaluation, reported by _java_web_sinks_ae
                if node.member in _JDBC_EXEC_METHODS:
                    if not q and node.member in _own_method_names:
                        continue  # unqualified call to a helper this file defines itself (execute(conn, SQL, ...))
                    # Case 1: any tainted arg  (executeQuery(sql), prepareStatement(sql), addBatch(sql))
                    _et = _eff_tainted(node)
                    flagged = any(_is_tainted(a, _et) for a in (node.arguments or []) if not _is_bound_arg(a))
                    # Case 2: tainted qualifier/statement object
                    # e.g. stmt = conn.prepareCall(taintedSql); stmt.executeQuery()
                    # Skip for no-arg execute(): always PreparedStatement.execute() — the SQL
                    # was set at prepareStatement() which is caught separately; re-checking the
                    # qualifier here causes FPs in goodB2G() where stmt was globally tainted
                    # by bad() but locally re-assigned to a safe parameterized statement.
                    _is_noarg_exec = (node.member == "execute" and not (node.arguments or []))
                    if not flagged and q in _et and not _is_noarg_exec:
                        flagged = True
                    if flagged:
                        _add(node, VulnType.SQL_INJECTION, Severity.HIGH, "JAST-SQL-001",
                             f"{node.member}() receives user-controlled value — "
                             "SQL injection; use PreparedStatement with parameterized queries")
                    else:
                        # AST determined safe via per-method clean analysis; emit suppression
                        # sentinel so the generic SQL-001 regex finding is dropped at this line.
                        _would_fire = (any(_is_tainted(a, tainted) for a in (node.arguments or []))
                                       or q in tainted)
                        if _would_fire:
                            _add(node, VulnType.SQL_INJECTION, Severity.LOW, "JAST-SQL-SAFE",
                                 "safe — method-local clean analysis")
                        else:
                            # Also suppress regex findings when all SQL args are provably
                            # literal-only in this method (goodG2B with literal source like
                            # data = "foo" in Environment-source files where global taint is empty).
                            _sql_node_ln = _node_line(node)
                            _sql_midx = _midx_of(_sql_node_ln)
                            _emitted_safe = False
                            if _sql_midx >= 0 and (node.arguments or []):
                                if all(_sql_arg_is_literal_only(a, _sql_midx)
                                       for a in (node.arguments or [])):
                                    _add(node, VulnType.SQL_INJECTION, Severity.LOW,
                                         "JAST-SQL-SAFE", "safe — literal-only SQL arguments")
                                    _emitted_safe = True
                            # Targeted fallback: suppress regex SQL-001 ONLY when the SQL arg
                            # is a concat whose variable is exclusively from System.getenv/
                            # getProperty (_31/_42 variants).  A blanket concat-SAFE suppressor
                            # would kill 300+ regex TPs where AST misses taint; checking the
                            # variable's declaration site keeps the suppression precise.
                            if not _emitted_safe and (node.arguments or []):
                                for _sca in (node.arguments or []):
                                    if (isinstance(_sca, jt.BinaryOperation)
                                            and _sca.operator == "+"):
                                        _cvars = _concat_varnames(_sca)
                                        if (_cvars
                                                and all(_var_from_excluded_only(v, tree)
                                                        for v in _cvars)):
                                            _add(node, VulnType.SQL_INJECTION, Severity.LOW,
                                                 "JAST-SQL-SAFE",
                                                 "safe — excluded JVM source "
                                                 "(getenv/getProperty) in SQL concat")
                                            break
                elif node.member in _SPRING_JDBC_METHODS:
                    if not _receiver_may_be_jdbc(q, _decl_types):
                        continue
                    if not q and node.member in _own_method_names:
                        continue  # unqualified call to a method this file defines itself
                    if q in ("", "this") and not _unqualified_may_be_jdbc(tree):
                        continue  # inherited from an application base class (e.g. entity service update(E))
                    # Only the FIRST argument is the SQL string; subsequent args are bound
                    # parameters and are safe (e.g. queryForObject(sql, type, param...)).
                    first_arg = (node.arguments or [None])[0]
                    if first_arg is not None and _is_tainted(first_arg, _eff_tainted(node)):
                        _add(node, VulnType.SQL_INJECTION, Severity.HIGH, "JAST-SQL-001",
                             f"Spring JdbcTemplate.{node.member}() SQL argument is user-controlled — "
                             "SQL injection; use '?' placeholders with bound parameters")
                elif node.member in _JPA_METHODS:
                    _et = _eff_tainted(node)
                    for arg in (node.arguments or []):
                        if _is_criteria_object(arg, tree, _node_line(node)):
                            continue  # typed Criteria API object: values are bound, not spliced
                        if _is_tainted(arg, _et):
                            _add(node, VulnType.SQL_INJECTION, Severity.HIGH, "JAST-SQL-002",
                                 f"JPA {node.member}() with user-controlled string — "
                                 "SQL injection; use named parameters (:param)")
                            break
        except Exception:
            pass

        # ── XSS ───────────────────────────────────────────────────────────────
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                # Pattern 1: response.getWriter().println(tainted)
                if node.member == "getWriter" and str(node.qualifier or "") in _RESPONSE_OBJECTS:
                    _et = _eff_tainted(node)
                    for sel in (node.selectors or []):
                        if isinstance(sel, jt.MethodInvocation) and sel.member in _XSS_SINK_METHODS:
                            for arg in (sel.arguments or []):
                                if _is_tainted(arg, _et):
                                    outer_ln = _node_line(node)
                                    _add(node, VulnType.XSS, Severity.HIGH, "JAST-XSS-001",
                                         f"response.getWriter().{sel.member}() with user-controlled value — "
                                         "reflected XSS; encode output with ESAPI or escapeHtml",
                                         line_override=outer_ln)
                                    break

                # Pattern 2: out.println(tainted) where out = response.getWriter()
                if node.member in _XSS_SINK_METHODS and str(node.qualifier or "") in writers:
                    _et = _eff_tainted(node)
                    for arg in (node.arguments or []):
                        if _is_tainted(arg, _et):
                            _add(node, VulnType.XSS, Severity.HIGH, "JAST-XSS-001",
                                 f"PrintWriter.{node.member}() with user-controlled value — "
                                 "reflected XSS; encode output with ESAPI or escapeHtml")
                            break
        except Exception:
            pass

        # ── Open Redirect ─────────────────────────────────────────────────────
        # resp.sendRedirect(tainted) / resp.setHeader("Location", tainted)
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                q = str(node.qualifier or "")
                if node.member == "sendRedirect" and q in _RESPONSE_OBJECTS:
                    args = node.arguments or []
                    if args and _is_tainted(args[0], _eff_tainted(node)):
                        _add(node, VulnType.OPEN_REDIRECT, Severity.HIGH, "JAST-REDIRECT-001",
                             "response.sendRedirect() with user-controlled URL — open redirect; "
                             "validate against a whitelist of allowed destinations")
        except Exception:
            pass

        # Open redirect via 3xx status + Location header built from request data (Spring ResponseEntity /
        # HttpHeaders / servlet setStatus+setHeader).
        try:
            _loc_names = {"LOCATION"}
            for _, _fd in tree.filter(jt.FieldDeclaration):
                for _d in _fd.declarators:
                    if isinstance(_d.initializer, jt.Literal) and str(_d.initializer.value).strip('"').lower() == "location":
                        _loc_names.add(_d.name)
            for _, meth in tree.filter(jt.MethodDeclaration):
                if meth.body is None or not _method_has_3xx_status(meth):
                    continue
                _mline = _node_line(meth) or 0
                _pnames = {p.name for p in (meth.parameters or ())}
                _seed = _eff_tainted(_mline) & _pnames
                _mts = _method_local_reflect_set(meth, _seed)
                _fixed = _fixed_origin_locals(meth)
                for _, inv in meth.filter(jt.MethodInvocation):
                    _il = _node_line(inv)
                    if not _il or _il in dead_lines:
                        continue
                    _ts = _mts - (_seed - _eff_tainted(_il))
                    for cand in [inv] + [x for x in (inv.selectors or ()) if isinstance(x, jt.MethodInvocation)]:
                        _args = cand.arguments or []
                        _val = None
                        if cand.member in _LOCATION_SETTERS and len(_args) >= 2 and _is_location_key(_args[0], _loc_names):
                            _val = _args[1]
                        elif cand.member in ("location", "setLocation") and len(_args) == 1:
                            _val = _args[0]
                        elif cand.member == "get" and _args and _is_location_key(_args[0], _loc_names):
                            for sel in [x for x in (cand.selectors or ()) if isinstance(x, jt.MethodInvocation)]:
                                if sel.member == "add" and sel.arguments:
                                    _val = sel.arguments[0]
                        if _val is not None and _location_value_tainted(_val, _ts, _fixed):
                            _add(inv, VulnType.OPEN_REDIRECT, Severity.HIGH, "JAST-REDIRECT-002",
                                 "3xx response whose Location header comes from request data — open redirect; "
                                 "allowlist the destination or map a key to a fixed URL",
                                 line_override=_il)
        except Exception:
            pass

        # ── Round 3: header/CRLF injection, JSONP callback, unsafe JSON/XML deser ──
        # One pass over method invocations / creators, gated on cheap content checks.
        try:
            _lc = content.lower()
            _g_hdr = "setHeader" in content or "addHeader" in content or "Cookie(" in content
            _g_jsonp = "jsonp" in _lc
            _g_fj = ("com.alibaba.fastjson" in content and "fastjson2" not in content
                     and "SafeMode" not in content)
            _g_jk = "DefaultTyping" in content
            _g_xs = "XStream" in content and not any(g in content for g in _XSTREAM_GUARDS)
            _g_cat = '"(' in content
            _r3_safe_vars: set = set()
            if _g_hdr:
                for _, _lvd in tree.filter(jt.VariableDeclarator):
                    if _lvd.initializer is not None and _crlf_neutralised(_lvd.initializer):
                        _r3_safe_vars.add(_lvd.name)

            def _r3_taint(arg, et) -> bool:
                if isinstance(arg, jt.MemberReference) and not arg.qualifier and arg.member in _r3_safe_vars:
                    return False
                if _crlf_neutralised(arg):
                    return False
                return _is_tainted(arg, et)

            _r3_seen: set = set()

            def _r3_add(node, vt, sev, rid, desc, line):
                if (rid, line) in _r3_seen:
                    return
                _r3_seen.add((rid, line))
                _add(node, vt, sev, rid, desc, line_override=line)

            def _r3_invocation(node, line, et):
                m = node.member
                q = str(node.qualifier or "")
                args = node.arguments or []
                if _g_hdr and m in ("setHeader", "addHeader") and len(args) >= 2 and (
                        q in _RESPONSE_OBJECTS or q.lower().endswith("response")):
                    _h0 = args[0].value if isinstance(args[0], jt.Literal) else ""
                    if str(_h0).strip('"').lower().startswith("access-control-"):
                        pass  # reflected CORS origin is reported by the CORS analyzer
                    elif _r3_taint(args[1], et) or _r3_taint(args[0], et):
                        _r3_add(node, VulnType.HEADER_INJECTION, Severity.MEDIUM, "JAST-HEADER-001",
                                f"{q}.{m}() with a request-controlled header name/value — HTTP header "
                                "(CRLF) injection / response splitting (CWE-113); encode the value or "
                                "reject CR/LF", line)
                if _g_jsonp and args:
                    if m == "setJsonpFunction" or _JSONP_METHOD_RE.search(m):
                        if _is_tainted(args[0], et):
                            _r3_add(node, VulnType.XSS, Severity.HIGH, "JAST-JSONP-001",
                                    f"{m}() uses a request-supplied callback as the JSONP function name — "
                                    "script injection (CWE-79); allowlist the callback to [A-Za-z0-9_.]+",
                                    line)
                if _g_fj and m in ("parseObject", "parse", "parseArray") and q in _FASTJSON_QUALIFIERS \
                        and args and _is_tainted(args[0], et):
                    _r3_add(node, VulnType.INSECURE_DESERIALIZATION, Severity.HIGH, "JAST-DESER-003",
                            f"fastjson {q}.{m}() on request data — unsafe JSON deserialization "
                            "(autoType gadgets, CWE-502); upgrade fastjson / enable safeMode or use Jackson",
                            line)
                if _g_jk:
                    if m == "enableDefaultTyping" and q != "SecurityJackson2Modules":
                        _r3_add(node, VulnType.INSECURE_DESERIALIZATION, Severity.HIGH, "JAST-DESER-004",
                                "ObjectMapper.enableDefaultTyping() lets JSON choose the Java class — "
                                "polymorphic deserialization (CWE-502); use a restrictive "
                                "PolymorphicTypeValidator", line)
                    elif m == "activateDefaultTyping" and "LaissezFaireSubTypeValidator" in content:
                        _r3_add(node, VulnType.INSECURE_DESERIALIZATION, Severity.HIGH, "JAST-DESER-004",
                                "activateDefaultTyping() with LaissezFaireSubTypeValidator permits any "
                                "class — polymorphic deserialization (CWE-502); use "
                                "BasicPolymorphicTypeValidator with an allowlist", line)
                if _g_xs and m == "fromXML" and args and _is_tainted(args[0], et):
                    _r3_add(node, VulnType.INSECURE_DESERIALIZATION, Severity.HIGH, "JAST-DESER-006",
                            "XStream.fromXML() on request data without a security framework "
                            "(allowTypes/permissions) — unsafe deserialization (CWE-502)", line)

            if _g_hdr or _g_jsonp or _g_fj or _g_jk or _g_xs:
                for _, node in tree.filter(jt.MethodInvocation):
                    _ln = _node_line(node)
                    if _ln and _ln in dead_lines:
                        continue
                    if _ln:
                        _r3_invocation(node, _ln, _eff_tainted(_ln))
                for _r3p, node in tree.filter(jt.ClassCreator):
                    _cl = _creator_line(_r3p, node)
                    if not _cl or _cl in dead_lines:
                        continue
                    _ct = _type_name(node.type)
                    _cargs = node.arguments or []
                    _et = _eff_tainted(_cl)
                    if _g_hdr and _ct == "Cookie" and len(_cargs) >= 2 and (
                            _r3_taint(_cargs[1], _et) or _r3_taint(_cargs[0], _et)):
                        _r3_add(node, VulnType.HEADER_INJECTION, Severity.MEDIUM, "JAST-HEADER-001",
                                "new Cookie() with a request-controlled name/value — header (CRLF) "
                                "injection in Set-Cookie (CWE-113); encode the value", _cl)
                    if _g_jsonp and _ct == "JSONPObject" and _cargs and _is_tainted(_cargs[0], _et):
                        _r3_add(node, VulnType.XSS, Severity.HIGH, "JAST-JSONP-001",
                                "new JSONPObject(callback) with a request-supplied function name — "
                                "script injection (CWE-79); allowlist the callback", _cl)
                    # `new XStream().fromXML(tainted)` selector form
                    if _g_xs and _ct == "XStream":
                        for _sel in (node.selectors or []):
                            if isinstance(_sel, jt.MethodInvocation) and _sel.member == "fromXML":
                                _sa = _sel.arguments or []
                                if _sa and _is_tainted(_sa[0], _et):
                                    _r3_add(node, VulnType.INSECURE_DESERIALIZATION, Severity.HIGH,
                                            "JAST-DESER-006",
                                            "XStream.fromXML() on request data without a security "
                                            "framework — unsafe deserialization (CWE-502)", _cl)
            # callback + "(" + json + ")" : tainted value in function-name position
            if _g_cat and ("callback" in _lc or "cb" in _lc or "func" in _lc or "fn" in _lc):
                for _bp, node in tree.filter(jt.BinaryOperation):
                    if node.operator != "+":
                        continue
                    _ln = _creator_line(_bp, node)
                    if not _ln or _ln in dead_lines:
                        continue
                    _ops = _flatten_plus(node)
                    if len(_ops) < 3 or not isinstance(_ops[1], jt.Literal):
                        continue
                    _lit = str(_ops[1].value).strip('"')
                    _o0 = _ops[0]
                    _o0n = ""
                    if isinstance(_o0, jt.MemberReference):
                        _o0n = _o0.member
                    elif isinstance(_o0, jt.MethodInvocation):
                        _o0a = (_o0.arguments or [None])[0]
                        _o0n = str(_o0a.value) if isinstance(_o0a, jt.Literal) else ""
                    if _lit.startswith("(") and _JSONP_NAME_RE.search(_o0n) \
                            and _is_tainted(_o0, _eff_tainted(_ln)):
                        _r3_add(node, VulnType.XSS, Severity.HIGH, "JAST-JSONP-001",
                                "request value concatenated as a JavaScript function name "
                                "(callback + \"(\" ...) — JSONP script injection (CWE-79); "
                                "allowlist the callback to [A-Za-z0-9_.]+", _ln)
            if _g_jsonp and "AbstractJsonpResponseBodyAdvice" in content:
                _mm = re.search(r'extends\s+AbstractJsonpResponseBodyAdvice', content)
                if _mm:
                    _al = content.count("\n", 0, _mm.start()) + 1
                    findings.append(Finding(
                        vuln_type=VulnType.XSS, severity=Severity.MEDIUM, file_path=file_path,
                        line_number=_al, line_content=lines[_al - 1].strip() if 0 < _al <= len(lines) else "",
                        description="AbstractJsonpResponseBodyAdvice enables JSONP for every @ResponseBody "
                                    "endpoint (removed in Spring 6; CWE-79/CWE-346) — verify the callback "
                                    "parameters are needed and responses carry no sensitive data",
                        rule_id="JAST-JSONP-002", repo_url=repo_url,
                        snippet=self._extract_snippet(lines, _al)))
            # Spring Security session mixins use Id.CLASS on server-side data behind an allowlist
            if "JsonTypeInfo" in content and not re.search(r'Mix[Ii]n|SecurityJackson2Modules', content):
                for _mm in _JSON_TYPE_INFO_RE.finditer(content):
                    _al = content.count("\n", 0, _mm.start()) + 1
                    if _al in dead_lines:
                        continue
                    _r3_add(None, VulnType.INSECURE_DESERIALIZATION, Severity.MEDIUM, "JAST-DESER-005",
                            "@JsonTypeInfo(use = Id.CLASS) lets the JSON payload name the Java class — "
                            "polymorphic deserialization (CWE-502); use Id.NAME with @JsonSubTypes", _al)
        except Exception:
            pass

        # ── Log injection ──────────────────────────────────────────────────────
        # Covers SLF4J (logger.info/warn/error/debug), java.util.logging (log.info),
        # Log4j, and common logger variable names.
        _LOG_SINK_METHODS = frozenset({"info", "warn", "warning", "error", "debug",
                                       "trace", "fatal", "log", "severe", "fine"})
        _LOG_QUALIFIER_HINTS = frozenset({"log", "logger", "LOG", "LOGGER",
                                          "logging", "log4j"})
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                if node.member not in _LOG_SINK_METHODS:
                    continue
                q = str(node.qualifier or "")
                if not (q in _LOG_QUALIFIER_HINTS or q.lower().endswith("log")
                        or q.lower().endswith("logger")):
                    continue
                for arg in (node.arguments or []):
                    if _is_tainted(arg, _eff_tainted(node)):
                        _add(node, VulnType.LOG_INJECTION, Severity.MEDIUM, "JAST-LOG-001",
                             f"{q}.{node.member}() logs user-controlled data — log forging "
                             "via newline injection; strip \\n/\\r or use structured logging")
                        break
        except Exception:
            pass

        # ── Trust Boundary Violation (CWE-501) ────────────────────────────────
        # session.setAttribute(key, tainted) — untrusted request data stored in session.
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                if node.member not in _SESSION_SET_METHODS:
                    continue
                q = str(node.qualifier or "")
                # qualifier=="" means chained call: request.getSession().setAttribute(...)
                if not (not q
                        or q in _SESSION_QUALIFIERS
                        or "session" in q.lower()):
                    continue
                args = node.arguments or []
                # Use tainted_raw: HTML encoding doesn't fix session-storage violations.
                key_tainted = len(args) >= 1 and (
                    _is_tainted(args[0], _eff_tainted(node)) or _is_tainted_raw(args[0], tainted_raw, _const_ints))
                val_tainted = len(args) >= 2 and (
                    _is_tainted(args[1], _eff_tainted(node)) or _is_tainted_raw(args[1], tainted_raw, _const_ints))
                if key_tainted or val_tainted:
                    which = "key" if key_tainted else "value"
                    _add(node, VulnType.TRUST_BOUNDARY_VIOLATION, Severity.MEDIUM, "JAST-TBV-001",
                         f"session.{node.member}() with user-controlled {which} — "
                         "storing untrusted request data in session (CWE-501); validate before storing")
        except Exception:
            pass

        # ── Command injection ──────────────────────────────────────────────────
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                if node.member == "exec":
                    for arg in (node.arguments or []):
                        if _is_tainted(arg, _eff_tainted(node)):
                            _add(node, VulnType.COMMAND_INJECTION,
                                 Severity.MEDIUM if _is_argument_injection_only(node.arguments) else Severity.CRITICAL,
                                 "JAST-CMD-001",
                                 "Runtime.exec() with user-controlled argument — "
                                 "command injection; use allowlisted fixed commands")
                            break
            for _pb_path, node in tree.filter(jt.ClassCreator):
                if _type_name(node.type) == "ProcessBuilder":
                    _pb_line = _creator_line(_pb_path, node)
                    if _pb_line in dead_lines:
                        continue
                    for arg in (node.arguments or []):
                        _arg_name = arg.member if isinstance(arg, jt.MemberReference) else ""
                        if (_is_tainted(arg, _eff_tainted(_pb_line))
                                or (_arg_name and _arg_name in list_tainted_vars)):
                            _add(node, VulnType.COMMAND_INJECTION,
                                 Severity.MEDIUM if _is_argument_injection_only(node.arguments) else Severity.CRITICAL,
                                 "JAST-CMD-002",
                                 "new ProcessBuilder() with user-controlled argument — "
                                 "command injection; validate and allowlist commands",
                                 line_override=_pb_line)
                            break
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member == "command":
                    for arg in (node.arguments or []):
                        _arg_name = arg.member if isinstance(arg, jt.MemberReference) else ""
                        if (_is_tainted(arg, _eff_tainted(node))
                                or (_arg_name and _arg_name in list_tainted_vars)):
                            _add(node, VulnType.COMMAND_INJECTION, Severity.CRITICAL, "JAST-CMD-003",
                                 "ProcessBuilder.command() with user-controlled argument — "
                                 "command injection; validate and allowlist commands")
                            break
        except Exception:
            pass

        # ── Path traversal ────────────────────────────────────────────────────
        try:
            for _cc_path, node in tree.filter(jt.ClassCreator):
                # javalang ClassCreator nodes often have position=None; fall back to
                # the nearest ancestor that carries a line number.
                _cc_line = _node_line(node)
                if not _cc_line:
                    for _anc in reversed(_cc_path):
                        _cc_line = _node_line(_anc)
                        if _cc_line:
                            break
                if _cc_line in dead_lines:
                    continue
                class_name = _type_name(node.type)
                if class_name in _FILE_CLASSES and not _is_basename_chain(node):
                    _et_cc = _eff_tainted(_cc_line)
                    for arg in (node.arguments or []):
                        if _is_tainted(arg, _et_cc):
                            _add(node, VulnType.PATH_TRAVERSAL, Severity.HIGH, "JAST-PATH-001",
                                 f"new {class_name}() with user-controlled path — "
                                 "path traversal; canonicalize and validate within allowed root",
                                 line_override=_cc_line)
                            break
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                _pq = str(node.qualifier or "")
                if (node.member in ("get", "of")
                        and (_pq in ("Paths", "Path")
                             or _pq.endswith(".Paths") or _pq.endswith(".Path"))):
                    for arg in (node.arguments or []):
                        if _is_tainted(arg, _eff_tainted(node)):
                            _add(node, VulnType.PATH_TRAVERSAL, Severity.HIGH, "JAST-PATH-002",
                                 f"Paths.{node.member}() with user-controlled path — "
                                 "path traversal; validate path does not escape allowed directory")
                            break
        except Exception:
            pass

        # ── JNI / native method boundary (FFI, CWE-111) ─────────────────────
        # Collect native method declarations in this file, then flag calls where
        # tainted data crosses the Java→C/C++ boundary.
        try:
            _native_methods: set[str] = set()
            for _, method in tree.filter(jt.MethodDeclaration):
                mods = [getattr(m, "name", str(m)) for m in (method.modifiers or [])]
                if "native" in mods:
                    _native_methods.add(method.name)

            if _native_methods:
                for _, node in tree.filter(jt.MethodInvocation):
                    if node.member not in _native_methods:
                        continue
                    if _node_line(node) in dead_lines:
                        continue
                    _et = _eff_tainted(node)
                    if any(_is_tainted(a, _et) for a in (node.arguments or [])):
                        _add(node, VulnType.TRUST_BOUNDARY_VIOLATION, Severity.HIGH,
                             "JAST-JNI-001",
                             f"{node.member}() is a native (JNI) method called with "
                             "user-controlled data — validate all arguments before "
                             "crossing the Java/C++ boundary (CWE-111)")
        except Exception:
            pass

        # ── Android AOSP: Intent injection / redirection ─────────────────────
        # Flag when a tainted value flows into Intent mutation or directly into
        # a launch method (startActivity, sendBroadcast, etc.).
        #
        # Patterns detected:
        #   intent.setAction(tainted)       → JAST-ANDROID-001 (HIGH)
        #   intent.setClassName(pkg, tainted) → JAST-ANDROID-001
        #   new Intent(tainted)             → JAST-ANDROID-001
        #   startActivity(tainted_intent)   → when intent itself is tracked as tainted
        # Build per-method permission guard map so severity reflects the enclosing
        # method's actual guard status rather than file-level presence.
        # _method_guard_starts: sorted list of (method_start_line, has_guard)
        _method_guard_starts: list[tuple[int, bool]] = []
        try:
            for _, _mgm in tree.filter(jt.MethodDeclaration):
                _mgm_pos = getattr(_mgm, "position", None)
                _mgm_start = _mgm_pos.line if _mgm_pos else 0
                _mgm_guard = False
                try:
                    for _, _mgmi in _mgm.filter(jt.MethodInvocation):
                        if _mgmi.member in _ANDROID_PERMISSION_GUARDS:
                            _mgm_guard = True
                            break
                except Exception:
                    pass
                _method_guard_starts.append((_mgm_start, _mgm_guard))
            _method_guard_starts.sort()
        except Exception:
            pass

        def _enclosing_has_guard(node_line: int) -> bool:
            """True if the method containing node_line has a permission guard call."""
            if not _method_guard_starts or not node_line:
                return False
            idx = 0
            for i, (ml, _) in enumerate(_method_guard_starts):
                if ml <= node_line:
                    idx = i
                else:
                    break
            return _method_guard_starts[idx][1]

        try:
            # Track Intent variables that have been tainted via mutation methods
            _tainted_intents: set[str] = set()

            # Intent mutation: intent.setData(tainted), intent.setAction(tainted), etc.
            # `setData` / `setPackage` are ordinary setter names; without an android.* import the
            # receiver cannot be an Intent (a DTO's `list.setData(rows)` is not Intent injection).
            _uses_android = re.search(r"\bandroidx?\.", content) is not None
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                if node.member not in _INTENT_MUTATORS or not _uses_android:
                    continue
                _et = _eff_tainted(node)
                if any(_is_tainted(a, _et) for a in (node.arguments or [])):
                    _android_sev = Severity.MEDIUM if _enclosing_has_guard(_node_line(node)) else Severity.HIGH
                    _add(node, VulnType.INTENT_INJECTION, _android_sev,
                         "JAST-ANDROID-001",
                         f"intent.{node.member}() with user-controlled data — "
                         "Intent injection; validate and allowlist component/URI before launch")
                    q = str(node.qualifier or "")
                    if q:
                        _tainted_intents.add(q)

            # Intent constructor: new Intent(tainted_uri_or_action)
            for _icc_path, node in tree.filter(jt.ClassCreator):
                if _type_name(node.type) != "Intent":
                    continue
                _icc_line = _node_line(node)
                if not _icc_line:
                    for _anc in reversed(_icc_path):
                        _icc_line = _node_line(_anc)
                        if _icc_line:
                            break
                if _icc_line in dead_lines:
                    continue
                _et = _eff_tainted(_icc_line)
                if any(_is_tainted(a, _et) for a in (node.arguments or [])):
                    _add(node, VulnType.INTENT_INJECTION,
                         Severity.MEDIUM if _enclosing_has_guard(_icc_line) else Severity.HIGH,
                         "JAST-ANDROID-001",
                         "new Intent() with user-controlled argument — "
                         "Intent injection; validate action/URI/component before launch",
                         line_override=_icc_line)

            # Launch with tainted Intent variable
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member not in _ANDROID_LAUNCH_METHODS:
                    continue
                _ln_launch = _node_line(node)
                if _ln_launch in dead_lines:
                    continue
                _et = _eff_tainted(node)
                _launch_sev = Severity.MEDIUM if _enclosing_has_guard(_ln_launch) else Severity.HIGH
                for arg in (node.arguments or []):
                    arg_name = arg.member if isinstance(arg, jt.MemberReference) else ""
                    if arg_name and arg_name in _tainted_intents:
                        _add(node, VulnType.INTENT_INJECTION, _launch_sev,
                             "JAST-ANDROID-001",
                             f"{node.member}() with user-controlled Intent — "
                             "Intent injection/redirection; validate component before launch")
                        break
                    if _is_tainted(arg, _et):
                        _add(node, VulnType.PATH_TRAVERSAL, _launch_sev,
                             "JAST-ANDROID-002",
                             f"{node.member}() with user-controlled argument — "
                             "validate data before launching component")
                        break
        except Exception:
            pass

        # ── Android AOSP: path traversal via external storage ─────────────────
        # getExternalStorageDirectory() returns a path attackers can influence.
        # Taint already flows through _is_android_source; existing JAST-PATH-001
        # handles the File() sink.  Add openFileOutput / openFile sinks here.
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member not in ("openFileOutput", "openFile", "openInputStream",
                                       "openOutputStream"):
                    continue
                if _node_line(node) in dead_lines:
                    continue
                args = node.arguments or []
                if args and _is_tainted(args[0], _eff_tainted(node)):
                    _add(node, VulnType.PATH_TRAVERSAL, Severity.HIGH,
                         "JAST-ANDROID-003",
                         f"{node.member}() with user-controlled path — "
                         "path traversal; canonicalize and validate within app sandbox")
        except Exception:
            pass

        # ── Android AOSP: confused-deputy / missing permission check ──────────
        # Detect Binder entry methods that invoke privileged system APIs without
        # first calling an enforceCallingPermission-family guard (CWE-862).
        _BINDER_ENTRY_SET = frozenset({"onTransact", "handleMessage", "onReceive", "onBind"})
        try:
            for _, _authz_method in tree.filter(jt.MethodDeclaration):
                if _authz_method.name not in _BINDER_ENTRY_SET:
                    continue
                # Check if this specific method has a permission guard
                _am_has_guard = False
                try:
                    for _, _ami in _authz_method.filter(jt.MethodInvocation):
                        if _ami.member in _ANDROID_PERMISSION_GUARDS:
                            _am_has_guard = True
                            break
                except Exception:
                    pass
                if _am_has_guard:
                    continue
                # Fire for each privileged sink call in this unguarded Binder entry
                try:
                    for _, _asink in _authz_method.filter(jt.MethodInvocation):
                        if _asink.member not in _ANDROID_PRIVILEGED_SINKS:
                            continue
                        _as_line = _node_line(_asink)
                        if _as_line and _as_line in dead_lines:
                            continue
                        _add(_asink, VulnType.MISSING_AUTHORIZATION, Severity.HIGH,
                             "JAST-ANDROID-AUTHZ-001",
                             f"Binder entry '{_authz_method.name}()' calls privileged "
                             f"'{_asink.member}()' without enforcing caller permission — "
                             "possible confused-deputy or privilege escalation (CWE-862)")
                except Exception:
                    pass
        except Exception:
            pass

        # ── Android AOSP: Settings mutation with tainted value ────────────────
        # Settings.Secure/System/Global.putString(resolver, key, tainted_value) allows
        # an attacker to overwrite system settings when the key or value is user-controlled.
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member not in _SETTINGS_PUT_METHODS:
                    continue
                _sq = str(node.qualifier or "")
                if _sq not in _SETTINGS_QUALIFIERS:
                    continue
                _sl = _node_line(node)
                if _sl in dead_lines:
                    continue
                _et = _eff_tainted(node)
                args = node.arguments or []
                # putString(ContentResolver, key, value) — value is arg[2], key is arg[1]
                if any(_is_tainted(a, _et) for a in args):
                    _add(node, VulnType.MISSING_AUTHORIZATION, Severity.HIGH,
                         "JAST-ANDROID-AUTHZ-002",
                         f"{_sq}.{node.member}() with user-controlled key or value — "
                         "Settings injection; validate key against allowlist and sanitize value")
        except Exception:
            pass

        # ── Android AOSP: ContentResolver URI sinks ──────────────────────────
        # openInputStream/openOutputStream/openFile: qualifier is typically a
        # ContentResolver or context.  openInputStream(taintedUri) → path traversal.
        # query/insert/update/delete with tainted URI: arbitrary provider access.
        _CR_FILE_OPS = frozenset({
            "openInputStream", "openOutputStream", "openFile",
            "openAssetFile", "openTypedAssetFile", "openRawResource",
        })
        _CR_DATA_OPS = frozenset({"insert", "update", "delete"})
        # query() is too generic — only fire when qualifier hints at ContentResolver
        _CR_RESOLVER_HINTS = frozenset({
            "resolver", "cr", "contentResolver", "mContentResolver",
            "getContentResolver()", "provider",
        })
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                _cr_line = _node_line(node)
                if _cr_line in dead_lines:
                    continue
                _et_cr = _eff_tainted(node)
                args_cr = node.arguments or []
                mname_cr = node.member
                # openInputStream/openFile/etc. — fairly ContentResolver-specific
                if mname_cr in _CR_FILE_OPS:
                    if args_cr and _is_tainted(args_cr[0], _et_cr):
                        _add(node, VulnType.PATH_TRAVERSAL, Severity.HIGH,
                             "JAST-URI-001",
                             f"ContentResolver.{mname_cr}() with user-controlled URI — "
                             "path traversal via arbitrary content provider access; "
                             "validate and restrict the URI scheme/authority")
                # insert/update/delete with tainted URI
                elif mname_cr in _CR_DATA_OPS:
                    q_cr = str(node.qualifier or "").lower()
                    if any(hint in q_cr for hint in _CR_RESOLVER_HINTS):
                        if args_cr and _is_tainted(args_cr[0], _et_cr):
                            _add(node, VulnType.PATH_TRAVERSAL, Severity.HIGH,
                                 "JAST-URI-001",
                                 f"ContentResolver.{mname_cr}() with user-controlled URI — "
                                 "arbitrary content provider write; validate URI authority "
                                 "against an allowlist of trusted providers")
                # query(taintedUri, ...) — only when qualifier hints at resolver
                elif mname_cr == "query":
                    q_cr = str(node.qualifier or "").lower()
                    if any(hint in q_cr for hint in _CR_RESOLVER_HINTS):
                        if args_cr and _is_tainted(args_cr[0], _et_cr):
                            _add(node, VulnType.PATH_TRAVERSAL, Severity.HIGH,
                                 "JAST-URI-001",
                                 "ContentResolver.query() with user-controlled URI — "
                                 "arbitrary content provider read; validate URI authority")
        except Exception:
            pass

        # ── Cross-file interprocedural sink detection ─────────────────────────
        # Pattern A: (new Foo()).sink(data) — ClassCreator with selector.
        # Pattern B: Foo foo = new Foo(); foo.sink(data) — variable-qualified MI.
        # Both patterns use sink_registry keyed by (class_name, method_name).
        _cf_sr = _get_java_cf_ctx()
        if _cf_sr and _cf_sr.sink_registry:
            # Build (var_name, method_idx) → class_name for pattern B.
            # Method index is the same as _eff_tainted uses, giving per-method scope.
            _var_type_mid: dict = {}
            try:
                for _, _vtm_lvd in tree.filter(jt.LocalVariableDeclaration):
                    _vtm_ln = getattr(getattr(_vtm_lvd, "position", None), "line", -1)
                    if _vtm_ln < 0 or _vtm_ln in dead_lines:
                        continue
                    _vtm_midx = -1
                    for _vi, _vs in enumerate(_mstarts_mlc):
                        if _vtm_ln >= _vs:
                            _vtm_midx = _vi
                        else:
                            break
                    if _vtm_midx < 0:
                        continue
                    for _vtm_decl in _vtm_lvd.declarators:
                        _vtm_init = _vtm_decl.initializer
                        if isinstance(_vtm_init, jt.ClassCreator):
                            _var_type_mid[(_vtm_decl.name, _vtm_midx)] = _type_name(_vtm_init.type)
            except Exception:
                pass

            # Pattern A
            try:
                for _cfi_path, _cfi_node in tree.filter(jt.ClassCreator):
                    for _cfi_sel in (_cfi_node.selectors or []):
                        if not isinstance(_cfi_sel, jt.MethodInvocation):
                            continue
                        _callee_sinks = _cf_sr.sink_registry.get(
                            (_type_name(_cfi_node.type), _cfi_sel.member)
                        )
                        if not _callee_sinks:
                            continue
                        # ClassCreator nodes often have no position; walk ancestors.
                        _cfi_line = _node_line(_cfi_node)
                        if not _cfi_line:
                            for _cfi_anc in reversed(_cfi_path):
                                _cfi_line = _node_line(_cfi_anc)
                                if _cfi_line:
                                    break
                        if _cfi_line in dead_lines:
                            continue
                        _et_cfi = _eff_tainted(_cfi_line)
                        _cfi_args = _cfi_sel.arguments or []
                        for _cfi_pidx, (_cfi_rid, _cfi_vt, _cfi_sv, _cfi_desc) in _callee_sinks.items():
                            if _cfi_pidx < len(_cfi_args) and _is_tainted(_cfi_args[_cfi_pidx], _et_cfi):
                                _add(_cfi_node, _cfi_vt, _cfi_sv, _cfi_rid, _cfi_desc,
                                     line_override=_cfi_line)
                                break
            except Exception:
                pass

            # Pattern B: obj.method(data) where obj was declared as new Foo().
            if _var_type_mid:
                _sr_mn_b = _cf_sr.sink_registry_by_method  # pre-built name-only index
                try:
                    for _mi2_path, _mi2_node in tree.filter(jt.MethodInvocation):
                        if _mi2_node.member not in _sr_mn_b:  # O(1) dict lookup
                            continue
                        _q2 = str(_mi2_node.qualifier or "")
                        if not _q2 or _q2[0].isupper():
                            continue  # skip class-qualified; handled by Pattern A / Phase 1
                        _mi2_line = _node_line(_mi2_node)
                        if not _mi2_line:
                            for _mi2_anc in reversed(_mi2_path):
                                _mi2_line = _node_line(_mi2_anc)
                                if _mi2_line:
                                    break
                        if not _mi2_line or _mi2_line in dead_lines:
                            continue
                        _mi2_midx = -1
                        for _i2, _s2 in enumerate(_mstarts_mlc):
                            if _mi2_line >= _s2:
                                _mi2_midx = _i2
                            else:
                                break
                        _cls2 = _var_type_mid.get((_q2, _mi2_midx))
                        if not _cls2:
                            continue
                        _callee_sinks2 = _cf_sr.sink_registry.get((_cls2, _mi2_node.member))
                        if not _callee_sinks2:
                            continue
                        _et_mi2 = _eff_tainted(_mi2_line)
                        _mi2_args = _mi2_node.arguments or []
                        for _mi2_pidx, (_mi2_rid, _mi2_vt, _mi2_sv, _mi2_desc) in _callee_sinks2.items():
                            if _mi2_pidx < len(_mi2_args) and _is_tainted(_mi2_args[_mi2_pidx], _et_mi2):
                                _add(_mi2_node, _mi2_vt, _mi2_sv, _mi2_rid, _mi2_desc,
                                     line_override=_mi2_line)
                                break
                except Exception:
                    pass

        # Pattern D: static field consumer sinks (v68a pattern).
        # (new ClassB()).badSink() where badSink reads tainted ClassA.field → sink.
        # Emit finding here in ClassA's caller (68a) when field is tainted at call site.
        if _cf_sr and getattr(_cf_sr, 'static_consumer_sinks', None):
            try:
                for _scd_path, _scd_node in tree.filter(jt.ClassCreator):
                    for _scd_sel in (_scd_node.selectors or []):
                        if not isinstance(_scd_sel, jt.MethodInvocation):
                            continue
                        _scd_key = (_type_name(_scd_node.type), _scd_sel.member)
                        _scd_entries = _cf_sr.static_consumer_sinks.get(_scd_key)
                        if not _scd_entries:
                            continue
                        _scd_line = _node_line(_scd_node)
                        if not _scd_line:
                            for _scd_anc in reversed(_scd_path):
                                _scd_line = _node_line(_scd_anc)
                                if _scd_line:
                                    break
                        if not _scd_line or _scd_line in dead_lines:
                            continue
                        _et_scd = _eff_tainted(_scd_line)
                        for (_scd_ca, _scd_fn, _scd_rid, _scd_vt, _scd_sv, _scd_desc) \
                                in _scd_entries:
                            if _scd_fn in _et_scd:
                                _add(_scd_node, _scd_vt, _scd_sv, _scd_rid, _scd_desc,
                                     line_override=_scd_line)
                                break
            except Exception:
                pass

        # Pattern C: callee-side detection — emit findings IN the sink method when
        # it is known (from Phase 3 analysis) to be called with tainted data.
        # This covers _51b, _52b-e, _53b-d, _54b-e, _66b, _67a, _67b, _68a, _68b,
        # _71b, _72b, _73b, _74a, _74b cross-class patterns without adding FPs.
        if _cf_sr and _cf_sr.callee_taint_sink:
            try:
                for _, _pc_cls in tree.filter(jt.ClassDeclaration):
                    _pc_cname = _pc_cls.name
                    for _pc_m in (_pc_cls.methods or []):
                        _pc_key = (_pc_cname, _pc_m.name)
                        if _pc_key not in _cf_sr.callee_taint_sink:
                            continue
                        _pc_sr = _cf_sr.sink_registry.get(_pc_key, {})
                        if not _pc_sr:
                            continue
                        # Seed registered params as tainted
                        _pc_params = _pc_m.parameters or []
                        _pc_tl: set = set()
                        for _pi, _pp in enumerate(_pc_params):
                            _ppn = getattr(_pp, "name", "")
                            if _ppn and _pi in _pc_sr:
                                _pc_tl.add(_ppn)
                        if not _pc_tl:
                            continue
                        # Propagate taint (3 iters) with field-insensitive obj.field.
                        # Also handle SE Assignments (var declared null then assigned later).
                        for _ in range(3):
                            try:
                                for _, _pc_lvd in _pc_m.filter(jt.LocalVariableDeclaration):
                                    for _pc_d in _pc_lvd.declarators:
                                        if _pc_d.name not in _pc_tl and _pc_d.initializer:
                                            _pc_init = _pc_d.initializer
                                            if _is_tainted(_pc_init, _pc_tl):
                                                _pc_tl.add(_pc_d.name)
                                            elif (isinstance(_pc_init, jt.MemberReference)
                                                    and str(_pc_init.qualifier or "") in _pc_tl
                                                    and "." not in str(_pc_init.qualifier or "")):
                                                _pc_tl.add(_pc_d.name)
                            except Exception:
                                pass
                            try:
                                for _, _pc_se in _pc_m.filter(jt.StatementExpression):
                                    _pc_asgn = getattr(_pc_se, "expression", None)
                                    if not isinstance(_pc_asgn, jt.Assignment):
                                        continue
                                    _pc_lhs = _pc_asgn.expressionl
                                    if (not isinstance(_pc_lhs, jt.MemberReference)
                                            or str(_pc_lhs.qualifier or "")):
                                        continue
                                    _pc_vn = _pc_lhs.member
                                    if _pc_vn not in _pc_tl and _is_tainted(_pc_asgn.value, _pc_tl):
                                        _pc_tl.add(_pc_vn)
                            except Exception:
                                pass
                        # XSS sinks
                        try:
                            _pc_pw: set = set()
                            for _, _pc_plvd in _pc_m.filter(jt.LocalVariableDeclaration):
                                for _pc_pd in _pc_plvd.declarators:
                                    _pc_pi = _pc_pd.initializer
                                    if (isinstance(_pc_pi, jt.MethodInvocation)
                                            and _pc_pi.member == "getWriter"
                                            and str(_pc_pi.qualifier or "") in _RESPONSE_OBJECTS):
                                        _pc_pw.add(_pc_pd.name)
                            for _pc_xp, _pc_xmi in _pc_m.filter(jt.MethodInvocation):
                                _pc_xhit = False
                                if (_pc_xmi.member == "getWriter"
                                        and str(_pc_xmi.qualifier or "") in _RESPONSE_OBJECTS):
                                    for _pc_xs in (_pc_xmi.selectors or []):
                                        if (isinstance(_pc_xs, jt.MethodInvocation)
                                                and _pc_xs.member in _XSS_SINK_METHODS
                                                and any(_is_tainted(a, _pc_tl)
                                                        for a in (_pc_xs.arguments or []))):
                                            _pc_xhit = True
                                            break
                                if (not _pc_xhit
                                        and _pc_xmi.member in _XSS_SINK_METHODS
                                        and str(_pc_xmi.qualifier or "") in _pc_pw
                                        and any(_is_tainted(a, _pc_tl)
                                                for a in (_pc_xmi.arguments or []))):
                                    _pc_xhit = True
                                if _pc_xhit:
                                    _pc_xl = _node_line(_pc_xmi)
                                    if not _pc_xl:
                                        for _pc_xa in reversed(_pc_xp):
                                            _pc_xl = _node_line(_pc_xa)
                                            if _pc_xl:
                                                break
                                    _add(None, VulnType.XSS, Severity.HIGH, "JAST-XSS-001",
                                         f"callee: tainted arg in {_pc_m.name}() reaches HTTP response"
                                         " — reflected XSS; encode output with ESAPI or escapeHtml",
                                         line_override=_pc_xl or 0)
                                    break
                        except Exception:
                            pass
                        # Path sinks
                        try:
                            for _pc_ppath, _pc_pcc in _pc_m.filter(jt.ClassCreator):
                                if _type_name(_pc_pcc.type) not in _FILE_CLASSES:
                                    continue
                                if any(_is_tainted(a, _pc_tl) for a in (_pc_pcc.arguments or [])):
                                    _pc_pl = _node_line(_pc_pcc)
                                    if not _pc_pl:
                                        for _pc_pa in reversed(_pc_ppath):
                                            _pc_pl = _node_line(_pc_pa)
                                            if _pc_pl:
                                                break
                                    _add(None, VulnType.PATH_TRAVERSAL, Severity.HIGH,
                                         "JAST-PATH-001",
                                         f"callee: tainted arg in {_pc_m.name}() opens a file"
                                         " — path traversal; validate and normalize path",
                                         line_override=_pc_pl or 0)
                                    break
                        except Exception:
                            pass
                        # Intermediate cross-file sink calls (_52b calling _52c etc.)
                        try:
                            for _pc_ip, _pc_icc in _pc_m.filter(jt.ClassCreator):
                                _pc_icls = _type_name(_pc_icc.type)
                                for _pc_isel in (_pc_icc.selectors or []):
                                    if not isinstance(_pc_isel, jt.MethodInvocation):
                                        continue
                                    _pc_ikey = (_pc_icls, _pc_isel.member)
                                    _pc_ics = _cf_sr.sink_registry.get(_pc_ikey)
                                    if not _pc_ics:
                                        continue
                                    _pc_iargs = _pc_isel.arguments or []
                                    for _pc_ipipdx, (_pc_irid, _pc_ivt, _pc_isv, _pc_idesc) \
                                            in _pc_ics.items():
                                        if (_pc_ipipdx < len(_pc_iargs)
                                                and _is_tainted(_pc_iargs[_pc_ipipdx], _pc_tl)):
                                            _pc_il = _node_line(_pc_isel)
                                            if not _pc_il:
                                                for _pc_ia in reversed(_pc_ip):
                                                    _pc_il = _node_line(_pc_ia)
                                                    if _pc_il:
                                                        break
                                            _add(None, _pc_ivt, _pc_isv, _pc_irid, _pc_idesc,
                                                 line_override=_pc_il or 0)
                                            break
                        except Exception:
                            pass
                        # Direct JDBC sink calls (e.g. 53d.badSink → sqlStatement.addBatch)
                        try:
                            for _pc_jp, _pc_jmi in _pc_m.filter(jt.MethodInvocation):
                                if _pc_jmi.member not in _JDBC_EXEC_METHODS:
                                    continue
                                _pc_jargs = _pc_jmi.arguments or []
                                _pc_jq = str(_pc_jmi.qualifier or "")
                                _pc_jhit = (any(_is_tainted(a, _pc_tl) for a in _pc_jargs)
                                            or _pc_jq in _pc_tl)
                                if _pc_jhit:
                                    _pc_jl = _node_line(_pc_jmi)
                                    if not _pc_jl:
                                        for _pc_ja in reversed(_pc_jp):
                                            _pc_jl = _node_line(_pc_ja)
                                            if _pc_jl:
                                                break
                                    _add(None, VulnType.SQL_INJECTION, Severity.HIGH,
                                         "JAST-SQL-001",
                                         f"callee: tainted arg in {_pc_m.name}() reaches"
                                         " SQL execution — SQL injection; use PreparedStatement",
                                         line_override=_pc_jl or 0)
                                    break
                                # Safe PreparedStatement path: emit suppression sentinel
                                _pc_jps_q = str(_pc_jmi.qualifier or "")
                                if (_pc_jmi.member in ("setString", "setInt", "setLong",
                                                        "setObject", "setDate")
                                        and not any(_is_tainted(a, _pc_tl) for a in _pc_jargs)):
                                    pass  # genuine safe use — no sentinel needed
                        except Exception:
                            pass
            except Exception:
                pass

        # ── Weak cryptography — new Random() or Math.random() ────────────────
        # HIGH only when the value looks security relevant (token / password / key / session ...
        # in the variable, the method or the lines that use the variable); LOW elsewhere
        # (file names, delays, shuffles, lesson ids).
        def _rand_severity(ln: int):
            src = lines[ln - 1] if 0 < ln <= len(lines) else ""
            _vm = re.search(r"(\w+)\s*=\s*(?:new\s+(?:java\.util\.)?Random|(?:java\.lang\.)?Math\.random)", src)
            ctx = [src]
            _em = _enclosing_method(ln)
            if _em is not None:
                ctx.append(_em[2].name)
            if _vm:
                _vre = re.compile(r"\b" + re.escape(_vm.group(1)) + r"\b")
                _lo, _hi = (_em[0], _em[1]) if _em is not None else (1, len(lines))
                for _ui in range(_lo, _hi + 1):
                    if _vre.search(lines[_ui - 1]):
                        ctx.append(lines[_ui - 1])
                        _um = _enclosing_method(_ui)
                        if _um is not None:
                            ctx.append(_um[2].name)
            ctx.append(Path(file_path).stem)  # class / file name (PasswordResetService ...)
            return Severity.HIGH if _RAND_SENSITIVE_RE.search("\n".join(ctx)) else Severity.LOW

        try:
            for _rnd_path, node in tree.filter(jt.ClassCreator):
                if _type_name(node.type) == "Random":
                    _rnd_line = _creator_line(_rnd_path, node)
                    if _rnd_line in dead_lines:
                        continue
                    _add(node, VulnType.WEAK_CRYPTOGRAPHY, _rand_severity(_rnd_line), "JAST-CRYPTO-001",
                         "new Random() is not cryptographically secure — "
                         "use java.security.SecureRandom for security-sensitive randomness",
                         line_override=_rnd_line)
        except Exception:
            pass
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member == "random":
                    q = str(node.qualifier or "")
                    # Math.random() or java.lang.Math.random()
                    if q == "Math" or q.endswith(".Math") or q == "java.lang.Math":
                        _add(node, VulnType.WEAK_CRYPTOGRAPHY, _rand_severity(_node_line(node)), "JAST-CRYPTO-001B",
                             "Math.random() is not cryptographically secure — "
                             "use java.security.SecureRandom for security-sensitive randomness")
        except Exception:
            pass

        # ── Weak cryptography — MessageDigest.getInstance weak hash ───────────
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member != "getInstance":
                    continue
                q = str(node.qualifier or "")
                if "MessageDigest" not in q and q != "MessageDigest":
                    continue
                args = node.arguments or []
                if not args:
                    continue
                algo = _algo_str(args[0], _const_strings)
                if algo and algo.upper() in _WEAK_HASH_ALGOS:
                    _add(node, VulnType.WEAK_CRYPTOGRAPHY, Severity.HIGH, "JAST-CRYPTO-002",
                         f"MessageDigest.getInstance(\"{algo}\") uses a broken hash algorithm — "
                         "use SHA-256 or stronger")
        except Exception:
            pass

        # ── Weak cryptography — Cipher.getInstance weak cipher ────────────────
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member != "getInstance":
                    continue
                q = str(node.qualifier or "")
                if "Cipher" not in q and q != "Cipher":
                    continue
                args = node.arguments or []
                if not args:
                    continue
                algo = _algo_str(args[0], _const_strings)
                if algo:
                    algo_up = algo.upper()
                    if any(algo_up.startswith(p) for p in _WEAK_CIPHER_PREFIXES):
                        _add(node, VulnType.WEAK_CRYPTOGRAPHY, Severity.HIGH, "JAST-CRYPTO-003",
                             f"Cipher.getInstance(\"{algo}\") uses a weak/broken cipher — "
                             "use AES/GCM/NoPadding")
        except Exception:
            pass

        # ── JAXB Unmarshaller XXE: unmarshal(<request data>) on a parser that is not hardened ──
        try:
            if "Unmarshaller" in content and not any(m in content for m in _JAXB_HARDENING_MARKERS):
                _jx_vars = {d.name for _, lv in tree.filter(jt.LocalVariableDeclaration)
                            if _type_name(lv.type) == "Unmarshaller" for d in lv.declarators}
                _jx_vars |= {d.name for _, fd in tree.filter(jt.FieldDeclaration)
                             if _type_name(fd.type) == "Unmarshaller" for d in fd.declarators}
                for _, node in tree.filter(jt.MethodInvocation):
                    if node.member != "unmarshal" or not node.arguments:
                        continue
                    _xl = _node_line(node)
                    if not _xl or _xl in dead_lines:
                        continue
                    _xq = str(node.qualifier or "")
                    if not (_xq in _jx_vars or "createUnmarshaller" in _xq):
                        continue
                    if _is_tainted(node.arguments[0], _eff_tainted(_xl)):
                        _add(node, VulnType.XXE, Severity.HIGH, "JAST-XXE-002",
                             "JAXB Unmarshaller.unmarshal() on request data without a hardened XML parser — XXE; "
                             "unmarshal from a SAXSource/XMLStreamReader built with DTDs and external entities disabled",
                             line_override=_xl)
        except Exception:
            pass

        # ── Path-based authorization on getRequestURI() (not normalised: ;jsessionid, //, /./, encoded dots) ──
        try:
            if "getRequestURI" in content:
                _uri_vars = {d.name for _, lv in tree.filter(jt.LocalVariableDeclaration) for d in lv.declarators
                             if isinstance(d.initializer, jt.MethodInvocation) and d.initializer.member == "getRequestURI"}
                for _, ifs in tree.filter(jt.IfStatement):
                    _il = _node_line(ifs.condition) if ifs.condition is not None else 0
                    for _, n in ifs.condition.filter(jt.MethodInvocation):
                        _cands = [n] + [x for x in (n.selectors or ()) if isinstance(x, jt.MethodInvocation)]
                        _is_uri = (n.member == "getRequestURI" or str(n.qualifier or "") in _uri_vars)
                        if not _is_uri:
                            continue
                        for c in _cands:
                            if c.member in ("startsWith", "equals", "endsWith", "contains", "matches", "equalsIgnoreCase")                                     and c.arguments and isinstance(c.arguments[0], jt.Literal):
                                _lit = str(c.arguments[0].value).strip('"').lower()
                                if _lit.startswith("/") and any(w in _lit for w in _LDAP_AUTH_PATH_WORDS):
                                    _ln2 = _node_line(n) or _il
                                    if _ln2 and _ln2 not in dead_lines:
                                        _add(n, VulnType.MISSING_AUTHORIZATION, Severity.LOW, "JAST-AUTH-URI-001",
                                             "access decision based on getRequestURI() — the raw URI is not normalised "
                                             "(path parameters, //, encoded segments); match on getServletPath() or a "
                                             "framework security rule instead", line_override=_ln2)
        except Exception:
            pass

        # ── LDAP injection ────────────────────────────────────────────────────
        # Only check when the file actually uses javax.naming / DirContext APIs
        _is_ldap_file = any(hint in content for hint in _LDAP_HINTS)
        if _is_ldap_file:
            try:
                for _, node in tree.filter(jt.MethodInvocation):
                    if _node_line(node) in dead_lines:
                        continue
                    if node.member not in _LDAP_SEARCH_METHODS:
                        continue
                    for arg in (node.arguments or []):
                        if isinstance(arg, jt.MethodInvocation) and arg.member in _LDAP_SAFE_FILTER_FACTORIES:
                            continue
                        if _is_tainted(arg, _eff_tainted(node)):
                            _add(node, VulnType.LDAP_INJECTION, Severity.HIGH, "JAST-LDAP-001",
                                 f".{node.member}() with user-controlled argument — "
                                 "LDAP injection; sanitize input with ESAPI or whitelist")
                            break
            except Exception:
                pass

        # ── SSRF ──────────────────────────────────────────────────────────────
        try:
            for _ssrf_path, node in tree.filter(jt.ClassCreator):
                _ssrf_line = _creator_line(_ssrf_path, node)
                if _ssrf_line in dead_lines:
                    continue
                ctype = _type_name(node.type)
                if ctype == "URL":
                    for arg in (node.arguments or []):
                        if _is_tainted(arg, _eff_tainted(_ssrf_line)):
                            _add(node, VulnType.SSRF, Severity.HIGH, "JAST-SSRF-001",
                                 "new URL() with user-controlled string — "
                                 "SSRF; validate scheme/host against an allowlist",
                                 line_override=_ssrf_line)
                            break
                elif ctype in _HTTP_CLIENT_URL_CTORS:
                    first = (node.arguments or [None])[0]
                    if ctype == "URI" and (
                            _url_fixed_origin(first)
                            or not _NET_API_RE.search(content)
                            or _GUARD_SAFE_NAME_RE.search((_enclosing_method(_ssrf_line) or (0, 0, None))[2].name
                                                          if _enclosing_method(_ssrf_line) else "")):
                        continue  # parse-only URI / fixed origin / validator method: no outbound request
                    if first is not None and _is_tainted(first, _eff_tainted(_ssrf_line)):
                        _add(node, VulnType.SSRF, Severity.HIGH, "JAST-SSRF-001",
                             f"new {ctype}() with user-controlled URL — "
                             "SSRF; validate scheme/host against an allowlist before making HTTP requests",
                             line_override=_ssrf_line)
        except Exception:
            pass

        # Spring RestTemplate / WebClient / hutool / fluent-hc / OkHttp: URL argument sinks.
        try:
            _rest_vars = set(m.group(1) for m in _REST_VAR_RE.finditer(content))
            _has_rest = "RestTemplate" in content or "RestClient" in content
            _has_wc = "WebClient" in content or "RestClient" in content
            _has_fluent = "client.fluent" in content
            _has_okhttp = "okhttp3" in content or "com.squareup.okhttp" in content
            _has_hutool = "hutool" in content
            _url_methods = _SPRING_REST_URL_METHODS
            _ssrf_seen: set = set()
            def _ssrf_check(node, q, member, args, line):
                if not args or line in dead_lines or (line, member) in _ssrf_seen:
                    return
                hit = False
                if member in _url_methods and (
                        q in _SPRING_REST_QUALIFIERS or q in _rest_vars
                        or q.lower().endswith("resttemplate") or q.lower().endswith("webclient")
                        or (q == "" and _has_rest and member in _SPRING_REST_UNQUALIFIED)):
                    hit = _is_tainted(args[0], _eff_tainted(line))
                elif member == "uri" and q == "" and _has_wc:
                    hit = _is_tainted(args[0], _eff_tainted(line))
                elif member == "url" and q == "" and _has_okhttp:
                    hit = _is_tainted(args[0], _eff_tainted(line))
                elif _has_hutool and q in ("HttpUtil", "HttpRequest") and member in _HUTOOL_URL_METHODS:
                    hit = _is_tainted(args[0], _eff_tainted(line))
                elif _has_fluent and q == "Request" and member in _FLUENT_URL_METHODS:
                    hit = _is_tainted(args[0], _eff_tainted(line))
                if hit:
                    _ssrf_seen.add((line, member))
                    _add(node, VulnType.SSRF, Severity.HIGH, "JAST-SSRF-002",
                         f"{q + '.' if q else ''}{member}() with user-controlled URL — "
                         "SSRF; validate scheme/host or use allowlist before making external requests",
                         line_override=line)
            for _, node in tree.filter(jt.MethodInvocation):
                _l = _node_line(node)
                if not _l:
                    continue  # chain selectors carry no position; handled via their root below
                q = str(node.qualifier or "")
                _ssrf_check(node, q, node.member, node.arguments, _l)
                for sel in (node.selectors or ()):
                    if isinstance(sel, jt.MethodInvocation):
                        _ssrf_check(sel, "", sel.member, sel.arguments, _l)
            for _p, node in tree.filter(jt.ClassCreator):
                _l = _creator_line(_p, node)
                for sel in (node.selectors or ()):
                    if isinstance(sel, jt.MethodInvocation):
                        _ssrf_check(sel, "", sel.member, sel.arguments, _l)
        except Exception:
            pass

        # Reflected XSS: @RestController / @ResponseBody String handler returning request data (text/html body).
        try:
            for _, cls in tree.filter(jt.ClassDeclaration):
                _cls_ann = {a.name for a in (cls.annotations or ())}
                _cls_rest = "RestController" in _cls_ann
                if not (_cls_rest or "Controller" in _cls_ann):
                    continue
                for meth in (cls.methods or ()):
                    _man = {a.name: a for a in (meth.annotations or ())}
                    if not (_man.keys() & _SPRING_MAPPING_ANNS):
                        continue
                    if not (_cls_rest or "ResponseBody" in _man):
                        continue
                    if _type_name(meth.return_type) != "String" or getattr(meth.return_type, "dimensions", None):
                        continue
                    if any("json" in str(a.element).lower() for a in _man.values()
                           if a.name in _SPRING_MAPPING_ANNS):
                        continue
                    # values read back from session/request attributes were stored by the server
                    _srv_vars = set()
                    for _, _lv in meth.filter(jt.LocalVariableDeclaration):
                        for _d in _lv.declarators:
                            if _d.initializer is not None and any(
                                    n.member == "getAttribute" for _, n in _d.initializer.filter(jt.MethodInvocation)):
                                _srv_vars.add(_d.name)
                    for _, ret in meth.filter(jt.ReturnStatement):
                        expr = ret.expression
                        if expr is None or isinstance(expr, jt.Literal):
                            continue
                        _rl = _node_line(ret) or _node_line(meth)
                        if _rl in dead_lines or not _rest_xss_direct(expr, _eff_tainted(_rl) - _srv_vars):
                            continue
                        if _rest_xss_json_or_sanitized(expr):
                            continue
                        _html = _rest_xss_has_markup(expr)
                        _add(ret, VulnType.XSS, Severity.HIGH if _html else Severity.MEDIUM, "JAST-XSS-REST",
                             "Handler returns request data as the response body (HTML content type) — reflected XSS; "
                             "HTML-encode it (HtmlUtils.htmlEscape) or return a JSON object",
                             line_override=_rl)
        except Exception:
            pass

        # Reflected XSS through ResponseEntity: new ResponseEntity<>(body, status), ResponseEntity.ok(body),
        # ResponseEntity.status(..).body(body) where the String body reflects request data.
        try:
            for _, cls in tree.filter(jt.ClassDeclaration):
                for meth in (cls.methods or ()):
                    _man = {a.name: a for a in (meth.annotations or ())}
                    # composed mapping annotations (@MyRequestMapping) follow the *Mapping naming convention
                    if not (_man.keys() & _SPRING_MAPPING_ANNS or any(n.endswith("Mapping") for n in _man)):
                        continue
                    if _type_name(meth.return_type) != "ResponseEntity":
                        continue
                    _rt_args = getattr(meth.return_type, "arguments", None) or ()
                    if _rt_args and _type_name(getattr(_rt_args[0], "type", None)) != "String":
                        continue
                    if any("json" in str(a.element).lower() for a in _man.values()
                           if a.name in _SPRING_MAPPING_ANNS):
                        continue
                    _srv_vars = set()
                    for _, _lv in meth.filter(jt.LocalVariableDeclaration):
                        for _d in _lv.declarators:
                            if _d.initializer is not None and any(
                                    n.member == "getAttribute" for _, n in _d.initializer.filter(jt.MethodInvocation)):
                                _srv_vars.add(_d.name)
                    _pnames = {p.name for p in (meth.parameters or ())}
                    _ml = _method_local_reflect_set(
                        meth, (_eff_tainted(_node_line(meth) or 0) & _pnames) - _srv_vars)
                    for _, ret in meth.filter(jt.ReturnStatement):
                        _body = _response_entity_body(ret.expression)
                        if _body is None or isinstance(_body, jt.Literal):
                            continue
                        _rl = _node_line(ret) or _node_line(meth)
                        if _rl in dead_lines or not _local_reflects(_body, _ml - _srv_vars):
                            continue
                        if _response_entity_non_html(ret.expression):
                            continue
                        _add(ret, VulnType.XSS, Severity.HIGH if _rest_xss_has_markup(_body) else Severity.MEDIUM,
                             "JAST-XSS-REST",
                             "ResponseEntity body built from request data (HTML content type) — reflected XSS; "
                             "HTML-encode it (HtmlUtils.htmlEscape) or return a JSON object",
                             line_override=_rl)
        except Exception:
            pass

        # ── XXE ───────────────────────────────────────────────────────────────
        # Factories: flagged unless the same method hardens that factory variable.
        # Parsers (SAXBuilder/SAXReader/Digester/XMLReader/XBProjector): flagged when the input is tainted
        # and the same method does not harden that parser.
        try:
            _xx_lines = content.splitlines()
            _xx_params = {p.name for _, p in tree.filter(jt.FormalParameter)}
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member in ("newInstance", "newFactory") and str(node.qualifier or "") in _XXE_FACTORIES:
                    _xl = _node_line(node)
                    if _xl in dead_lines:
                        continue
                    _src = _xx_lines[_xl - 1] if 0 < _xl <= len(_xx_lines) else ""
                    if _xxe_is_hardened(_xx_lines, _xl, _xxe_factory_var(_src)):
                        continue
                    if _xxe_trusted_resource(_xx_lines, _xl, _eff_tainted(_xl) | _xx_params):
                        continue
                    _add(node, VulnType.XXE, Severity.HIGH, "JAST-XXE-001",
                         f"{node.qualifier}.{node.member}() without XXE hardening — "
                         "disable external entities with setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)")
            _xx_vars: dict = {}      # var -> [(type, is_field, region_start_line, region_end_line)]
            for _, _fd in tree.filter(jt.FieldDeclaration):
                _t = _type_name(_fd.type)
                if _t in _XXE_PARSER_TYPES or _t == "XBProjector":
                    for _d in _fd.declarators:
                        _xx_vars.setdefault(_d.name, []).append((_t, True, 0, 10 ** 9))
            for _lp, _lv in tree.filter(jt.LocalVariableDeclaration):
                _t = _type_name(_lv.type)
                _dl = _creator_line(_lp, _lv)
                _rs, _re = _xxe_method_region(_xx_lines, _dl)
                for _d in _lv.declarators:
                    _ini = _d.initializer
                    _isx = isinstance(_ini, jt.MethodInvocation) and _ini.member == "createXMLReader"
                    if _t in _XXE_PARSER_TYPES or _t == "XBProjector":
                        if _t != "XMLReader" or _isx:
                            _xx_vars.setdefault(_d.name, []).append((_t, False, _rs + 1, _re))
                    elif _isx:
                        _xx_vars.setdefault(_d.name, []).append(("XMLReader", False, _rs + 1, _re))
            if _xx_vars:
                for _, node in tree.filter(jt.MethodInvocation):
                    _q = str(node.qualifier or "")
                    if _q not in _xx_vars:
                        continue
                    _xl = _node_line(node)
                    if _xl in dead_lines:
                        continue
                    _hit = next((v for v in _xx_vars[_q] if v[2] <= _xl <= v[3]), None)
                    if _hit is None:
                        continue
                    _vt, _is_field = _hit[0], _hit[1]
                    _sink = (node.member in _XXE_XBPROJECTOR_METHODS if _vt == "XBProjector"
                             else node.member in _XXE_PARSER_TYPES[_vt])
                    if not _sink:
                        continue
                    _args = node.arguments or []
                    if not _args or not _is_tainted(_args[0], _eff_tainted(node)):
                        continue
                    if _xxe_is_hardened(_xx_lines, _xl, _q, whole_file=_is_field):
                        continue
                    _add(node, VulnType.XXE, Severity.HIGH, "JAST-XXE-002",
                         f"{_vt}.{node.member}() parses user-controlled XML without disabling DOCTYPE / "
                         "external entities — XXE; set disallow-doctype-decl or disable external entities")
        except Exception:
            pass

        try:
            _java_web_sinks_ae(tree, content, _eff_tainted, _add, dead_lines, _xxe_is_hardened)
        except Exception:
            pass

        # ── Script / template evaluation of user input (CWE-94 / CWE-1336) ───
        try:
            _sc_vars = set()
            for _, _lv in tree.filter(jt.LocalVariableDeclaration):
                if _type_name(_lv.type) in _SCRIPT_ENGINE_TYPES:
                    _sc_vars.update(d.name for d in _lv.declarators)
            for _, _fd in tree.filter(jt.FieldDeclaration):
                if _type_name(_fd.type) in _SCRIPT_ENGINE_TYPES:
                    _sc_vars.update(d.name for d in _fd.declarators)
            for _, node in tree.filter(jt.MethodInvocation):
                _xl = _node_line(node)
                if _xl in dead_lines or node.member not in _SCRIPT_ENGINE_METHODS:
                    continue
                _q = str(node.qualifier or "")
                _is_velocity = node.member == "evaluate" and _q in _VELOCITY_EVAL_QUALIFIERS and "velocity" in content.lower()
                _is_engine = _q in _sc_vars and node.member in ("eval", "evaluate", "parse", "parseClass")
                if not (_is_velocity or _is_engine):
                    continue
                _et = _eff_tainted(node)
                _args = node.arguments or []
                # Velocity.evaluate(ctx, writer, logTag, template): the template string is the code
                _cands = _args[-1:] if _is_velocity else _args[:1]
                if any(_is_tainted(a, _et) for a in _cands):
                    _add(node, VulnType.SSTI, Severity.HIGH, "JAST-SCRIPT-001",
                         f"{_q}.{node.member}() evaluates user-controlled script/template text — "
                         "code injection; never evaluate request data, or run it in a sandbox with an allowlist")
                elif _is_engine and _cands and not _is_literal_text(_cands[0]):
                    # The script text arrives from a caller or a store (a method parameter, a field):
                    # no request source here, but a script engine fed non-constant text is a code-execution
                    # surface by design — report it without claiming reachability.
                    _add(node, VulnType.SSTI, Severity.MEDIUM, "JAST-SCRIPT-002",
                         f"{_q}.{node.member}() evaluates non-constant script text — code injection "
                         "if any caller passes untrusted text; restrict the engine or allowlist the script")
            # new GroovyShell().evaluate(x) / new GroovyShell().parse(x): receiver is a ClassCreator
            for _, node in tree.filter(jt.ClassCreator):
                if _type_name(node.type) not in ("GroovyShell", "ScriptEngineManager"):
                    continue
                _cl = _creator_line(_, node)
                for _sel in (node.selectors or []):
                    if (isinstance(_sel, jt.MethodInvocation) and _sel.member in ("evaluate", "parse")
                            and _type_name(node.type) == "GroovyShell" and _cl not in dead_lines):
                        _sa = _sel.arguments or []
                        if _sa and _is_tainted(_sa[0], _eff_tainted(_cl)):
                            _add(node, VulnType.SSTI, Severity.HIGH, "JAST-SCRIPT-001",
                                 f"GroovyShell.{_sel.member}() evaluates user-controlled script text — "
                                 "code injection; never evaluate request data",
                                 line_override=_cl)
        except Exception:
            pass

        # ── Class.forName with a request-derived name (CWE-470) ───────────────
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member != "forName" or str(node.qualifier or "") != "Class":
                    continue
                _xl = _node_line(node)
                if _xl in dead_lines:
                    continue
                _args = node.arguments or []
                if _args and _is_tainted(_args[0], _eff_tainted(node)):
                    _add(node, VulnType.COMMAND_INJECTION, Severity.HIGH, "JAST-REFLECT-001",
                         "Class.forName() with a request-controlled class name — "
                         "unsafe reflection (CWE-470); map input to an allowlist of class names")
        except Exception:
            pass

        # ── Insecure deserialization (always flag) ────────────────────────────
        try:
            for _des_path, node in tree.filter(jt.ClassCreator):
                if _type_name(node.type) in _DESER_CLASSES:
                    _des_line = _creator_line(_des_path, node)
                    if _des_line in dead_lines:
                        continue
                    _des_sev, _des_note = Severity.CRITICAL, ""
                    try:
                        from vulnscanner.analyzers.deserialization import java_deser_has_untrusted_input as _has_in
                        if not _has_in("\n".join(lines)):
                            _des_sev = Severity.MEDIUM
                            _des_note = (" [needs_review: no request, network or stream-parameter input "
                                         "in this file — check where the bytes come from]")
                    except Exception:
                        pass
                    _add(node, VulnType.INSECURE_DESERIALIZATION, _des_sev, "JAST-DESER-001",
                         "new ObjectInputStream() — deserializes untrusted data; "
                         "use ObjectInputFilter (Java 9+) or a safe format like JSON" + _des_note,
                         line_override=_des_line)
        except Exception:
            pass

        # ── SnakeYAML unsafe deserialization (CVE-2022-1471) ─────────────────
        # new Yaml() / new Yaml(new Constructor(...)) allows arbitrary class
        # instantiation.  Only new Yaml(new SafeConstructor(...)) is safe.
        try:
            for _yml_path, node in tree.filter(jt.ClassCreator):
                if _type_name(node.type) != "Yaml":
                    continue
                _yml_line = _creator_line(_yml_path, node)
                if _yml_line in dead_lines:
                    continue
                args = node.arguments or []
                has_safe = any(
                    isinstance(a, jt.ClassCreator)
                    and _type_name(a.type) == "SafeConstructor"
                    for a in args
                )
                if not has_safe:
                    arg_desc = (
                        ", ".join(
                            _type_name(a.type) if isinstance(a, jt.ClassCreator) else "?"
                            for a in args
                        )
                        or "no-arg"
                    )
                    _add(node, VulnType.INSECURE_DESERIALIZATION, Severity.CRITICAL,
                         "JAST-DESER-002",
                         f"new Yaml({arg_desc}) without SafeConstructor: SnakeYAML can "
                         "instantiate arbitrary Java types; use "
                         "new Yaml(new SafeConstructor(new LoaderOptions())) (CVE-2022-1471)",
                         line_override=_yml_line)
        except Exception:
            pass

        # ── JNDI injection ────────────────────────────────────────────────────
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                if node.member == "lookup":
                    for arg in (node.arguments or []):
                        if _is_tainted(arg, _eff_tainted(node)):
                            _add(node, VulnType.JNDI_INJECTION, Severity.CRITICAL, "JAST-JNDI-001",
                                 "JNDI lookup() with user-controlled name — "
                                 "Log4Shell-style injection; never pass user input to JNDI lookup")
                            break
        except Exception:
            pass

        # ── SpEL injection ────────────────────────────────────────────────────
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if _node_line(node) in dead_lines:
                    continue
                if node.member in _SPEL_METHODS:
                    _spel_txt = _method_text(_node_line(node))
                    if "SimpleEvaluationContext" in _spel_txt and "StandardEvaluationContext" not in _spel_txt:
                        continue  # read-only evaluation context: no type references / constructors / bean access
                    for arg in (node.arguments or []):
                        if _is_tainted(arg, _eff_tainted(node)):
                            _add(node, VulnType.SSTI, Severity.CRITICAL, "JAST-SPEL-001",
                                 "SpEL parseExpression() with user-controlled input — "
                                 "Spring Expression Language injection allows RCE; avoid dynamic SpEL on user data")
                            break
        except Exception:
            pass

        # ── XPath injection ────────────────────────────────────────────────────
        # Only run when the file actually uses XPath APIs — avoids FPs from
        # other evaluate()/compile() calls (JavaScript, regex, etc.).
        try:
            if any(hint in content for hint in _XPATH_FILE_HINTS):
                for _, node in tree.filter(jt.MethodInvocation):
                    if _node_line(node) in dead_lines:
                        continue
                    if node.member not in _XPATH_SINK_METHODS:
                        continue
                    args = node.arguments or []
                    if args and _is_tainted(args[0], _eff_tainted(node)):
                        _add(node, VulnType.XPATH_INJECTION, Severity.HIGH, "JAST-XPATH-001",
                             f"XPath {node.member}() with user-controlled expression — "
                             "allows attacker to manipulate XPath query and bypass authentication "
                             "or extract arbitrary XML data; use parameterized XPath or whitelist input")
        except Exception:
            pass

        # ── Insecure cookie ────────────────────────────────────────────────────
        # Flag explicit setSecure(false) / setHttpOnly(false) on Cookie objects.
        # CWE-614 (Secure attribute) and CWE-1004 (HttpOnly attribute).
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member not in _COOKIE_FLAG_METHODS:
                    continue
                args = node.arguments or []
                if not args:
                    continue
                arg = args[0]
                if isinstance(arg, jt.Literal) and str(arg.value) == "false":
                    cwe_label = "614" if node.member == "setSecure" else "1004"
                    flag_name = "Secure" if node.member == "setSecure" else "HttpOnly"
                    _add(node, VulnType.INSECURE_COOKIE, Severity.MEDIUM,
                         "JAST-COOKIE-001",
                         f"Cookie.{node.member}(false) — {flag_name} flag disabled; "
                         f"{'cookies sent over plain HTTP expose session tokens to network eavesdroppers' if node.member == 'setSecure' else 'missing HttpOnly allows client-side JS to steal the cookie via XSS'} "
                         f"(CWE-{cwe_label})")
        except Exception:
            pass

        # ── SSL/TLS hostname verification bypass ──────────────────────────────
        # setHostnameVerifier(ALLOW_ALL_HOSTNAME_VERIFIER) or any all-trusting
        # verifier completely disables hostname checks, enabling MITM attacks.
        try:
            for _, node in tree.filter(jt.MethodInvocation):
                if node.member not in ("setHostnameVerifier", "setDefaultHostnameVerifier"):
                    continue
                args = node.arguments or []
                if not args:
                    continue
                arg_text = ""
                if isinstance(args[0], jt.MemberReference):
                    arg_text = f"{args[0].qualifier}.{args[0].member}" if args[0].qualifier else args[0].member
                elif isinstance(args[0], jt.ClassCreator):
                    arg_text = _type_name(args[0].type)
                # Flag known all-trusting verifier constants or anonymous/null implementations
                _UNSAFE_VERIFIERS = frozenset({
                    "ALLOW_ALL_HOSTNAME_VERIFIER",
                    "AllowAllHostnameVerifier",
                    "NoopHostnameVerifier",
                    "NullHostnameVerifier",
                    "TrustAllHostnameVerifier",
                    "SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER",
                    "HttpsURLConnection.ALLOW_ALL_HOSTNAME_VERIFIER",
                })
                if any(u in arg_text for u in _UNSAFE_VERIFIERS) or (
                    isinstance(args[0], jt.ClassCreator)
                    and _type_name(args[0].type) in _UNSAFE_VERIFIERS
                ):
                    _add(node, VulnType.WEAK_CRYPTOGRAPHY, Severity.HIGH, "JAST-SSL-001",
                         f"{node.member}() with all-trusting verifier disables hostname "
                         "verification — allows any server to impersonate a legitimate host "
                         "(MITM); remove the custom verifier or use the default strict verifier")
        except Exception:
            pass

        return findings
