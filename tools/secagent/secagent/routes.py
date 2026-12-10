"""Route reachability for Python web apps (FastAPI, Starlette, Flask).

A dangerous call (exec, eval, pickle, shell...) is not equally urgent everywhere:
  - reached from an HTTP route that has NO authentication  -> anyone on the network can trigger it (P0)
  - reached only from authenticated routes                   -> logged-in users can trigger it (P1)
  - reached from no route at all                              -> not reachable over HTTP (P2)

How: parse every .py file, find route handlers (decorators like @router.post("/x"), @app.route(...)),
decide whether each one requires authentication (a Depends/Security parameter or an alias of one,
route/router `dependencies=[...]`, or a Flask decorator such as @login_required), then walk a call graph
built from function names. Names are resolved by name only, so this is an approximation: it is used to
rank and explain, and every path is printed so a human can check it.

The fix it proposes is the one maintainers usually ship: require authentication on the route, written the
same way the project's other routes already do it.
"""
import ast
import os
import re
import warnings

from .workspace import walk

ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "api_route", "route", "websocket"}
AUTH = re.compile(r"(?i)(current_?(active_?)?(super)?user|authenticat|\bauth|_auth|login|token|api_?key|verify|permission"
                  r"|security|credential|jwt|oauth|require)")
NOT_AUTH = re.compile(r"(?i)^(get_)?(db|session|database|settings|config|logger|request|background)")
FLASK_AUTH = re.compile(r"(?i)(login_required|auth|jwt_required|token_required|permission|requires?_|roles_required)")
STOP = {"get", "set", "run", "load", "loads", "dump", "dumps", "update", "append", "extend", "items", "keys", "values",
        "read", "write", "open", "close", "join", "split", "format", "strip", "replace", "add", "remove", "pop", "copy",
        "parse", "call", "send", "start", "stop", "process", "handle", "execute", "validate", "build", "create", "init",
        "__init__", "main", "apply", "debug", "info", "warning", "error", "exception", "opt", "model_dump", "dict"}


def _src(node):
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001
        return ""


class Project:
    def __init__(self, root):
        self.root = root
        self.defs = {}           # name -> [(file, node)]
        self.trees = {}          # file -> (tree, source)
        self.aliases = {}        # Annotated alias name -> source text of its definition
        self.routers = {}        # (file, var) -> (prefix, router-level auth?)
        self.registered = {}     # (file, function name) -> (method, path) for app.add_url_rule / add_api_route
        self.modules = {}        # (file, local name) -> module file, for calls like model_store.predict(...)
        for p in walk(root):
            if not p.endswith(".py"):
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            try:
                src = open(p, encoding="utf-8", errors="replace").read()
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(src)
            except (SyntaxError, ValueError, OSError):
                continue
            self.trees[rel] = (tree, src)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    for a in node.names:
                        self.modules[(rel, a.asname or a.name)] = node.module.replace(".", "/") + "/" + a.name + ".py"
                elif isinstance(node, ast.Import):
                    for a in node.names:
                        self.modules[(rel, a.asname or a.name.split(".")[0])] = a.name.replace(".", "/") + ".py" if a.asname else None
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.defs.setdefault(node.name, []).append((rel, node))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr in ("add_url_rule", "add_api_route", "add_route"):
                    kw = {k.arg: k.value for k in node.keywords}
                    if node.func.attr == "add_url_rule":
                        view = kw.get("view_func") or (node.args[2] if len(node.args) > 2 else None)
                    else:
                        view = kw.get("endpoint") or (node.args[1] if len(node.args) > 1 else None)
                    path = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else "?"
                    if isinstance(view, ast.Name):
                        meth = re.findall(r"[A-Z]+", _src(kw.get("methods", ast.Constant("ANY"))).upper())
                        self.registered[(rel, view.id)] = ("/".join(meth) or "ANY", str(path))
            for node in tree.body:
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    name, val = node.targets[0].id, node.value
                    txt = _src(val)
                    if txt.startswith(("Annotated[", "typing.Annotated[")):
                        self.aliases[name] = txt
                    if isinstance(val, ast.Call) and _src(val.func).split(".")[-1] in ("APIRouter", "Blueprint", "FastAPI", "Flask"):
                        kw = {k.arg: k.value for k in val.keywords}
                        prefix = kw.get("prefix") or kw.get("url_prefix")
                        prefix = prefix.value if isinstance(prefix, ast.Constant) and isinstance(prefix.value, str) else ""
                        self.routers[(rel, name)] = (prefix, self._deps_auth(kw.get("dependencies")))

    # --- authentication -----------------------------------------------------------------
    def _deps_auth(self, node):
        return bool(node is not None and AUTH.search(_src(node)))

    def _param_auth(self, arg, default):
        ann = _src(arg.annotation) if arg.annotation is not None else ""
        dflt = _src(default) if default is not None else ""
        for text in (ann, dflt):
            m = re.search(r"\b(Depends|Security)\(\s*([\w.]*)", text)
            if m and AUTH.search(m.group(2)) and not NOT_AUTH.search(m.group(2).split(".")[-1]):
                return True
        base = re.split(r"[\[\s|]", ann)[0].split(".")[-1] if ann else ""
        if base in self.aliases:
            m = re.search(r"\b(Depends|Security)\(\s*([\w.]*)", self.aliases[base])
            return bool(m and AUTH.search(m.group(2)) and not NOT_AUTH.search(m.group(2).split(".")[-1]))
        return False

    def route_info(self, rel, fn):
        """(method, path, authenticated?, how) if fn is a route handler, else None."""
        reg = next((v for (r, name), v in self.registered.items() if name == fn.name), None)
        if reg:
            for other in fn.decorator_list:
                if FLASK_AUTH.search(_src(other)):
                    return reg[0], reg[1], True, f"decorator {_src(other)}"
            return reg[0], reg[1], False, ""
        for dec in fn.decorator_list:
            call = dec if isinstance(dec, ast.Call) else None
            target = call.func if call else dec
            if not isinstance(target, ast.Attribute) or target.attr not in ROUTE_METHODS:
                continue
            owner = _src(target.value)
            prefix, router_auth = self.routers.get((rel, owner), ("", False))
            path = call.args[0].value if call and call.args and isinstance(call.args[0], ast.Constant) else ""
            method = target.attr.upper() if target.attr not in ("route", "api_route") else "ANY"
            if call:
                kw = {k.arg: k.value for k in call.keywords}
                if "methods" in kw:
                    method = "/".join(re.findall(r"[A-Z]+", _src(kw["methods"]).upper())) or method
                if self._deps_auth(kw.get("dependencies")):
                    return method, _join(prefix, path), True, "route dependencies"
            if router_auth:
                return method, _join(prefix, path), True, "router dependencies"
            args = fn.args.args + fn.args.kwonlyargs
            defaults = [None] * (len(fn.args.args) - len(fn.args.defaults)) + list(fn.args.defaults) + list(fn.args.kw_defaults)
            for a, d in zip(args, defaults):
                if self._param_auth(a, d):
                    return method, _join(prefix, path), True, f"parameter {a.arg}"
            for other in fn.decorator_list:
                if other is not dec and FLASK_AUTH.search(_src(other)):
                    return method, _join(prefix, path), True, f"decorator {_src(other)}"
            return method, _join(prefix, path), False, ""
        return None

    def auth_example(self):
        """How the project's own authenticated routes do it: (param source, import line) or None."""
        counts = {}
        for name, lst in self.defs.items():
            for rel, fn in lst:
                info = self.route_info(rel, fn)
                if not info or not info[2] or not info[3].startswith("parameter"):
                    continue
                pname = info[3].split()[-1]
                arg = next(a for a in fn.args.args + fn.args.kwonlyargs if a.arg == pname)
                ann = _src(arg.annotation) if arg.annotation is not None else ""
                base = re.split(r"[\[\s|]", ann)[0] if ann else ""
                imp = self._import_of(rel, base.split(".")[0]) if base else None
                if ann and "Depends(" not in ann and imp:
                    key = (f"_current_user: {ann}", imp)
                    counts[key] = counts.get(key, 0) + 1
        return max(counts, key=counts.get) if counts else None

    def _import_of(self, rel, name):
        tree, _ = self.trees[rel]
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and any((a.asname or a.name) == name for a in node.names):
                return f"from {'.' * node.level}{node.module or ''} import {name}"
        return None

    # --- call graph ----------------------------------------------------------------------
    def calls(self, fn, rel=None):
        """Functions this one calls, as (file, name) pairs. Resolved through imports when possible."""
        out = set()
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                out |= {(r, node.func.id) for r, _ in self.defs.get(node.func.id, [])}
            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner = node.func.value.id if isinstance(node.func.value, ast.Name) else None
                target = self.modules.get((rel, owner)) if rel and owner else None
                hits = [(r, attr) for r, _ in self.defs.get(attr, []) if target and r.endswith(target)]
                if hits:
                    out |= set(hits)                   # module.function(): resolved through the import
                elif attr not in STOP and len(self.defs.get(attr, [])) <= 2:
                    out |= {(r, attr) for r, _ in self.defs.get(attr, [])}
        return out

    def enclosing(self, rel, line):
        if rel not in self.trees:
            return None
        best = None
        for node in ast.walk(self.trees[rel][0]):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line <= (node.end_lineno or node.lineno):
                if best is None or node.lineno > best.lineno:
                    best = node
        return best


def _join(prefix, path):
    return ("/" + "/".join(x.strip("/") for x in (prefix, path) if x and x.strip("/"))) if (prefix or path) else ""


def analyze(root, findings, max_depth=8):
    """Annotate findings (hunt.Finding) with f.extra['reach'] = 'public' | 'authenticated' | 'none' and the path."""
    if not any(f.file.endswith(".py") for f in findings):
        return {"routes": 0}
    pr = Project(root)
    handlers = []
    for name, lst in pr.defs.items():
        for rel, fn in lst:
            info = pr.route_info(rel, fn)
            if info:
                handlers.append((rel, fn, info))
    if not handlers:
        return {"routes": 0}
    # BFS from each handler; remember the first path that reaches each function name
    reach = {}   # (file, function) -> (public?, path, handler info, handler file, handler node); public routes win
    for rel, fn, info in sorted(handlers, key=lambda h: h[2][2]):
        seen, frontier = {(rel, fn.name): [fn.name]}, [(rel, fn)]
        for _ in range(max_depth):
            nxt = []
            for nrel, node in frontier:
                for key in pr.calls(node, nrel):
                    if key not in seen:
                        seen[key] = seen[(nrel, node.name)] + [key[1]]
                        nxt += [(r, n) for r, n in pr.defs[key[1]] if r == key[0]]
            frontier = nxt
        for key, path in seen.items():
            reach.setdefault(key, (not info[2], path, info, rel, fn))
    example = pr.auth_example()
    for f in findings:
        frel = f.file.replace("\\", "/")     # Windows paths use backslashes
        fn = pr.enclosing(frel, f.line)
        if fn is None:
            continue
        hit = reach.get((frel, fn.name))
        if hit is None:
            f.extra["reach"] = "none"
            f.extra["reach_why"] = "no HTTP route reaches this function (call path by name)"
            continue
        public, path, (method, url, _, how), hrel, hnode = hit
        chain = " -> ".join(path)
        if public:
            f.extra["reach"] = "public"
            f.extra["reach_why"] = f"reachable WITHOUT LOGIN: {method} {url or '?'} ({hrel}:{hnode.lineno}) -> {chain}"
            f.extra["route_fix"] = {"file": hrel, "handler": hnode.name, "line": hnode.lineno,
                                    "param": example[0] if example else None, "import": example[1] if example else None,
                                    "route": f"{method} {url}"}
        else:
            f.extra["reach"] = "authenticated"
            f.extra["reach_why"] = f"reachable by logged-in users: {method} {url or '?'} ({how}) -> {chain}"
    return {"routes": len(handlers), "public": sum(1 for h in handlers if not h[2][2])}


def route_is_public(root, rel, handler):
    pr = Project(root)
    for r, fn in pr.defs.get(handler, []):
        if r == rel:
            info = pr.route_info(r, fn)
            return bool(info and not info[2])
    return False


def add_auth(src, handler, param, import_line):
    """Add the project's own auth parameter to a route handler. Returns new source or None."""
    tree = ast.parse(src)
    fn = next((n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == handler), None)
    if fn is None or not param:
        return None
    lines = src.split("\n")
    args = fn.args.args + fn.args.kwonlyargs
    if fn.args.vararg or fn.args.kwarg:
        return None
    if args:
        if fn.args.kwonlyargs:
            end = fn.args.kw_defaults[-1] or fn.args.kwonlyargs[-1]
            sep = ", "
        else:
            end = fn.args.defaults[-1] if fn.args.defaults else fn.args.args[-1]
            sep = ", *, " if fn.args.defaults else ", "
        ln, col = end.end_lineno - 1, end.end_col_offset
        lines[ln] = lines[ln][:col] + sep + param + lines[ln][col:]
    else:
        for i in range(fn.lineno - 1, min(len(lines), fn.lineno + 5)):
            m = re.search(rf"def\s+{handler}\s*\(", lines[i])
            if m:
                lines[i] = lines[i][:m.end()] + param + lines[i][m.end():]
                break
        else:
            return None
    out = "\n".join(lines)
    if import_line and import_line not in out:
        from .workspace import insert_after_imports
        out = insert_after_imports(out, import_line)
    return out
