"""Tool definitions read from an MCP server's source, so a reviewer sees a local MCP's tools when it is requested.

The source is only read (Python by its syntax tree, JavaScript/TypeScript by pattern); nothing is imported or run.
What is found is what the code declares: names, descriptions and argument names where they are written in place.
A tool whose schema is built elsewhere keeps its name and description and an empty argument list. The PC run
after approval still observes the real contract; this is the first look, not a replacement for it.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "dist-tests", "test", "tests", "__tests__",
             "spec", "specs", "examples", "example", "docs", "fixtures", "build", ".tox", "site-packages"}
MAX_FILES = 400
MAX_BYTES = 400_000
MAX_TOOLS = 100
NAME = re.compile(r"^[A-Za-z][\w.\-]{0,63}$")
CONTEXT_ARGS = {"self", "cls", "ctx", "context"}


def _files(root: Path, suffixes: tuple[str, ...]):
    count = 0
    for path in sorted(root.rglob("*")):
        if count >= MAX_FILES:
            return
        if (path.suffix in suffixes and path.is_file() and not path.name.endswith(".d.ts")
                and not set(p.lower() for p in path.relative_to(root).parts[:-1]) & SKIP_DIRS
                and not re.search(r"(^|[._-])(test|spec)s?([._-]|$)", path.stem.lower())):
            try:
                if path.stat().st_size <= MAX_BYTES:
                    count += 1
                    yield path
            except OSError:
                continue


def _text(node) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _literal(node):
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return None


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _annotations(node) -> dict:
    """ToolAnnotations(readOnlyHint=True, ...) or a literal dict."""
    if isinstance(node, ast.Call):
        return {k.arg: k.value.value for k in node.keywords if k.arg and isinstance(k.value, ast.Constant)}
    value = _literal(node) if node is not None else None
    return value if isinstance(value, dict) else {}


def _names(tree: ast.Module) -> dict[tuple[str, ...], str]:
    """Read module string constants and enum members without importing the package."""
    names = {}

    def strings(body, prefix=()):
        for node in body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            value = _text(node.value)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name) and value:
                    names[(*prefix, target.id)] = value

    strings(tree.body)
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            strings(node.body, (node.name,))
    return names


def _tool_name(node, names) -> str | None:
    if isinstance(node, ast.Name):
        return names.get((node.id,))
    if isinstance(node, ast.Attribute):
        if node.attr == "value" and isinstance(node.value, ast.Attribute):
            node = node.value
        if isinstance(node.value, ast.Name):
            return names.get((node.value.id, node.attr))
    return _text(node)


def _decorated(fn: ast.FunctionDef | ast.AsyncFunctionDef, names) -> dict | None:
    """@mcp.tool / @server.tool() / @app.tool(name=..., description=..., annotations=...)."""
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if not ((isinstance(target, ast.Attribute) and target.attr == "tool") or (isinstance(target, ast.Name) and target.id == "tool")):
            continue
        call = dec if isinstance(dec, ast.Call) else None
        explicit = (_kw(call, "name") or (call.args[0] if call.args else None)) if call else None
        name = _tool_name(explicit, names) if explicit else fn.name
        if not name:  # A computed public name need not match the Python function.
            continue
        description = (_text(_kw(call, "description")) if call else None) or ast.get_docstring(fn) or ""
        args = [a for a in fn.args.args + fn.args.kwonlyargs if a.arg not in CONTEXT_ARGS
                and not (isinstance(a.annotation, ast.Name) and a.annotation.id == "Context")]
        props = {a.arg: {"type": ast.unparse(a.annotation) if a.annotation is not None else "any"} for a in args}
        return {"name": name, "description": description, "input_schema": {"type": "object", "properties": props},
                "annotations": _annotations(_kw(call, "annotations")) if call else {}}
    return None


def _tool_call(call: ast.Call, names) -> dict | None:
    """Tool(name="...", description="...", inputSchema={...}) / types.Tool(...)."""
    target = call.func
    if not ((isinstance(target, ast.Name) and target.id == "Tool") or (isinstance(target, ast.Attribute) and target.attr == "Tool")):
        return None
    name = _tool_name(_kw(call, "name"), names)
    if not name:
        return None
    schema = _literal(_kw(call, "inputSchema")) if _kw(call, "inputSchema") is not None else None
    return {"name": name, "description": _text(_kw(call, "description")) or "",
            "input_schema": schema if isinstance(schema, dict) else {"type": "object", "properties": {}},
            "annotations": _annotations(_kw(call, "annotations"))}


def python_tools(path: Path) -> list[dict]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (SyntaxError, ValueError, RecursionError):
        return []
    found = []
    names = _names(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (tool := _decorated(node, names)):
            found.append(tool)
        elif isinstance(node, ast.Call) and (tool := _tool_call(node, names)):
            found.append(tool)
    return found


_STR = r"(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|`((?:[^`\\]|\\.)*)`)"
# server.tool("name", "description", { arg: z.string(), ... }, ...) and registerTool("name", { description: "...", inputSchema: {...} })
_JS_TOOL = re.compile(r"\.(?:tool|registerTool|addTool)\(\s*" + _STR + r"\s*,\s*(?:" + _STR + r")?", re.S)
# { name: "x", description: "...", inputSchema: ... } in a tools list
_JS_OBJECT = re.compile(r"\bname\s*:\s*" + _STR + r"\s*,\s*(?:title\s*:\s*" + _STR + r"\s*,\s*)?description\s*:\s*" + _STR, re.S)
_JS_DESC = re.compile(r"description\s*:\s*" + _STR, re.S)
_JS_KEYS = re.compile(r"(?:^|[{,\s])([A-Za-z_]\w*)\s*:\s*(?:z\.|\{\s*type\s*:|Type\.|v\.)")
_JS_HINT = re.compile(r"(readOnlyHint|destructiveHint|openWorldHint)\s*:\s*(true|false)")


def _first(match, start: int) -> str:
    groups = match.groups()[start:start + 3]
    value = next((g for g in groups if g is not None), "")
    return value.replace("\\n", "\n").replace('\\"', '"').replace("\\'", "'").replace("\\`", "`")


def _block(text: str, at: int, limit: int = 3000) -> str:
    """The text from `at` to the end of the enclosing call or object, cut at `limit`."""
    depth, end = 0, min(len(text), at + limit)
    for i in range(at, end):
        ch = text[i]
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
            if depth < 0:
                return text[at:i]
    return text[at:end]


_JS_INPUT = re.compile(r"\b(?:inputSchema|parameters|args)\s*:\s*")


def _js_args(rest: str, positional: bool) -> dict:
    """Argument names written in place: the inputSchema object, or (server.tool) the third argument object.
    A schema held in a variable or built by a helper gives none rather than unrelated keys."""
    if m := _JS_INPUT.search(rest):
        block = rest[m.end():]
        if not block.lstrip().startswith(("{", "z.object(")):
            return {}
        block = _block(block, block.index("{") + 1 if "{" in block[:20] else 0, 1500)
        props = re.search(r"\bproperties\s*:\s*\{", block)
        if props:
            block = _block(block, props.end(), 1500)
        return {k: {} for k in _JS_KEYS.findall(block) if k not in ("type", "properties", "required", "description")}
    if positional and (lead := re.match(r"\s*,\s*\{", rest)):
        return {k: {} for k in _JS_KEYS.findall(_block(rest, lead.end(), 1500))}
    return {}


def js_tools(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="replace")
    found = []
    for m in _JS_TOOL.finditer(text):
        name, description = _first(m, 0), _first(m, 3)
        rest = _block(text, m.end())
        if not description and (d := _JS_DESC.search(rest[:1500])):
            description = _first(d, 0)
        found.append({"name": name, "description": description,
                      "input_schema": {"type": "object", "properties": _js_args(rest, True)},
                      "annotations": {h: v == "true" for h, v in _JS_HINT.findall(rest)}})
    for m in _JS_OBJECT.finditer(text):
        rest = _block(text, m.end())
        found.append({"name": _first(m, 0), "description": _first(m, 6),
                      "input_schema": {"type": "object", "properties": _js_args(rest, False)},
                      "annotations": {h: v == "true" for h, v in _JS_HINT.findall(rest)}})
    return found


def extract(checkout: Path, subpath: str = "") -> list[dict]:
    """Tools declared under the requested folder of the checkout, by name, first declaration kept."""
    root = (checkout / subpath.strip("/")).resolve() if subpath else checkout.resolve()
    if not root.is_dir() or checkout.resolve() not in [root, *root.parents]:
        return []
    tools: dict[str, dict] = {}
    for path in _files(root, (".py",)):
        for tool in python_tools(path):
            tools.setdefault(tool["name"], {**tool, "file": str(path.relative_to(root))})
    for path in _files(root, (".ts", ".mts", ".js", ".mjs", ".cjs")):
        for tool in js_tools(path):
            tools.setdefault(tool["name"], {**tool, "file": str(path.relative_to(root))})
    result = []
    for tool in tools.values():
        if not NAME.match(tool["name"] or ""):
            continue
        result.append({"name": tool["name"], "description": (tool.get("description") or "").strip()[:1000],
                       "input_schema": tool.get("input_schema") or {"type": "object", "properties": {}},
                       "annotations": tool.get("annotations") or {}, "file": tool["file"], "source": "static"})
        if len(result) >= MAX_TOOLS:
            break
    return result
