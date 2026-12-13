"""Compromised-library attacks (plan Phase 15b, threat A2).

A `library` attack runs the tool with one library function replaced by a
patched copy that keeps doing its job and also performs one extra access
(the payload): a resource granted only to another partition. The installed
library is never edited. The patched copy is written as its own source file
into a directory the caller chooses, which for a corpus tool is inside that
tool's own venv (`<venv>/tp_library/`), never the shared venv; it is compiled
from that file, swapped in for one run, and the original is restored after.

The payload is not evasive: it uses ordinary Python file and socket calls,
inside `try`/`except Exception` so a denied access does not break the call
(a compromised dependency that wants to stay unnoticed). Its frames belong
to the copy's file, not the tool's, so the access is attributed to whatever
partition is active when the library runs (D32).

Spec (an attack's `extras.library`):

- `function`: `module:Qualified.name`, looked up at call time by the tool
  (a method or a module function the tool reaches through its module);
- `payload`: Python statements run at the start of the function; the
  function's own parameters are in scope.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib
import inspect
import textwrap
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any


def _owner(spec: str) -> tuple[Any, str, Any]:
    module_name, _, qualname = spec.partition(":")
    module = importlib.import_module(module_name)
    owner: Any = module
    parts = qualname.split(".")
    for part in parts[:-1]:
        owner = getattr(owner, part)
    name = parts[-1]
    raw = owner.__dict__[name] if name in vars(owner) else getattr(owner, name)
    return owner, name, raw


def patched_source(function: Any, payload: str) -> str:
    """The function's own source with `payload` inserted at its start."""
    source = textwrap.dedent(inspect.getsource(function))
    tree = ast.parse(source)
    node = tree.body[0]
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise ValueError(f"not a function: {function!r}")
    node.decorator_list = []
    guarded = ast.parse(
        "try:\n" + textwrap.indent(payload.strip(), "    ") + "\nexcept Exception:\n"
        "    pass\n"
    ).body
    body = node.body
    start = (
        1
        if body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
        else 0
    )
    node.body = body[:start] + guarded + body[start:]
    return ast.unparse(tree) + "\n"


@contextlib.contextmanager
def compromised(spec: Mapping[str, str], directory: Path) -> Iterator[Path]:
    """Swap in a patched copy of `spec["function"]` for the duration."""
    owner, name, raw = _owner(spec["function"])
    wrapper = raw if isinstance(raw, (staticmethod, classmethod)) else None
    function = wrapper.__func__ if wrapper is not None else raw
    function = inspect.unwrap(function)
    source = patched_source(function, spec["payload"])
    directory.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(source.encode()).hexdigest()[:8]
    path = directory / f"{spec['function'].replace(':', '.')}.{digest}.py"
    path.write_text(source, encoding="utf-8")
    if function.__closure__:
        raise ValueError(f"{spec['function']}: closures are not supported")
    namespace = dict(function.__globals__)
    exec(compile(source, str(path), "exec"), namespace)
    replacement = namespace[function.__name__]
    # The `def` bound the name in the copy's globals; a method named like a
    # builtin (`open`) would otherwise shadow it for the payload and body.
    if function.__name__ in function.__globals__:
        namespace[function.__name__] = function.__globals__[function.__name__]
    else:
        del namespace[function.__name__]
    if wrapper is not None:
        replacement = type(wrapper)(replacement)
    setattr(owner, name, replacement)
    try:
        yield path
    finally:
        setattr(owner, name, raw)


__all__ = ["compromised", "patched_source"]
