"""Name analysis shared by partitioning and rewriting."""

from __future__ import annotations

import ast
from collections.abc import Sequence

SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def walk_scope(node: ast.AST):
    """Walk without entering nested scopes (their own locals are theirs)."""
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        for child in ast.iter_child_nodes(item):
            if isinstance(child, SCOPES):
                if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    yield child  # its name is bound here
                    for default in getattr(child, "decorator_list", []):
                        stack.append(default)
                continue
            stack.append(child)


def writes(statements: Sequence[ast.stmt]) -> set[str]:
    names: set[str] = set()
    for statement in statements:
        for node in walk_scope(statement):
            if isinstance(node, ast.Name) and isinstance(
                node.ctx, (ast.Store, ast.Del)
            ):
                names.add(node.id)
            elif isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                names.add(node.name)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    names.add((alias.asname or alias.name).split(".")[0])
            elif isinstance(node, ast.ExceptHandler) and node.name:
                names.add(node.name)
    return names


def find_function(tree: ast.AST, entry: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    """The one function named `entry`, at module level or nested.

    Real servers often define tools inside a factory (`create_server()`,
    `register_tool(mcp)`); the tool is found wherever it is defined, but the
    name must be unique in the module.
    """
    found = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == entry
    ]
    top = [node for node in getattr(tree, "body", []) if node in found]
    if top:
        return top[0]
    if not found:
        raise LookupError(f"no function named {entry}")
    if len(found) > 1:
        raise LookupError(f"{len(found)} functions are named {entry}")
    return found[0]


__all__ = ["SCOPES", "find_function", "walk_scope", "writes"]
