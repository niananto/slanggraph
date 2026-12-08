"""Vocabulary and data model for ToolPartition.

`Action` values are the Cedar action ids the policies use (`CLASS::OPERATION`).
`ResourcePattern.kind` is the object kind of the action's class, so each kind
maps to one Cedar entity type: `fs`/`path` is `FsPath`, `net`/`host` is
`NetHost`, `env`/`variable` is `EnvVariable`, and `proc`/`program` is
`ProcProgram` (`DECISIONS.md`, D5).

Names of generated code follow one rule each:

- a partition function is `{tool}__p{k}_{action}`, for example
  `share_doc__p2_fs_read`; `k` starts at 1, the action is written with `_`,
  a partition without accesses uses `none`, and a coarsened partition that
  holds several different accesses uses `mixed` (`DECISIONS.md`, D7);
- a partition parameter is `{source}__{var}`, where `source` is `arg` for an
  original tool argument or `p{k}` for a value produced by partition `k`.
  Before partitions exist, the locator names a value of the tool's own local
  variable `local__{var}`; partitioning renames it to the `p{k}` that last
  assigned it.

A `ResourcePattern` keeps two spellings of one pattern: the manifest text,
literal text plus `@{param}` (`/srv/app/docs/@{arg__name}`), and the Cedar
`like` pattern, where each parameter becomes `*` (`/srv/app/docs/*`). A
manifest of exactly `*` means any resource of the kind: the locator could not
name it, so the partition's grant covers the whole kind (`DECISIONS.md`).

A path manifest ending in `/*` (and not only `*`) is a prefix pattern
(`DECISIONS.md`, D49): literal text and bound values name a directory, and the
rest is unknown. After binding, the selector is the real path of that
directory plus `/*`, and it covers every real path beneath it, so `..` and
symlinks cannot leave the directory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

KINDS: dict[str, str] = {
    "fs": "path",
    "net": "host",
    "env": "variable",
    "proc": "program",
}
"""Object kind of each resource class."""

SOURCES = frozenset({"table", "tracer", "unknown"})
"""Where a `ResourceAccess` was found."""

_SITE = re.compile(r".+:[1-9][0-9]*:[0-9]+")
_PARTITION_SOURCE = re.compile(r"p[1-9][0-9]*")
_PARAMETER = re.compile(r"@\{([A-Za-z_][A-Za-z0-9_]*)\}")
ANY = "*"
"""Manifest and Cedar spelling of an unnamed resource."""
PREFIX = "/*"
"""Ending of a prefix pattern: a known directory and an unknown rest (D49)."""


def is_prefix(text: str) -> bool:
    """Whether a path manifest or selector is a prefix pattern (`dir/*`)."""
    return text != ANY and text.endswith(PREFIX)


class Action(Enum):
    """A resource operation, named by its Cedar action id."""

    FS_READ = "fs::read"
    FS_WRITE = "fs::write"
    FS_DELETE = "fs::delete"
    NET_CONNECT = "net::connect"
    ENV_READ = "env::read"
    PROC_EXEC = "proc::exec"
    UNKNOWN = "unknown"

    @property
    def class_name(self) -> str | None:
        """The resource class (`fs`), or `None` for `UNKNOWN`."""
        return None if self is Action.UNKNOWN else self.value.split("::")[0]

    @property
    def operation(self) -> str | None:
        """The operation within the class (`read`), or `None` for `UNKNOWN`."""
        return None if self is Action.UNKNOWN else self.value.split("::")[1]

    @property
    def kind(self) -> str | None:
        """The object kind its resources have (`path`), or `None`."""
        return None if self.class_name is None else KINDS[self.class_name]

    @property
    def suffix(self) -> str:
        """The action as written in names: `fs::read` becomes `fs_read`."""
        return self.value.replace("::", "_")


def cedar_like(manifest: str) -> str:
    """The Cedar `like` pattern of a manifest pattern: parameters become `*`."""
    text = _PARAMETER.sub("*", manifest)
    while "**" in text:
        text = text.replace("**", "*")
    return text


_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


def host_template(manifest: str) -> str:
    """The host part of a manifest URL or `host[:port]` pattern.

    `https://Share.example.com/@{arg__p}` gives `share.example.com`;
    `@{arg__url}` gives `@{arg__url}`, since the whole URL, host included,
    comes from the parameter. Only literal text can end the authority.
    """
    if manifest == ANY:
        return ANY
    match = _SCHEME.match(manifest)
    text = manifest[match.end() :] if match else manifest
    tokens = re.split(r"(@\{[A-Za-z_][A-Za-z0-9_]*\})", text)
    authority = []
    for token in tokens:
        if _PARAMETER.fullmatch(token):
            authority.append(token)
            continue
        cut = min((i for i in (token.find(c) for c in "/?#") if i >= 0), default=-1)
        if cut >= 0:
            authority.append(token[:cut])
            break
        authority.append(token)
    host = "".join(authority)
    userinfo = [m.end() for m in re.finditer(r"@(?!\{)", host)]
    if userinfo:
        host = host[userinfo[-1] :]
    host = re.sub(r":[0-9]*$", "", host)
    host = re.sub(r"\[|\]", "", host)
    pieces = re.split(r"(@\{[A-Za-z_][A-Za-z0-9_]*\})", host)
    host = "".join(p if _PARAMETER.fullmatch(p) else p.lower() for p in pieces)
    return host.rstrip(".") or ANY


def cedar_like_for(kind: str, manifest: str) -> str:
    """The Cedar pattern for a manifest pattern of `kind`; hosts use the host."""
    return cedar_like(host_template(manifest) if kind == "host" else manifest)


def prefix_before(manifest: str, names: set[str] | frozenset[str]) -> str | None:
    """The prefix pattern of a path manifest up to the first of `names` (D49).

    The text before the first `@{name}` in `names` is cut back to its last
    `/`; `/home/@{arg__u}/@{local__f}` with `local__f` gives
    `/home/@{arg__u}/*`. Returns `None` when nothing but `/` would be left.
    """
    cut = len(manifest)
    for match in _PARAMETER.finditer(manifest):
        if match.group(1) in names:
            cut = match.start()
            break
    else:
        return None
    head = manifest[:cut]
    slash = head.rfind("/")
    if slash < 0:
        return None
    head = head[: slash + 1]
    if not head.strip("/"):
        return None
    return head.rstrip("/") + PREFIX


def manifest_parameters(manifest: str) -> tuple[str, ...]:
    """The parameter names a manifest pattern binds, in order, without repeats."""
    return tuple(dict.fromkeys(_PARAMETER.findall(manifest)))


@dataclass(frozen=True)
class ResourcePattern:
    """The resources one access can reach, in manifest and Cedar spelling.

    `manifest` is literal text plus `@{param}`, or `*`. `cedar_like` must be
    `cedar_like_for(kind, manifest)`: the manifest with parameters as `*`, and
    for hosts only the host part of the URL. It is stored so the two
    spellings travel together. `arg_bound` is true if any part of the resource comes from a
    tool argument, directly or through earlier partitions.
    """

    kind: str
    manifest: str
    cedar_like: str
    arg_bound: bool

    def __post_init__(self) -> None:
        if self.kind not in KINDS.values():
            raise ValueError(f"unknown resource kind: {self.kind!r}")
        if not isinstance(self.manifest, str) or not self.manifest:
            raise ValueError("manifest pattern must be a non-empty string")
        if any(ch.isspace() or ord(ch) < 32 for ch in self.manifest):
            raise ValueError("manifest pattern must not contain whitespace")
        rest = _PARAMETER.sub("", self.manifest)
        if "@{" in rest or "}" in rest:
            raise ValueError(f"malformed manifest pattern: {self.manifest!r}")
        for name in self.parameters:
            split_parameter_name(name)
        if self.cedar_like != cedar_like_for(self.kind, self.manifest):
            raise ValueError(
                f"cedar_like {self.cedar_like!r} does not match manifest "
                f"{self.manifest!r}"
            )
        if not isinstance(self.arg_bound, bool):
            raise TypeError("arg_bound must be a bool")

    @classmethod
    def of(cls, kind: str, manifest: str, arg_bound: bool | None = None):
        """Build a pattern, deriving `cedar_like` and, if omitted, `arg_bound`."""
        if arg_bound is None:
            arg_bound = any(
                name.startswith("arg__") for name in manifest_parameters(manifest)
            )
        return cls(kind, manifest, cedar_like_for(kind, manifest), arg_bound)

    @property
    def parameters(self) -> tuple[str, ...]:
        """Parameter names bound in the manifest pattern."""
        return manifest_parameters(self.manifest)

    @property
    def unnamed(self) -> bool:
        """True for `*`: any resource of the kind."""
        return self.manifest == ANY

    @property
    def prefix(self) -> bool:
        """True for a path prefix pattern, `dir/*` (D49)."""
        return self.kind == "path" and is_prefix(self.manifest)


@dataclass(frozen=True)
class ResourceAccess:
    """One place in a tool's code that touches a resource.

    `site` is `path/to/file.py:LINE:COL`. `pattern` is `None` only for
    `Action.UNKNOWN`, such as a call to `eval`, which names no resource.
    `inputs_used` lists the parameter names (`arg__name`, `p1__url`,
    `local__url`) whose values flow into the resource.
    """

    site: str
    function: str
    action: Action
    pattern: ResourcePattern | None
    source: str
    inputs_used: tuple[str, ...] = ()
    expanded: str | None = field(default=None, compare=False)
    """The manifest with the entry function's locals replaced by their own
    values where known (`@{local__a}/@{local__b}` for `@{local__p}`), so
    partitioning can keep a prefix when one of them is assigned in the
    access's own partition (D49)."""

    def __post_init__(self) -> None:
        if not _SITE.fullmatch(self.site):
            raise ValueError(f"site must be FILE:LINE:COL, got {self.site!r}")
        if not self.function:
            raise ValueError("function must be a non-empty qualified name")
        if not isinstance(self.action, Action):
            raise TypeError("action must be an Action")
        if self.source not in SOURCES:
            raise ValueError(f"unknown access source: {self.source!r}")
        if not isinstance(self.inputs_used, tuple):
            raise ValueError("inputs_used must be a tuple of parameter names")
        for name in self.inputs_used:
            split_parameter_name(name)
        if self.action is Action.UNKNOWN:
            if self.pattern is not None:
                raise ValueError("an UNKNOWN access names no resource pattern")
            return
        if self.pattern is None:
            raise ValueError(f"{self.action.value} needs a resource pattern")
        if self.pattern.kind != self.action.kind:
            raise ValueError(
                f"{self.action.value} needs a {self.action.kind!r} pattern, "
                f"got {self.pattern.kind!r}"
            )

    @property
    def grant(self) -> tuple[Action, ResourcePattern | None]:
        """The `(action, pattern)` pair a partition groups by."""
        return (self.action, self.pattern)

    @property
    def line(self) -> int:
        """The source line of the site."""
        return int(self.site.rsplit(":", 2)[1])


def partition_suffix(
    accesses: list[ResourceAccess] | tuple[ResourceAccess, ...],
) -> str:
    """The name suffix for a partition holding `accesses`.

    No accesses give `none`; accesses that all share one `(action, pattern)`
    give that action (`fs_read`); several different ones give `mixed`.
    """
    grants = {access.grant for access in accesses}
    if not grants:
        return "none"
    if len(grants) > 1:
        return "mixed"
    ((action, _),) = grants
    return action.suffix


def partition_id(tool: str, index: int, suffix: str) -> str:
    """`{tool}__p{k}_{suffix}`, for example `share_doc__p2_fs_read`."""
    if not isinstance(tool, str) or not tool.isidentifier():
        raise ValueError(f"tool name must be an identifier, got {tool!r}")
    # Index 0 is the tool's own decorators around the body (D60).
    if not isinstance(index, int) or isinstance(index, bool) or index < 0:
        raise ValueError(f"partition index must be an int >= 0, got {index!r}")
    allowed = {"none", "mixed"} | {action.suffix for action in Action}
    if suffix not in allowed:
        raise ValueError(f"unknown partition suffix: {suffix!r}")
    return f"{tool}__p{index}_{suffix}"


def parameter_name(source: str, var: str) -> str:
    """`{source}__{var}`: `arg__name`, or `p2__token` for partition 2's value.

    `local` is the locator's name for a local variable before partitioning.
    """
    if source not in ("arg", "local") and not _PARTITION_SOURCE.fullmatch(source):
        raise ValueError(f"source must be 'arg', 'local' or 'p<k>', got {source!r}")
    if not isinstance(var, str) or not var.isidentifier():
        raise ValueError(f"variable must be an identifier, got {var!r}")
    return f"{source}__{var}"


def split_parameter_name(name: str) -> tuple[str, str]:
    """Invert `parameter_name`: `p2__token` gives `("p2", "token")`."""
    source, sep, var = name.partition("__")
    if not sep:
        raise ValueError(f"not a partition parameter name: {name!r}")
    parameter_name(source, var)  # validates both parts
    return source, var


@dataclass
class Partition:
    """A run of statements that needs at most one `(action, pattern)` grant.

    `action` and `pattern` are `None` for a partition without accesses, and
    for a coarsened partition that holds several different accesses; the
    latter must say why in `coarsened`. `stmt_span` is the first and last
    line in the original source.
    """

    id: str
    index: int
    action: Action | None
    pattern: ResourcePattern | None
    stmt_span: tuple[int, int]
    accesses: list[ResourceAccess] = field(default_factory=list)
    coarsened: str | None = None

    def __post_init__(self) -> None:
        first, last = self.stmt_span
        if self.index == 0:
            # The tool's own decorators (D60): no statements of the body, one
            # mixed grant whatever its accesses are.
            if (
                self.stmt_span != (0, 0)
                or self.coarsened != "decorator"
                or not self.id.endswith("__p0_mixed")
            ):
                raise ValueError(f"bad decorator partition: {self.id!r}")
            return
        if not 1 <= first <= last:
            raise ValueError(f"bad statement span: {self.stmt_span!r}")
        suffix = partition_suffix(self.accesses)
        tool, sep, _ = self.id.rpartition("__p")
        if not sep or partition_id(tool, self.index, suffix) != self.id:
            raise ValueError(
                f"partition id {self.id!r} does not match index {self.index} "
                f"and accesses ({suffix})"
            )
        if suffix == "mixed":
            if not self.coarsened:
                raise ValueError("a partition with several grants must be coarsened")
            if self.action is not None or self.pattern is not None:
                raise ValueError("a mixed partition has no single action or pattern")
        elif suffix == "none":
            if self.action is not None or self.pattern is not None:
                raise ValueError("a partition without accesses has no action")
        elif (self.action, self.pattern) != self.accesses[0].grant:
            raise ValueError("action and pattern must match the partition's accesses")

    @property
    def tool(self) -> str:
        """The tool name the id starts with."""
        return self.id.rpartition("__p")[0]

    @property
    def privileged(self) -> bool:
        """True if the partition touches any resource."""
        return bool(self.accesses)

    @property
    def grants(self) -> frozenset[tuple[Action, ResourcePattern | None]]:
        """The distinct `(action, pattern)` pairs of its accesses."""
        return frozenset(access.grant for access in self.accesses)


__all__ = [
    "ANY",
    "PREFIX",
    "is_prefix",
    "prefix_before",
    "KINDS",
    "SOURCES",
    "Action",
    "Partition",
    "ResourceAccess",
    "ResourcePattern",
    "cedar_like",
    "cedar_like_for",
    "host_template",
    "manifest_parameters",
    "parameter_name",
    "partition_id",
    "partition_suffix",
    "split_parameter_name",
]
