"""vulns: pinned dependencies checked against OSV (https://osv.dev).

What is read
    Lockfiles at the repo root, in a `requirements/` directory, and one
    level down in a short fixed list of directories (SUBDIRS):

        uv.lock               [[package]] entries from the PyPI registry
        requirements*.txt     lines with `==` (extras, markers, hashes, and
                              comments are handled; `-r` includes are
                              followed one level, inside the repo only)
        package-lock.json     lockfileVersion 2 and 3 `packages`, version 1
                              `dependencies` (also npm-shrinkwrap.json)
        Cargo.lock            [[package]] entries from crates.io

    Only pinned versions are checked. Nothing is resolved or guessed.

What leaves the machine
    Requests to OSV carry a package name, an ecosystem, and a version, and
    nothing else: no repo name, no owner, no identifying header. Every
    unique (ecosystem, name, version) across the whole fleet is asked about
    once. To keep that promise the following are never sent: the project's
    own package, workspace members, path, git, and URL dependencies,
    anything resolved from a registry other than the public one, and any
    package whose name equals the name of a repo in the fleet.

Findings
    `<ecosystem>/<package>/<advisory id>`   severity from the advisory
        One per (repo, package, advisory). Ecosystem is OSV's spelling:
        PyPI, npm, crates.io. Advisories that are aliases of each other
        (GHSA, CVE, PYSEC, RUSTSEC ids for the same issue) are collapsed
        into one finding; the canonical id is the first GHSA id, else CVE,
        else PYSEC, else RUSTSEC, else the smallest id, chosen from the
        ids and their aliases so the key does not move on the night a
        second database's record starts matching too. It can still move
        when a database adds an alias of a preferred kind afterwards (a
        GHSA id on a record that only had a CVE): a collector has no
        memory, and no rule over a growing alias set stays put. Evidence
        therefore carries every id (`advisory` plus `aliases`), so a
        finding can be recognised under its new key. Severity: the advisory's `database_specific.severity`
        (LOW, MODERATE, HIGH, CRITICAL) when present, else a CVSS v3 base
        score computed from the vector (below 4 low, below 7 medium,
        below 9 high, else critical), else critical for a malicious
        package report (MAL id), else medium. Evidence says which rule
        applied, the installed version(s), `group` ("<ecosystem>/<package>",
        what a report collapses one package's advisories on without
        parsing the key), the fixed version(s) above the installed one, the lockfile(s), whether the package is a direct
        or a transitive dependency when the lockfile can tell, and its
        scope: `dev` true (development-only), false (runtime), or null with
        `scope: unknown`. uv.lock: runtime means reachable from the root
        project's dependencies or extras through the lock's dependency
        edges; reachable only from dependency groups is development; extras
        of the root count as runtime (see parse_uv_lock). package-lock.json:
        npm's own `dev` flag, which npm already computes over the whole
        tree (`devOptional` and `optional` packages count as runtime).
        Cargo.lock and requirements files do not record it: unknown.
    `unpinned`   info
        The repo declares dependencies for an ecosystem but pins none of
        them in a lockfile muster can read, or a requirements file has
        lines without `==` and no uv.lock covers them. Those were not
        checked, and the finding says which files.

Errors
    If OSV cannot be reached or answers badly, one ctx.error with repo None
    is recorded and no vulnerability findings are returned, so the state
    layer leaves old ones as "could not check" instead of resolving them.
    A lockfile that cannot be read or parsed is a ctx.error for that repo.
    So is a file over the size limits (MAX_LOCKFILE_BYTES for lockfiles,
    MAX_TEXT_BYTES for requirements files and manifests), which is skipped
    unparsed, and a repo with more than MAX_PINS_PER_REPO pinned packages,
    of which only that many are checked. An OSV answer over
    OSV_MAX_BATCH_BYTES or OSV_MAX_DETAIL_BYTES is treated as unreachable.

Volume
    A package many versions behind can have dozens of advisories. Each one
    still gets its own finding, because swapping them for a roll-up past
    some count would resolve every individual finding on the night the
    count got worse. Presentation is the report's job: it collapses the
    findings that share a repo and `evidence.group`.
    `lowest_version_with_every_fix` is here for that.

Thresholds (ctx.threshold):
    vulns_max_subdirs      3       one-level-down directories listed per repo
    vulns_dev_cap          "high"  findings for packages the lockfile shows
                                   to be development-only are capped at this
                                   severity, since critical is reserved for
                                   runtime dependencies; unknown scope is
                                   not capped; "" means no cap
    vulns_detail_workers   8       threads fetching advisory details from OSV

API calls per repo: one root listing, up to three more listings, and one
call per lockfile or manifest read. Usually two to five.
"""

from __future__ import annotations

import json
import posixpath
import re
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpx

from muster.gh import GHError
from muster.models import SEVERITIES, Finding, Repo, severity_rank

if TYPE_CHECKING:
    from muster.collectors import Context

NAME = "vulns"

OSV_API = "https://api.osv.dev"
OSV_BATCH_SIZE = 1000
OSV_ATTEMPTS = 2
OSV_RETRY_DELAY = 1.0  # seconds; tests set this to 0
OSV_MAX_PAGES = 5
# Answers are read up to these sizes and no further. A real querybatch
# answer is ids and dates (well under 1 MB for a full batch); the largest
# advisories are a few hundred kB.
OSV_MAX_BATCH_BYTES = 32_000_000
OSV_MAX_DETAIL_BYTES = 8_000_000

# Files larger than these are not parsed. The largest lockfile in a 45-repo
# fleet was a 630 kB uv.lock; package-lock.json files of a few MB exist.
MAX_LOCKFILE_BYTES = 16_000_000
MAX_TEXT_BYTES = 2_000_000  # requirements files and manifests
MAX_REQ_SPEC_CHARS = 500  # a longer requirement line is not a pin
MAX_PINS_PER_REPO = 20_000  # distinct packages

PYPI = "PyPI"
NPM = "npm"
CRATES = "crates.io"

# One level down, in this order, when the root listing shows them.
SUBDIRS = ("backend", "frontend", "server", "client", "web", "api", "app", "ui")

# Lockfiles that pin versions in a format this collector does not read.
UNSUPPORTED_LOCKS = {
    "poetry.lock": PYPI,
    "Pipfile.lock": PYPI,
    "pdm.lock": PYPI,
    "yarn.lock": NPM,
    "pnpm-lock.yaml": NPM,
    "bun.lock": NPM,
    "bun.lockb": NPM,
}

_REQ_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*"
    r"(?:\[[^\]]*\])?\s*"
    r"===?\s*(?P<version>[A-Za-z0-9][A-Za-z0-9._+!-]*)\s*$"
)
_REQ_HASH = re.compile(r"\s--hash[=\s]\S+")
_REQ_INCLUDE = re.compile(r"^(?:-r|--requirement)(?:\s+|=)(?P<path>\S+)")
_REQ_INDEX = re.compile(r"^(?:-i|--index-url)(?:\s+|=)(?P<url>\S+)")
_VERSION_PREFIX = re.compile(r"^[vV]?(\d+(?:\.\d+)*)")
_NPM_PUBLIC = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
_CARGO_PUBLIC = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)
_ID_ORDER = ("GHSA-", "CVE-", "PYSEC-", "RUSTSEC-")


class OSVError(Exception):
    pass


# -- pinned packages ---------------------------------------------------------


@dataclass(frozen=True)
class Pin:
    ecosystem: str
    name: str
    version: str
    direct: bool | None = None  # None: the lockfile format cannot tell
    # True: only development installs pull it in. False: runtime. None: the
    # lockfile does not say (requirements files, Cargo.lock) or it could not
    # be worked out; never treated as development.
    dev: bool | None = None

    @property
    def query(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_pypi_registry(url: Any) -> bool:
    return isinstance(url, str) and bool(
        re.match(r"^https://(pypi\.org|files\.pythonhosted\.org)/", url)
    )


def _uv_extra(name: Any) -> str:
    return normalize_pypi(str(name))


def parse_uv_lock(text: str) -> list[Pin]:
    """Registry packages in a uv.lock. Raises ValueError on bad TOML.

    uv.lock is a graph. Each [[package]] lists its own `dependencies` (edges
    to other entries, each optionally switching on `extra`s of its target),
    `[package.optional-dependencies]` (the edges an extra adds), and, on
    project entries, `[package.dev-dependencies]` (dependency groups). A
    package is runtime only when it can be reached from a root project's
    `dependencies` or extras along those edges; one reached only from
    dependency groups is development-only, however deep it sits. The roots
    are the workspace members named in `[manifest] members`, or without that
    table the entries with a `virtual` or `editable` source. A lock for a
    project-less root keeps its requirements under `[manifest]` instead.

    Extras of a root project count as runtime: they are published install
    options (`pip install project[extra]`), and treating them as development
    would cap a finding that may be shipping. The dev cap is therefore only
    applied to what is provably reachable from dependency groups alone.

    When no root can be identified, or a package is reachable from none,
    `direct` and `dev` are None (unknown) instead of a guess.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"not valid TOML: {exc}") from exc
    packages = [p for p in data.get("package", []) if isinstance(p, dict)]

    by_name: dict[str, list[int]] = {}
    for index, package in enumerate(packages):
        if package.get("name"):
            by_name.setdefault(normalize_pypi(str(package["name"])), []).append(index)

    def local(package: dict[str, Any]) -> bool:
        source = package.get("source")
        return isinstance(source, dict) and ("virtual" in source or "editable" in source)

    manifest = data.get("manifest") if isinstance(data.get("manifest"), dict) else {}
    members = manifest.get("members")
    if isinstance(members, list) and members:
        names = {normalize_pypi(str(m)) for m in members}
        roots = [
            i
            for i, p in enumerate(packages)
            if normalize_pypi(str(p.get("name") or "")) in names
            and not _is_pypi_registry((p.get("source") or {}).get("registry"))
        ]
    else:
        roots = [i for i, p in enumerate(packages) if local(p)]

    def targets(dep: Any) -> list[tuple[int, str | None]]:
        """(package index, extra or None) nodes one dependency edge leads to."""
        if not isinstance(dep, dict) or not dep.get("name"):
            return []
        found = by_name.get(normalize_pypi(str(dep["name"])), [])
        # A forked resolution pins one name at several versions; the edge
        # says which. Without a version (or a match) take them all.
        exact = [i for i in found if str(packages[i].get("version")) == str(dep.get("version"))]
        extras = dep.get("extra") if isinstance(dep.get("extra"), list) else []
        return [
            (i, extra)
            for i in (exact or found)
            for extra in (None, *(_uv_extra(e) for e in extras))
        ]

    def edges(index: int, extra: str | None) -> list[Any]:
        package = packages[index]
        if extra is None:
            deps = package.get("dependencies")
        else:
            optional = package.get("optional-dependencies")
            optional = optional if isinstance(optional, dict) else {}
            deps = next((v for k, v in optional.items() if _uv_extra(k) == extra), None)
        return deps if isinstance(deps, list) else []

    def groups(table: Any) -> list[Any]:
        if not isinstance(table, dict):
            return []
        return [dep for deps in table.values() if isinstance(deps, list) for dep in deps]

    def reach(seeds: list[Any]) -> set[int]:
        stack = [node for dep in seeds for node in targets(dep)]
        seen: set[tuple[int, str | None]] = set()
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            stack.extend(t for dep in edges(*node) for t in targets(dep))
        return {index for index, _ in seen}

    runtime_seeds: list[Any] = []
    dev_seeds: list[Any] = []
    for index in roots:
        package = packages[index]
        if isinstance(package.get("dependencies"), list):
            runtime_seeds += package["dependencies"]
        runtime_seeds += groups(package.get("optional-dependencies"))
        dev_seeds += groups(package.get("dev-dependencies"))
    if isinstance(manifest.get("requirements"), list):
        runtime_seeds += manifest["requirements"]
    dev_seeds += groups(manifest.get("dependency-groups"))

    known = bool(roots or runtime_seeds or dev_seeds)
    runtime = reach(runtime_seeds)
    dev_only = reach(dev_seeds) - runtime
    direct = {i for dep in runtime_seeds + dev_seeds for i, _ in targets(dep)}

    pins: list[Pin] = []
    for index, package in enumerate(packages):
        source = package.get("source") or {}
        name, version = package.get("name"), package.get("version")
        if not name or not version or not _is_pypi_registry(source.get("registry")):
            continue
        dev: bool | None = None
        if index in runtime:
            dev = False
        elif index in dev_only:
            dev = True
        pins.append(
            Pin(
                PYPI,
                normalize_pypi(str(name)),
                str(version),
                direct=(index in direct) if known else None,
                dev=dev,
            )
        )
    return pins


@dataclass
class Requirements:
    pins: list[Pin] = field(default_factory=list)
    declared: int = 0  # requirement lines, pinned or not
    includes: list[str] = field(default_factory=list)
    private_index: bool = False


def parse_requirements(text: str) -> Requirements:
    """Pinned lines of a requirements file. Includes are returned, not read."""
    result = Requirements()
    logical: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        logical.append(buffer + line)
        buffer = ""
    if buffer:
        logical.append(buffer)

    for raw in logical:
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        include = _REQ_INCLUDE.match(line)
        if include:
            result.includes.append(include.group("path"))
            continue
        index = _REQ_INDEX.match(line)
        if index:
            if not _is_pypi_registry(index.group("url")):
                result.private_index = True
            continue
        if line.startswith("-"):
            continue  # -e, -c, --extra-index-url, --find-links, and friends
        result.declared += 1
        line = _REQ_HASH.sub("", line + " ").strip()
        # Single spaces only: _REQ_LINE has adjacent optional-whitespace
        # groups, which backtrack quadratically over a long run of blanks.
        spec = " ".join(line.split(";", 1)[0].split())
        if "@" in spec or "://" in spec or len(spec) > MAX_REQ_SPEC_CHARS:
            continue  # direct URL or VCS reference, or nothing a pin looks like
        match = _REQ_LINE.match(spec)
        if not match or "*" in match.group("version"):
            continue
        result.pins.append(Pin(PYPI, normalize_pypi(match.group("name")), match.group("version")))
    if result.private_index:
        result.pins = []
    return result


def _npm_public(resolved: Any) -> bool:
    # npm omits `resolved` for bundled packages; those still came from the
    # public registry as part of their parent.
    return resolved is None or (isinstance(resolved, str) and resolved.startswith(_NPM_PUBLIC))


def parse_package_lock(text: str) -> list[Pin]:
    """Registry packages in a package-lock.json (v1, v2, or v3)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")  # noqa: TRY004
    pins: dict[tuple[str, str], Pin] = {}

    def add(name: str, version: Any, direct: bool | None, dev: bool) -> None:
        if not isinstance(version, str) or not re.match(r"^\d", version):
            return  # git, file, or alias specifiers are not registry versions
        key = (name, version)
        old = pins.get(key)
        if old is not None:
            # Seen twice: direct if either is, dev only if both are.
            direct = None if direct is None and old.direct is None else bool(direct or old.direct)
            dev = dev and old.dev
        pins[key] = Pin(NPM, name, version, direct=direct, dev=dev)

    packages = data.get("packages")
    if isinstance(packages, dict):
        root = packages.get("") if isinstance(packages.get(""), dict) else {}
        declared: set[str] = set()
        for group in ("dependencies", "devDependencies", "optionalDependencies"):
            declared |= set((root.get(group) or {}).keys())
        for path, entry in packages.items():
            if not isinstance(entry, dict) or "node_modules/" not in path:
                continue  # the root project and workspace members
            if entry.get("link") or not _npm_public(entry.get("resolved")):
                continue
            tail = path.rsplit("node_modules/", 1)[1]
            name = entry.get("name") or tail
            top_level = path == f"node_modules/{tail}"
            add(
                str(name),
                entry.get("version"),
                top_level and tail in declared,
                bool(entry.get("dev")),
            )
        return list(pins.values())

    def walk(deps: Any) -> None:
        if not isinstance(deps, dict):
            return
        for name, entry in deps.items():
            if not isinstance(entry, dict):
                continue
            if _npm_public(entry.get("resolved")) and not entry.get("bundled"):
                add(str(name), entry.get("version"), None, bool(entry.get("dev")))
            walk(entry.get("dependencies"))

    walk(data.get("dependencies"))
    return list(pins.values())


def parse_cargo_lock(text: str) -> list[Pin]:
    """crates.io packages in a Cargo.lock.

    Cargo.lock merges [dependencies], [dev-dependencies], and
    [build-dependencies] into one list per package, so runtime versus
    development cannot be told from it: `dev` stays None (unknown).
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"not valid TOML: {exc}") from exc
    packages = [p for p in data.get("package", []) if isinstance(p, dict)]
    direct: set[str] = set()
    for package in packages:
        if package.get("source"):
            continue
        for dep in package.get("dependencies", []):
            if isinstance(dep, str) and dep:
                direct.add(dep.split()[0])
    pins = []
    for package in packages:
        name, version, source = package.get("name"), package.get("version"), package.get("source")
        if not name or not version or source not in _CARGO_PUBLIC:
            continue
        pins.append(Pin(CRATES, str(name), str(version), direct=str(name) in direct))
    return pins


# -- reading one repo ----------------------------------------------------------


@dataclass
class _Installed:
    versions: set[str] = field(default_factory=set)
    lockfiles: set[str] = field(default_factory=set)
    direct: bool | None = None
    dev: bool | None = None  # as Pin.dev, combined over every pin of the package


@dataclass
class RepoScan:
    repo: Repo
    # (ecosystem, name) -> what the repo pins
    installed: dict[tuple[str, str], _Installed] = field(default_factory=dict)
    declared: dict[str, list[str]] = field(default_factory=dict)  # ecosystem -> manifests
    unsupported: dict[str, list[str]] = field(default_factory=dict)  # ecosystem -> lockfiles
    lockfiles: list[str] = field(default_factory=list)
    locked: set[str] = field(default_factory=set)  # ecosystems with a real lockfile

    def add(self, pin: Pin, lockfile: str) -> None:
        entry = self.installed.setdefault((pin.ecosystem, pin.name), _Installed())
        # Runtime anywhere wins, then unknown; development only if every pin is.
        if not entry.versions:
            entry.dev = pin.dev
        elif entry.dev is False or pin.dev is False:
            entry.dev = False
        elif entry.dev is None or pin.dev is None:
            entry.dev = None
        entry.versions.add(pin.version)
        entry.lockfiles.add(lockfile)
        if pin.direct is not None:
            entry.direct = bool(entry.direct) or pin.direct

    def pinned_ecosystems(self) -> set[str]:
        return {eco for eco, _ in self.installed}


def _is_requirements(name: str) -> bool:
    lower = name.lower()
    return lower.startswith("requirements") and lower.endswith(".txt")


def _pyproject_declares(text: str) -> bool:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return True  # cannot tell; say unpinned instead of staying silent
    project = data.get("project") or {}
    tool = data.get("tool") or {}
    poetry = dict((tool.get("poetry") or {}).get("dependencies") or {})
    poetry.pop("python", None)
    return bool(
        project.get("dependencies")
        or any((project.get("optional-dependencies") or {}).values())
        or any((data.get("dependency-groups") or {}).values())
        or (tool.get("uv") or {}).get("dev-dependencies")
        or poetry
    )


def _package_json_declares(text: str) -> bool:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return True
    if not isinstance(data, dict):
        return True
    return any(data.get(g) for g in ("dependencies", "devDependencies", "optionalDependencies"))


def _cargo_toml_declares(text: str) -> bool:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return True
    return bool(
        data.get("dependencies")
        or data.get("dev-dependencies")
        or data.get("build-dependencies")
        or (data.get("workspace") or {}).get("dependencies")
    )


# manifest file name -> (ecosystem, "does it declare anything" check or None)
_MANIFESTS: dict[str, tuple[str, Any]] = {
    "pyproject.toml": (PYPI, _pyproject_declares),
    "setup.py": (PYPI, None),
    "setup.cfg": (PYPI, None),
    "Pipfile": (PYPI, None),
    "package.json": (NPM, _package_json_declares),
    "Cargo.toml": (CRATES, _cargo_toml_declares),
}
_LOCK_PARSERS = {
    "uv.lock": parse_uv_lock,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "Cargo.lock": parse_cargo_lock,
}


def pins_in(path: str, text: str) -> list[Pin]:
    """What one lock file or requirements file pins. ValueError if malformed."""
    parser = _LOCK_PARSERS.get(path.rsplit("/", 1)[-1])
    return parser(text) if parser else parse_requirements(text).pins


def scan_repo(ctx: Context, repo: Repo) -> RepoScan:
    """Read one repo's lockfiles. Problems go to ctx.error; never raises GHError."""
    scan = RepoScan(repo)
    gh, ref = ctx.gh, repo.default_branch
    try:
        root = gh.ls(repo.name, "", ref)
    except GHError as exc:
        ctx.error(NAME, repo.name, f"cannot list the repo root: {exc}")
        return scan

    max_subdirs = int(ctx.threshold("vulns_max_subdirs", 3))
    listings: dict[str, list[str]] = {"": root}
    extra = (["requirements"] if "requirements/" in root else []) + [
        d for d in SUBDIRS if f"{d}/" in root
    ]
    for sub in extra[:max_subdirs]:
        try:
            listings[sub] = gh.ls(repo.name, sub, ref)
        except GHError as exc:
            ctx.error(NAME, repo.name, f"cannot list {sub}/: {exc}")

    cache: dict[str, str | None] = {}

    def read(path: str, limit: int = MAX_TEXT_BYTES) -> str | None:
        if path not in cache:
            try:
                cache[path] = gh.file(repo.name, path, ref)
            except GHError as exc:
                ctx.error(NAME, repo.name, f"cannot read {path}: {exc}")
                cache[path] = None
            text = cache[path]
            if text is not None and len(text) > limit:
                ctx.error(NAME, repo.name, f"{path} is over {limit} bytes and was not parsed")
                cache[path] = None
        return cache[path]

    maybe_declared: list[tuple[str, str, Any]] = []  # (ecosystem, path, check)
    for directory, names in listings.items():
        prefix = f"{directory}/" if directory else ""
        for name in names:
            path = prefix + name
            if name in _LOCK_PARSERS:
                text = read(path, MAX_LOCKFILE_BYTES)
                if text is None:
                    continue
                try:
                    pins = _LOCK_PARSERS[name](text)
                except (ValueError, RecursionError) as exc:
                    ctx.error(NAME, repo.name, f"cannot parse {path}: {str(exc) or type(exc).__name__}")
                    continue
                scan.lockfiles.append(path)
                scan.locked.update(pin.ecosystem for pin in pins)
                for pin in pins:
                    scan.add(pin, path)
            elif _is_requirements(name) or (directory == "requirements" and name.endswith(".txt")):
                _read_requirements(scan, read, path)
            elif name in UNSUPPORTED_LOCKS:
                scan.unsupported.setdefault(UNSUPPORTED_LOCKS[name], []).append(path)
            elif name in _MANIFESTS:
                ecosystem, check = _MANIFESTS[name]
                maybe_declared.append((ecosystem, path, check))

    # A manifest only matters when its ecosystem has nothing pinned, and then
    # only if it really declares dependencies (a pyproject.toml that just
    # configures a linter does not).
    pinned = scan.pinned_ecosystems()
    for ecosystem, path, check in maybe_declared:
        if ecosystem in pinned:
            continue
        if check is not None:
            text = read(path)
            if text is None or not check(text):
                continue
        scan.declared.setdefault(ecosystem, []).append(path)
    # A real lockfile covers its whole ecosystem. A requirements file only
    # covers its own lines, so one with loose lines stays listed even when
    # another file pins something.
    for ecosystem in scan.locked:
        scan.declared.pop(ecosystem, None)
    if len(scan.installed) > MAX_PINS_PER_REPO:
        ctx.error(
            NAME,
            repo.name,
            f"{len(scan.installed)} pinned packages, more than the {MAX_PINS_PER_REPO} muster"
            " checks per repo; the rest were not checked",
        )
        for key in sorted(scan.installed)[MAX_PINS_PER_REPO:]:
            del scan.installed[key]
    return scan


def _read_requirements(scan: RepoScan, read: Any, path: str) -> None:
    text = read(path)
    if text is None:
        return
    parsed = parse_requirements(text)
    files = [(path, parsed)]
    for include in parsed.includes:
        target = posixpath.normpath(posixpath.join(posixpath.dirname(path), include))
        if target.startswith(("../", "/")) or target in ("..", ".", path) or "://" in include:
            continue  # outside the repo, or not a file in it
        included = read(target)
        if included is not None:
            files.append((target, parse_requirements(included)))
    for file_path, reqs in files:
        if reqs.private_index:
            note = f"{file_path} (private index)"
            if note not in scan.unsupported.setdefault(PYPI, []):
                scan.unsupported[PYPI].append(note)
            continue
        if reqs.pins and file_path not in scan.lockfiles:
            scan.lockfiles.append(file_path)
        for pin in reqs.pins:
            scan.add(pin, file_path)
        loose = reqs.declared > len(reqs.pins)
        if loose and file_path not in scan.declared.setdefault(PYPI, []):
            scan.declared[PYPI].append(file_path)


# -- OSV -----------------------------------------------------------------------


@dataclass
class _Answer:
    status_code: int
    content: bytes

    def json(self) -> Any:
        return json.loads(self.content)


class OSV:
    """The two OSV calls this collector makes, with an in-run cache."""

    def __init__(self, http: httpx.Client) -> None:
        self.http = http
        self._details: dict[str, dict[str, Any] | None] = {}

    def _request(self, method: str, path: str, body: Any = None, *, limit: int) -> _Answer:
        """One OSV call. The body is read up to `limit` bytes and no further:
        an answer larger than that is not one muster knows how to use."""
        last = "no attempt made"
        for attempt in range(OSV_ATTEMPTS):
            if attempt:
                time.sleep(OSV_RETRY_DELAY)
            try:
                with self.http.stream(method, f"{OSV_API}{path}", json=body) as response:
                    status = response.status_code
                    if status >= 500 or status == 429:
                        last = f"HTTP {status}"
                        continue
                    chunks: list[bytes] = []
                    size = 0
                    for chunk in response.iter_bytes():
                        size += len(chunk)
                        if size > limit:
                            raise OSVError(f"an answer over {limit} bytes; not read")
                        chunks.append(chunk)
            except httpx.HTTPError as exc:
                last = f"{type(exc).__name__}: {exc}"
                continue
            return _Answer(status, b"".join(chunks))
        raise OSVError(last)

    def query(self, packages: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]]:
        """Vulnerability ids for each (ecosystem, name, version)."""
        found: dict[tuple[str, str, str], list[str]] = {p: [] for p in packages}
        pending: list[tuple[tuple[str, str, str], str | None]] = [(p, None) for p in packages]
        for _ in range(OSV_MAX_PAGES):
            if not pending:
                break
            following: list[tuple[tuple[str, str, str], str | None]] = []
            for start in range(0, len(pending), OSV_BATCH_SIZE):
                chunk = pending[start : start + OSV_BATCH_SIZE]
                queries = []
                for (ecosystem, name, version), token in chunk:
                    query: dict[str, Any] = {
                        "package": {"name": name, "ecosystem": ecosystem},
                        "version": version,
                    }
                    if token:
                        query["page_token"] = token
                    queries.append(query)
                response = self._request(
                    "POST", "/v1/querybatch", {"queries": queries}, limit=OSV_MAX_BATCH_BYTES
                )
                if response.status_code != 200:
                    raise OSVError(f"querybatch answered HTTP {response.status_code}")
                try:
                    results = response.json().get("results")
                except (ValueError, AttributeError, RecursionError) as exc:
                    raise OSVError("querybatch answered with something that is not JSON") from exc
                if not isinstance(results, list) or len(results) != len(chunk):
                    raise OSVError("querybatch answer does not line up with the queries")
                for (package, _), result in zip(chunk, results, strict=True):
                    result = result or {}
                    for vuln in result.get("vulns") or []:
                        if isinstance(vuln, dict) and vuln.get("id"):
                            found[package].append(str(vuln["id"]))
                    if result.get("next_page_token"):
                        following.append((package, str(result["next_page_token"])))
            pending = following
        return found

    def detail(self, vuln_id: str) -> dict[str, Any] | None:
        """Full advisory, or None when OSV has no record under that id."""
        if vuln_id in self._details:
            return self._details[vuln_id]
        if not re.match(r"^[A-Za-z0-9._:-]+$", vuln_id):
            raise OSVError("OSV returned an advisory id with unexpected characters")
        response = self._request("GET", f"/v1/vulns/{vuln_id}", limit=OSV_MAX_DETAIL_BYTES)
        if response.status_code == 404:
            detail = None
        elif response.status_code != 200:
            raise OSVError(f"advisory lookup answered HTTP {response.status_code}")
        else:
            try:
                detail = response.json()
            except (ValueError, RecursionError) as exc:
                raise OSVError("advisory lookup answered with something that is not JSON") from exc
            if not isinstance(detail, dict):
                detail = None
        self._details[vuln_id] = detail
        return detail

    def details(self, vuln_ids: list[str], workers: int) -> dict[str, dict[str, Any] | None]:
        if not vuln_ids:
            return {}
        with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as pool:
            return dict(zip(vuln_ids, pool.map(self.detail, vuln_ids), strict=True))


# -- advisories ------------------------------------------------------------------

_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS3_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}


def _roundup(value: float) -> float:
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (scaled // 10000 + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Base score of a CVSS 3.0 or 3.1 vector; None for anything else."""
    parts = vector.strip().split("/")
    if not parts or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics = dict(p.split(":", 1) for p in parts[1:] if ":" in p)
    try:
        scope = metrics["S"]
        weights = {k: _CVSS3[k][metrics[k]] for k in _CVSS3}
        privileges = _CVSS3_PR[scope][metrics["PR"]]
    except KeyError:
        return None
    iss = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + exploitability, 10))
    return _roundup(min(1.08 * (impact + exploitability), 10))


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


_LABELS = {
    "LOW": "low",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}


def _advisory_score(advisory: dict[str, Any]) -> float | None:
    entries = list(advisory.get("severity") or [])
    for affected in advisory.get("affected") or []:
        if isinstance(affected, dict):
            entries.extend(affected.get("severity") or [])
    best: float | None = None
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw = str(entry.get("score") or "")
        score = cvss3_base_score(raw)
        if score is None:
            try:
                score = float(raw)
            except ValueError:
                continue
            if not 0.0 <= score <= 10.0:
                continue
        best = score if best is None else max(best, score)
    return best


def advisory_severity(advisories: list[dict[str, Any]]) -> tuple[str, str, float | None]:
    """(severity, which rule decided it, CVSS score if one was computed)
    for a group of advisories that are aliases of one another."""
    labels = []
    for advisory in advisories:
        label = str((advisory.get("database_specific") or {}).get("severity") or "").upper()
        if label in _LABELS:
            labels.append(_LABELS[label])
    scores = [s for s in (_advisory_score(a) for a in advisories) if s is not None]
    score = max(scores) if scores else None
    if labels:
        return max(labels, key=severity_rank), "advisory", score
    if score is not None:
        return severity_from_score(score), "cvss", score
    if any(str(a.get("id", "")).startswith("MAL-") for a in advisories):
        return "critical", "malicious-package", None
    return "medium", "default", None


def canonical_id(ids: set[str]) -> str:
    for prefix in _ID_ORDER:
        matching = sorted(i for i in ids if i.startswith(prefix))
        if matching:
            return matching[0]
    return min(ids)


def group_aliases(
    vuln_ids: list[str], details: dict[str, dict[str, Any] | None]
) -> list[tuple[str, list[str], list[str]]]:
    """Collapse ids that name the same issue.

    Returns (canonical id, ids OSV returned in the group, every other alias),
    sorted by canonical id.
    """
    parent: dict[str, str] = {}

    def find(item: str) -> str:
        parent.setdefault(item, item)
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for vuln_id in vuln_ids:
        find(vuln_id)
        for alias in (details.get(vuln_id) or {}).get("aliases") or []:
            if isinstance(alias, str) and alias:
                parent[find(alias)] = find(vuln_id)

    groups: dict[str, set[str]] = {}
    for item in parent:
        groups.setdefault(find(item), set()).add(item)
    result = []
    for members in groups.values():
        returned = sorted(m for m in members if m in vuln_ids)
        if not returned:
            continue
        canonical = canonical_id(members)
        result.append((canonical, returned, sorted(members - {canonical})))
    return sorted(result)


def version_tuple(version: str) -> tuple[int, ...] | None:
    match = _VERSION_PREFIX.match(version)
    return tuple(int(p) for p in match.group(1).split(".")) if match else None


def fixed_versions(
    advisories: list[dict[str, Any]], ecosystem: str, name: str, installed: list[str]
) -> list[str]:
    """Fixed versions the advisories give for this package, limited to those
    above the lowest installed version when the versions can be compared."""
    fixed: set[str] = set()
    for advisory in advisories:
        for affected in advisory.get("affected") or []:
            package = (affected or {}).get("package") or {}
            if package.get("ecosystem") != ecosystem:
                continue
            affected_name = str(package.get("name") or "")
            if ecosystem == PYPI:
                affected_name = normalize_pypi(affected_name)
            if affected_name != name:
                continue
            for version_range in affected.get("ranges") or []:
                if (version_range or {}).get("type") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                for event in version_range.get("events") or []:
                    if isinstance(event, dict) and event.get("fixed"):
                        fixed.add(str(event["fixed"]))
    floors = [t for t in (version_tuple(v) for v in installed) if t is not None]
    if floors and len(floors) == len(installed):
        floor = min(floors)
        above = {f for f in fixed if (version_tuple(f) or (10**9,)) > floor}
        fixed = above or fixed
    return sorted(fixed, key=lambda v: (version_tuple(v) or (10**9,), v))


# -- findings ----------------------------------------------------------------------


def _advisory_url(canonical: str, returned: list[str]) -> str:
    if canonical.startswith("GHSA-"):
        return f"https://github.com/advisories/{canonical}"
    return f"https://osv.dev/vulnerability/{canonical if canonical in returned else returned[0]}"


def _clip(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def lowest_version_with_every_fix(fix_lists: list[list[str]]) -> str | None:
    """The lowest fixed version that carries the fix for every advisory.

    A candidate covers an advisory when the advisory has a fix at or below
    it on the same release line (same first number), or when the candidate
    is past every fix the advisory lists. None when versions do not compare
    or no single listed version covers them all.
    """
    parsed: list[list[tuple[int, ...]]] = []
    for fixes in fix_lists:
        tuples = [version_tuple(f) for f in fixes]
        if any(t is None for t in tuples):
            return None
        parsed.append([t for t in tuples if t is not None])
    candidates = sorted(
        {f for fixes in fix_lists for f in fixes}, key=lambda v: (version_tuple(v) or (), v)
    )
    for candidate in candidates:
        version = version_tuple(candidate) or ()
        if all(
            any(f[0] == version[0] and f <= version for f in fixes) or version >= max(fixes)
            for fixes in parsed
        ):
            return candidate
    return None


def _vuln_findings(
    ctx: Context,
    scan: RepoScan,
    vulns: dict[tuple[str, str, str], list[str]],
    details: dict[str, dict[str, Any] | None],
) -> list[Finding]:
    cap = str(ctx.threshold("vulns_dev_cap", "high") or "")
    findings: list[Finding] = []
    for (ecosystem, name), installed in sorted(scan.installed.items()):
        # advisory id -> the installed versions it affects
        affected_versions: dict[str, set[str]] = {}
        for version in installed.versions:
            for vuln_id in vulns.get((ecosystem, name, version), []):
                affected_versions.setdefault(vuln_id, set()).add(version)
        if not affected_versions:
            continue
        live = [i for i in sorted(affected_versions) if not (details.get(i) or {}).get("withdrawn")]
        lockfiles = sorted(installed.lockfiles)
        relation = {True: "direct", False: "transitive", None: "unknown"}[installed.direct]
        where = f"Pinned in {', '.join(lockfiles)}"
        if relation != "unknown":
            where += f" as a {relation}{' development' if installed.dev else ''} dependency"
        where += "."
        common: dict[str, Any] = {
            "package": name,
            "ecosystem": ecosystem,
            "group": f"{ecosystem}/{name}",
            "lockfiles": lockfiles,
            "dependency": relation,
            "dev": installed.dev,
            "scope": {True: "development", False: "runtime", None: "unknown"}[installed.dev],
        }

        records: list[dict[str, Any]] = []
        for canonical, returned, aliases in group_aliases(live, details):
            advisories = [details[i] for i in returned if details.get(i)]
            versions = sorted(
                set().union(*(affected_versions[i] for i in returned)),
                key=lambda v: (version_tuple(v) or (), v),
            )
            severity, source, score = advisory_severity(advisories)
            record: dict[str, Any] = {
                "advisory": canonical,
                "severity": severity,
                "installed": versions,
                "fixed": fixed_versions(advisories, ecosystem, name, versions),
                "aliases": aliases,
                "osv_ids": returned,
                "summary": next(
                    (_clip(str(a["summary"]), 200) for a in advisories if a.get("summary")), ""
                )
                or next(
                    (_clip(str(a["details"]), 200) for a in advisories if a.get("details")), ""
                ),
                "severity_source": source,
            }
            if score is not None:
                record["cvss_score"] = score
            if installed.dev and cap in SEVERITIES and severity_rank(severity) > severity_rank(cap):
                record["severity_before_dev_cap"] = severity
                record["severity"] = cap
            records.append(record)
        for record in records:
            canonical, fixed = record["advisory"], record["fixed"]
            detail = where
            if fixed:
                detail += f" Fixed in {', '.join(fixed)}."
            else:
                detail += " The advisory lists no fixed version."
            others = [a for a in record["aliases"] if a.startswith(("CVE-", "GHSA-"))][:3]
            if others:
                detail += f" Also known as {', '.join(others)}."
            findings.append(
                Finding(
                    collector=NAME,
                    repo=scan.repo.name,
                    key=f"{ecosystem}/{name}/{canonical}",
                    severity=record["severity"],
                    title=_clip(
                        f"{name} {', '.join(record['installed'])}: "
                        f"{record['summary'] or 'known vulnerability'} ({canonical})",
                        160,
                    ),
                    detail=detail,
                    evidence={**common, **{k: v for k, v in record.items() if k != "severity"}},
                    url=_advisory_url(canonical, record["osv_ids"]),
                )
            )
    return findings


def _unpinned_finding(ctx: Context, scan: RepoScan) -> Finding | None:
    pinned = scan.pinned_ecosystems()
    declared = {e for e, paths in scan.declared.items() if paths}
    ecosystems = sorted(declared | (set(scan.unsupported) - pinned))
    if not ecosystems:
        return None
    manifests = sorted(p for e in ecosystems for p in scan.declared.get(e, []))
    unsupported = sorted(p for e in ecosystems for p in scan.unsupported.get(e, []))
    partial = sorted(set(ecosystems) & pinned)
    if unsupported and not manifests:
        title = "Dependencies locked in a format that is not read, not checked"
    elif len(partial) == len(ecosystems):
        title = "Some dependencies not pinned, not checked"
    else:
        title = "Dependencies not pinned, not checked"
    title += f" ({', '.join(ecosystems)})"
    parts = []
    if manifests:
        parts.append(
            f"{', '.join(manifests[:4])} declare{'s' if len(manifests) == 1 else ''} "
            "dependencies without exact versions and no lockfile covers them."
        )
    if unsupported:
        parts.append(f"{', '.join(unsupported[:4])} could not be read by this collector.")
    parts.append("Those dependencies were not checked for known vulnerabilities.")
    return Finding(
        collector=NAME,
        repo=scan.repo.name,
        key="unpinned",
        severity="info",
        title=title,
        detail=" ".join(parts),
        evidence={
            "ecosystems": ecosystems,
            "manifests": manifests,
            "unsupported_lockfiles": unsupported,
            "checked_ecosystems": sorted(pinned - set(partial)),
            "partly_checked_ecosystems": partial,
        },
        url=ctx.repo_url(scan.repo.name),
    )


def _safe_scan(ctx: Context, repo: Repo) -> RepoScan:
    try:
        return scan_repo(ctx, repo)
    except Exception as exc:  # noqa: BLE001 - one odd repo must not lose the rest
        ctx.error(NAME, repo.name, f"{type(exc).__name__}: {exc}")
        return RepoScan(repo)


def collect(ctx: Context) -> list[Finding]:
    repos = list(ctx.repos)
    if not repos:
        return []
    workers = max(1, min(int(ctx.config.workers), 16))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        scans = list(pool.map(lambda repo: _safe_scan(ctx, repo), repos))

    findings = [f for f in (_unpinned_finding(ctx, scan) for scan in scans) if f is not None]

    # Never ask OSV about a package that shares its name with a repo: the
    # name would say something about the fleet.
    fleet = {normalize_pypi(repo.name) for repo in repos}
    for scan in scans:
        for key in [k for k in scan.installed if normalize_pypi(k[1]) in fleet]:
            del scan.installed[key]

    unique = sorted(
        {
            (ecosystem, name, version)
            for scan in scans
            for (ecosystem, name), installed in scan.installed.items()
            for version in installed.versions
        }
    )
    if not unique:
        return findings

    own_http = ctx.http is None
    http = ctx.http or httpx.Client(timeout=30.0)
    try:
        osv = OSV(http)
        vulns = osv.query(unique)
        vuln_ids = sorted({i for ids in vulns.values() for i in ids})
        details = osv.details(vuln_ids, int(ctx.threshold("vulns_detail_workers", 8)))
    except OSVError as exc:
        ctx.error(NAME, None, f"OSV could not be reached, no dependencies were checked: {exc}")
        return findings
    finally:
        if own_http:
            http.close()

    for scan in scans:
        findings.extend(_vuln_findings(ctx, scan, vulns, details))
    return findings
