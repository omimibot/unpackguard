"""Archive names are interpreted without consulting the host filesystem."""

import re
import unicodedata

from .models import ArchiveEntry, Scan

_MAX_PATH_NODES = 1_000_000
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³])", re.I)
_ROOT = re.compile(r"[/\\]|[a-zA-Z]:")


def components(name: str) -> tuple[str, ...]:
    return tuple(p for p in name.replace("\\", "/").split("/") if p not in ("", "."))


def _unsafe(name: str) -> bool:
    return bool(_ROOT.match(name)) or ".." in components(name)


def _illegal(name: str) -> bool:
    return (
        "\\" in name
        or any(c in '<>:"|?*' or unicodedata.category(c) in ("Cc", "Cs") for c in name)
        or any(
            p.endswith((" ", ".")) or _DEVICE.fullmatch(p.partition(".")[0].rstrip(" "))
            for p in components(name)
            if p != ".."
        )
    )


def check_name(scan: Scan, e: ArchiveEntry, name: str) -> None:
    parts = components(name)
    if len(parts) > scan.policy.max_path_depth:
        scan.issue("FS-001", "Excessive path depth", e, path=name)
        scan.limit("Path depth limit exceeded", e)
    if _unsafe(name):
        scan.issue(scan.fmt.upper() + "-001", "Rooted or traversing path", e, path=name)
    if (
        _illegal(name)
        or not name
        or (e.kind != "dir" and (not parts or name.split("/")[-1] in ("", ".")))
    ):
        scan.issue("FS-001", "Unsafe platform spelling", e, path=name)


def check_paths(scan: Scan) -> None:
    # Intern prefixes so storage grows linearly even for deep paths.
    nodes: dict[tuple[str, int, str], tuple[int, str, bool, bool, ArchiveEntry]] = {}
    links: dict[tuple[str, ...], ArchiveEntry | None] = {}
    seen: set[str] = set()
    for e in scan.entries:
        check_name(scan, e, e.name)
        parts = components(e.name)
        if e.kind in ("symlink", "hardlink"):
            links[parts] = None if parts in links else e
        duplicate = e.name in seen and scan.fmt == "zip"
        seen.add(e.name)
        if duplicate:
            scan.issue("ZIP-003", "Repeated central directory name", e)
        reported = False
        for platform in ("exact", "windows", "macos"):
            parent = 0
            for i, p in enumerate(parts or ("",)):
                key = p
                if platform == "windows":
                    key = p.rstrip(" .").casefold()
                elif platform == "macos":
                    key = unicodedata.normalize("NFD", p).casefold()
                terminal = i + 1 >= len(parts)
                directory = not terminal or e.kind == "dir"
                index = (platform, parent, key)
                old = nodes.get(index)
                if old is None:
                    if len(nodes) >= _MAX_PATH_NODES:
                        scan.limit("Path index metadata limit exceeded", e)
                    parent = len(nodes) + 1
                    nodes[index] = (parent, p, directory, terminal, e)
                    continue
                parent, original, is_dir, explicit, first = old
                if (
                    original != p
                    or directory != is_dir
                    or (terminal and explicit and not duplicate)
                ):
                    if not reported:
                        scan.issue(
                            "FS-002",
                            "Path alias or file/directory conflict",
                            e,
                            platform=platform,
                            other=first.name,
                        )
                        reported = True
                elif terminal and not explicit:
                    nodes[index] = (parent, p, directory, True, e)
    if scan.fmt == "tar" and links:
        for e in scan.entries:
            path = components(e.name)
            if any(path[:i] in links for i in range(1, len(path))):
                scan.issue("TAR-003", "Member has a linked ancestor", e)
            if e.kind in ("symlink", "hardlink"):
                _resolve(scan, e, links)


def _resolve(
    scan: Scan, e: ArchiveEntry, links: dict[tuple[str, ...], ArchiveEntry | None]
) -> None:
    path = list(components(e.name)[:-1]) if e.kind == "symlink" else []
    pending: list[str | ArchiveEntry | int] = [e]
    active: set[int] = set()
    hops = 0
    reason = ""
    while pending:
        item = pending.pop()
        if isinstance(item, int):
            active.remove(item)
            continue
        if isinstance(item, str):
            if item == "..":
                if not path:
                    reason = "target escapes archive root"
                    break
                path.pop()
                continue
            path.append(item)
            if len(path) > scan.policy.max_path_depth:
                scan.limit("Resolved link depth limit exceeded", e)
            prefix = tuple(path)
            if prefix in links:
                target = links[prefix]
                if target is None:
                    reason = "ambiguous link target"
                    break
                path.pop()
                pending.append(target)
            continue
        if item.ordinal in active:
            reason = "link cycle"
            break
        hops += 1
        if hops > scan.policy.max_link_hops:
            scan.issue("TAR-003", "Link chain exceeds hop limit", e)
            scan.limit("Link hop limit exceeded", e)
        active.add(item.ordinal)
        if not item.link or _ROOT.match(item.link) or _illegal(item.link):
            reason = "unsafe link target"
            break
        if item.kind == "hardlink":
            path.clear()
        parts = components(item.link)
        if len(parts) > scan.policy.max_path_depth:
            scan.limit("Link target depth limit exceeded", e)
        # The same link may be visited again after its expansion finishes.
        pending.append(item.ordinal)
        pending.extend(reversed(parts))
    if e.kind == "hardlink":
        scan.issue("TAR-004", "Hard link", e, target=e.link, safety=reason or "inside archive")
    elif reason or scan.extracting:
        scan.issue("TAR-002", reason or "Extraction refuses symbolic links", e, target=e.link)
    if reason and (
        hops > 1 or reason in ("link cycle", "ambiguous link target") or e.kind == "hardlink"
    ):
        scan.issue("TAR-003", reason, e, target=e.link)
