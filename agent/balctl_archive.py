"""Safe tar.gz / zip extraction for the balctl agent (path traversal + quota limits)."""
from __future__ import annotations

import os
import secrets
import shutil
import stat
import sys
import tarfile
import zipfile
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path


@dataclass(frozen=True)
class ArchiveLimits:
    max_bytes: int
    max_files: int
    max_member_bytes: int


def limits_for_ols_archive(byte_size: int) -> ArchiveLimits:
    """Size archive extractions from declared transfer/backup byte size."""
    declared = max(0, int(byte_size or 0))
    max_bytes = max(declared * 4, 512 * 1024 * 1024) if declared else 512 * 1024 * 1024
    return ArchiveLimits(max_bytes=max_bytes, max_files=50_000, max_member_bytes=max_bytes)


def limits_for_agent_update_zip() -> ArchiveLimits:
    return ArchiveLimits(max_bytes=32 * 1024 * 1024, max_files=20, max_member_bytes=16 * 1024 * 1024)


def _normalize_member_name(name: str) -> str:
    return name.replace("\\", "/").strip()


def _member_target(root: Path, name: str) -> Path:
    normalized = _normalize_member_name(name)
    if not normalized or normalized.startswith("/") or "\x00" in normalized:
        raise RuntimeError(f"Unsafe archive member name: {name!r}")
    parts = normalized.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise RuntimeError(f"Unsafe archive member path: {name!r}")
    target = (root / normalized).resolve()
    if target != root and root not in target.parents:
        raise RuntimeError(f"Archive path escapes extraction root: {name!r}")
    return target


def _validate_tar_member(member: tarfile.TarInfo, root: Path, limits: ArchiveLimits) -> int:
    name = member.name
    _member_target(root, name)
    if member.issym() or member.islnk():
        raise RuntimeError(f"Tar links are not permitted: {name!r}")
    if member.isdev() or member.isfifo() or member.ischr() or member.isblk():
        raise RuntimeError(f"Special tar entry is not permitted: {name!r}")
    if member.isdir():
        return 0
    if not member.isreg():
        raise RuntimeError(f"Unsupported tar entry type: {name!r}")
    size = int(member.size or 0)
    if size < 0 or size > limits.max_member_bytes:
        raise RuntimeError(f"Tar member too large: {name!r} ({size} bytes)")
    return size


def safe_extract_tar(tar: tarfile.TarFile, destination: Path, *, limits: ArchiveLimits) -> None:
    root = destination.resolve()
    root.mkdir(parents=True, exist_ok=True)

    members = tar.getmembers()
    total_bytes = 0
    file_count = 0
    for member in members:
        added = _validate_tar_member(member, root, limits)
        if added:
            file_count += 1
            if file_count > limits.max_files:
                raise RuntimeError(f"Tar archive exceeds max file count ({limits.max_files})")
            total_bytes += added
            if total_bytes > limits.max_bytes:
                raise RuntimeError(f"Tar archive exceeds max extracted bytes ({limits.max_bytes})")

    data_filter = getattr(tarfile, "data_filter", None)
    if data_filter is not None:
        tar.extractall(root, filter="data")
        return

    for member in members:
        if member.isdir():
            target = _member_target(root, member.name)
            target.mkdir(parents=True, exist_ok=True)
            continue
        if member.isreg():
            target = _member_target(root, member.name)
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = tar.extractfile(member)
            if extracted is None:
                raise RuntimeError(f"Could not extract tar member: {member.name!r}")
            written = 0
            with extracted, target.open("wb") as out:
                while True:
                    chunk = extracted.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > limits.max_member_bytes:
                        raise RuntimeError(f"Tar member grew beyond limit: {member.name!r}")
                    out.write(chunk)
            if written != int(member.size or 0):
                raise RuntimeError(f"Tar member size mismatch for {member.name!r}")


def safe_extract_tar_gz(archive_path: Path, destination: Path, *, limits: ArchiveLimits) -> None:
    with tarfile.open(archive_path, "r:gz") as tar:
        safe_extract_tar(tar, destination, limits=limits)


def _site_relative_parts(name: str) -> tuple[str, ...]:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        raise RuntimeError("Unsafe website archive path")
    parts = tuple(name.rstrip("/").split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        raise RuntimeError("Unsafe website archive path")
    return parts


@contextmanager
def _site_directory(root_fd: int, parts: tuple[str, ...], *, create: bool = False, mode: int | None = None):
    fd = os.dup(root_fd)
    owner = os.fstat(root_fd)
    try:
        for index, part in enumerate(parts):
            if create:
                try:
                    inherited = os.fstat(fd).st_mode
                    permissions = mode if mode is not None and index == len(parts) - 1 else inherited
                    os.mkdir(part, mode=permissions & 0o777, dir_fd=fd)
                    os.chown(part, owner.st_uid, owner.st_gid, dir_fd=fd, follow_symlinks=False)
                except FileExistsError:
                    pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _write_site_file(root_fd: int, parts: tuple[str, ...], source, mode: int) -> None:
    with _site_directory(root_fd, parts[:-1], create=True) as parent:
        name = parts[-1]
        owner = os.fstat(parent)
        try:
            existing = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if stat.S_ISREG(existing.st_mode):
                owner = existing
        except FileNotFoundError:
            pass
        temp = f".serversctl-restore-{secrets.token_hex(8)}"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
                target.flush()
                os.fchown(target.fileno(), owner.st_uid, owner.st_gid)
                os.fchmod(target.fileno(), mode & 0o777)
            os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass


def restore_site_file(source: Path, root: Path, relative: str) -> None:
    parts = _site_relative_parts(relative)
    with _site_root(root) as root_fd, source.open("rb") as data:
        _write_site_file(root_fd, parts, data, source.stat().st_mode)


def _remove_site_entry(parent: int, name: str) -> None:
    entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISDIR(entry.st_mode):
        os.unlink(name, dir_fd=parent)
        return
    directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        for child in os.listdir(directory):
            _remove_site_entry(directory, child)
    finally:
        os.close(directory)
    os.rmdir(name, dir_fd=parent)


def remove_site_entry(root: Path, relative: str) -> bool:
    parts = _site_relative_parts(relative)
    try:
        with _site_root(root) as root_fd, _site_directory(root_fd, parts[:-1]) as parent:
            _remove_site_entry(parent, parts[-1])
            return True
    except FileNotFoundError:
        pass
    return False


@contextmanager
def _site_root(root: Path):
    if not root.is_absolute():
        raise RuntimeError("Website document root must be a dedicated absolute path")
    root = root.resolve()
    if root == Path(root.anchor):
        raise RuntimeError("Invalid website document root")
    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


def _validate_site_symlink(root: Path, path: tuple[str, ...], target: str,
                           members: dict[tuple[str, ...], tarfile.TarInfo]) -> None:
    resolved = list(path[:-1])
    pending = [target]
    links = 0
    while pending:
        component = pending.pop()
        if not component or component == ".":
            continue
        if "\\" in component or "\x00" in component:
            raise RuntimeError("Unsafe website symlink target")
        if "/" in component:
            if component.startswith("/"):
                destination = Path(component)
                if not destination.is_relative_to(root):
                    raise RuntimeError("Website archive symlink leaves the document root")
                resolved.clear()
                component = destination.relative_to(root).as_posix()
            pending.extend(reversed(component.split("/")))
            continue
        if component == "..":
            if not resolved:
                raise RuntimeError("Website archive symlink leaves the document root")
            resolved.pop()
            continue

        candidate = tuple([*resolved, component])
        member = members.get(candidate)
        existing = root.joinpath(*candidate)
        if member is not None and member.issym():
            pending.append(member.linkname)
        elif member is None and existing.is_symlink():
            pending.append(os.readlink(existing))
        else:
            resolved.append(component)
            continue
        links += 1
        if links > 40:
            raise RuntimeError("Website archive symlink chain is too long")


def restore_ols_web_tar(archive_path: Path, root: Path, *, limits: ArchiveLimits) -> None:
    """Apply a single archived docroot with contained links and no source UID or special mode bits."""
    with tarfile.open(archive_path, "r:gz") as archive:
        members: dict[tuple[str, ...], tarfile.TarInfo] = {}
        top = ""
        total = 0
        for member in archive:
            first, *relative = _site_relative_parts(member.name)
            if not top:
                top = first
            if first != top or (not relative and not member.isdir()):
                raise RuntimeError("Website archive must contain one document root")
            parts = tuple(relative)
            if parts in members:
                raise RuntimeError("Duplicate website archive path")
            if not (member.isdir() or member.isreg() or member.islnk() or member.issym()):
                raise RuntimeError("Unsupported website archive entry")
            if member.size < 0 or member.size > limits.max_member_bytes:
                raise RuntimeError("Website archive member exceeds the size limit")
            total += member.size
            members[parts] = member
            if len(members) > limits.max_files or total > limits.max_bytes:
                raise RuntimeError("Website archive exceeds extraction limits")

        canonical_root = root.resolve()
        for path, member in members.items():
            if any(parent in members and not members[parent].isdir()
                   for parent in (path[:i] for i in range(1, len(path)))):
                raise RuntimeError("Website archive has entries under a file or link")
            if member.issym():
                if not member.linkname:
                    raise RuntimeError("Empty website archive symlink target")
                _validate_site_symlink(canonical_root, path, member.linkname, members)
            if member.islnk():
                target = _site_relative_parts(member.linkname)
                if target[0] != top or target[1:] not in members or not members[target[1:]].isreg():
                    raise RuntimeError("Website archive hard link must point to a regular file in the document root")

        with _site_root(root) as root_fd:
            for path, member in members.items():
                if path and member.isdir():
                    with _site_directory(root_fd, path, create=True, mode=member.mode):
                        pass
                elif member.isreg():
                    with archive.extractfile(member) as content:
                        _write_site_file(root_fd, path, content, member.mode)
            for path, member in members.items():
                if not (member.issym() or member.islnk()):
                    continue
                with _site_directory(root_fd, path[:-1], create=True) as parent:
                    temp = f".serversctl-link-{secrets.token_hex(8)}"
                    if member.issym():
                        os.symlink(member.linkname, temp, dir_fd=parent)
                    else:
                        target = _site_relative_parts(member.linkname)[1:]
                        with _site_directory(root_fd, target[:-1]) as source_dir:
                            os.link(target[-1], temp, src_dir_fd=source_dir, dst_dir_fd=parent, follow_symlinks=False)
                    try:
                        os.replace(temp, path[-1], src_dir_fd=parent, dst_dir_fd=parent)
                    finally:
                        try:
                            os.unlink(temp, dir_fd=parent)
                        except FileNotFoundError:
                            pass


def _validate_zip_name(name: str, root: Path, limits: ArchiveLimits, *, allowed: set[str] | None) -> int:
    if allowed is not None and name not in allowed:
        raise RuntimeError(f"Unexpected zip member: {name!r}")
    _member_target(root, name)
    return 0


def safe_extract_zip(
    zf: zipfile.ZipFile,
    destination: Path,
    *,
    limits: ArchiveLimits,
    allowed_members: set[str] | None = None,
) -> None:
    root = destination.resolve()
    root.mkdir(parents=True, exist_ok=True)

    names = zf.namelist()
    if len(set(names)) != len(names):
        raise RuntimeError("Zip archive contains duplicate members")
    if allowed_members is not None:
        extra = set(names) - allowed_members
        if extra:
            raise RuntimeError(f"Unexpected zip members: {sorted(extra)!r}")
        missing = allowed_members - set(names)
        if missing:
            raise RuntimeError(f"Zip missing required members: {sorted(missing)!r}")

    total_bytes = 0
    file_count = 0
    for name in names:
        if name.endswith("/"):
            _validate_zip_name(name, root, limits, allowed=allowed_members)
            continue
        info = zf.getinfo(name)
        _validate_zip_name(name, root, limits, allowed=allowed_members)
        size = int(info.file_size or 0)
        if size > limits.max_member_bytes:
            raise RuntimeError(f"Zip member too large: {name!r} ({size} bytes)")
        file_count += 1
        if file_count > limits.max_files:
            raise RuntimeError(f"Zip archive exceeds max file count ({limits.max_files})")
        total_bytes += size
        if total_bytes > limits.max_bytes:
            raise RuntimeError(f"Zip archive exceeds max extracted bytes ({limits.max_bytes})")

    for name in names:
        if name.endswith("/"):
            _member_target(root, name.rstrip("/")).mkdir(parents=True, exist_ok=True)
            continue
        target = _member_target(root, name)
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(name, "r") as src, target.open("wb") as out:
            written = 0
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > limits.max_member_bytes:
                    raise RuntimeError(f"Zip member grew beyond limit: {name!r}")
                out.write(chunk)


if __name__ == "__main__":  # pragma: no cover - manual smoke
    print("balctl_archive ok", file=sys.stderr)
