import os
import secrets
import tempfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable

DEFAULT_WORKSPACE = Path("workspace")
MAX_FILE_BYTES = 1_048_576  # 1 MiB batas aman untuk operasi teks workspace
MAX_PATH_DEPTH = 16


class ToolExecutionError(Exception):
    """Error khusus saat aksi tool ditolak atau gagal dijalankan."""


def get_isolated_workspace(base_workspace: Path, user_id: str | None = None) -> Path:
    """Kembalikan root workspace yang terisolasi per-user dengan validasi ketat."""
    base_resolved = base_workspace.resolve()
    base_resolved.mkdir(parents=True, exist_ok=True)
    if not user_id:
        return base_resolved

    safe_user = "".join(ch for ch in str(user_id) if ch.isalnum() or ch in ("-", "_"))
    if not safe_user:
        raise ToolExecutionError("Identitas user untuk isolasi workspace tidak valid.")

    user_ws = (base_resolved / f"user_{safe_user}").resolve()
    if not user_ws.is_relative_to(base_resolved) or user_ws == base_resolved:
        raise ToolExecutionError("Akses ditolak: batas isolasi workspace tidak valid.")
    user_ws.mkdir(parents=True, exist_ok=True)
    return user_ws


def _validate_relative_input(rel_path: str) -> list[str]:
    """Validasi bentuk string path sebelum menyentuh filesystem."""
    if not rel_path or not isinstance(rel_path, str):
        raise ToolExecutionError("Parameter 'path' wajib diisi.")
    if "\x00" in rel_path:
        raise ToolExecutionError("Akses ditolak: karakter null byte terdeteksi pada path.")

    stripped = rel_path.strip()
    if not stripped or stripped.startswith("~"):
        raise ToolExecutionError("Akses ditolak: path tidak boleh kosong atau memakai '~'.")

    # Tolak path absolut POSIX maupun Windows (termasuk UNC path \\server\share)
    if PurePosixPath(stripped).is_absolute() or PureWindowsPath(stripped).is_absolute():
        raise ToolExecutionError("Akses ditolak: path absolut di luar sandbox dilarang.")

    normalized = stripped.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        raise ToolExecutionError("Akses ditolak: target tidak boleh menunjuk ke root workspace.")
    if len(parts) > MAX_PATH_DEPTH:
        raise ToolExecutionError(f"Akses ditolak: kedalaman direktori melebihi batas ({MAX_PATH_DEPTH}).")
    if any(p == ".." for p in parts):
        raise ToolExecutionError("Akses ditolak: path keluar dari batas sandbox workspace ('..' terdeteksi).")

    return parts


def _assert_no_symlinks_in_chain(root: Path, parts: list[str]) -> None:
    """Pastikan tidak ada satu pun segmen direktori atau file target berupa symlink."""
    current = root
    for segment in parts:
        current = current / segment
        if current.is_symlink():
            raise ToolExecutionError("Akses ditolak: symbolic link tidak diizinkan di dalam workspace.")


def _resolve_safe_path(rel_path: str, workspace_root: Path = DEFAULT_WORKSPACE) -> tuple[Path, Path, list[str]]:
    """
    Validasi dan resolve path target di dalam sandbox workspace.
    Mengembalikan (root_resolved, target_resolved, clean_parts).
    """
    parts = _validate_relative_input(rel_path)

    if workspace_root.exists() and workspace_root.is_symlink():
        raise ToolExecutionError("Akses ditolak: root workspace tidak boleh berupa symlink.")

    try:
        root = workspace_root.resolve()
        root.mkdir(parents=True, exist_ok=True)
        _assert_no_symlinks_in_chain(root, parts)
        candidate = root.joinpath(*parts)
        target = candidate.resolve()
    except ToolExecutionError:
        raise
    except OSError as exc:
        raise ToolExecutionError("Path target tidak valid atau gagal diakses.") from exc

    if not target.is_relative_to(root) or target == root:
        raise ToolExecutionError("Akses ditolak: path keluar dari batas sandbox workspace.")

    return root, target, parts


def _open_no_follow(path: Path, flags: int, mode: int = 0o600) -> int:
    """Buka file descriptor dengan O_NOFOLLOW jika didukung OS untuk mencegah TOCTOU symlink swap."""
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags | nofollow_flag, mode)


def tool_write_file(params: dict[str, Any], workspace_root: Path = DEFAULT_WORKSPACE) -> dict[str, Any]:
    root, target, parts = _resolve_safe_path(params.get("path", ""), workspace_root)
    content = params.get("content", "")
    if not isinstance(content, str):
        raise ToolExecutionError("Parameter 'content' harus berupa string.")

    encoded = content.encode("utf-8")
    if len(encoded) > MAX_FILE_BYTES:
        raise ToolExecutionError(f"Ukuran file melebihi batas maksimum ({MAX_FILE_BYTES} bytes).")

    tmp_path: Path | None = None
    try:
        # Pastikan tidak ada komponen parent yang menjadi symlink sebelum mkdir
        _assert_no_symlinks_in_chain(root, parts[:-1])
        target.parent.mkdir(parents=True, exist_ok=True)

        # Re-check tepat sebelum menulis (mitigasi TOCTOU)
        _assert_no_symlinks_in_chain(root, parts)
        if target.exists() and target.is_dir():
            raise ToolExecutionError("Target adalah direktori, bukan file.")

        fd, raw_tmp = tempfile.mkstemp(
            prefix=".mika_tmp_",
            suffix=f"_{secrets.token_hex(4)}",
            dir=str(target.parent),
        )
        tmp_path = Path(raw_tmp)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())

        # Re-check terakhir sebelum atomic replace
        _assert_no_symlinks_in_chain(root, parts)
        os.replace(tmp_path, target)
        tmp_path = None
    except ToolExecutionError:
        raise
    except OSError as exc:
        raise ToolExecutionError("Gagal menulis file ke workspace karena kesalahan I/O.") from exc
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    return {"written_path": str(target.relative_to(root)), "bytes": len(encoded)}


def tool_read_file(params: dict[str, Any], workspace_root: Path = DEFAULT_WORKSPACE) -> dict[str, Any]:
    root, target, parts = _resolve_safe_path(params.get("path", ""), workspace_root)

    # Re-check anti-symlink tepat sebelum membuka file
    _assert_no_symlinks_in_chain(root, parts)
    if not target.exists() or target.is_symlink() or not target.is_file():
        raise ToolExecutionError("File tidak ditemukan di workspace.")

    try:
        if target.stat().st_size > MAX_FILE_BYTES:
            raise ToolExecutionError(f"Ukuran file melebihi batas baca maksimum ({MAX_FILE_BYTES} bytes).")

        fd = _open_no_follow(target, os.O_RDONLY)
        with os.fdopen(fd, "rb") as handle:
            raw_bytes = handle.read(MAX_FILE_BYTES + 1)
        if len(raw_bytes) > MAX_FILE_BYTES:
            raise ToolExecutionError(f"Ukuran file melebihi batas baca maksimum ({MAX_FILE_BYTES} bytes).")
        content = raw_bytes.decode("utf-8")
    except ToolExecutionError:
        raise
    except UnicodeDecodeError as exc:
        raise ToolExecutionError("File tidak dapat dibaca sebagai teks UTF-8 (kemungkinan file biner).") from exc
    except OSError as exc:
        raise ToolExecutionError("Gagal membaca file dari workspace karena kesalahan I/O.") from exc

    return {"path": str(target.relative_to(root)), "content": content}


def tool_delete_file(params: dict[str, Any], workspace_root: Path = DEFAULT_WORKSPACE) -> dict[str, Any]:
    root, target, parts = _resolve_safe_path(params.get("path", ""), workspace_root)

    # Re-check anti-symlink tepat sebelum menghapus file
    _assert_no_symlinks_in_chain(root, parts)
    if not target.exists() or target.is_symlink() or not target.is_file():
        raise ToolExecutionError("File tidak ditemukan atau bukan file reguler.")

    try:
        target.unlink()
    except OSError as exc:
        raise ToolExecutionError("Gagal menghapus file dari workspace karena kesalahan I/O.") from exc

    return {"deleted_path": str(target.relative_to(root))}


TOOL_REGISTRY: dict[str, Callable[[dict[str, Any], Path], dict[str, Any]]] = {
    "write_file": tool_write_file,
    "read_file": tool_read_file,
    "delete_file": tool_delete_file,
}


def execute_tool(
    action: str,
    params: dict[str, Any],
    workspace_root: Path = DEFAULT_WORKSPACE,
) -> dict[str, Any]:
    """Jalankan tool terdaftar berdasarkan nama action dan parameter terverifikasi."""
    handler = TOOL_REGISTRY.get(action)
    if handler is None:
        raise ToolExecutionError(f"Action '{action}' tidak terdaftar di TOOL_REGISTRY.")

    try:
        return handler(params, workspace_root)
    except ToolExecutionError:
        raise
    except Exception as exc:
        raise ToolExecutionError("Terjadi kegagalan internal saat mengeksekusi tool.") from exc