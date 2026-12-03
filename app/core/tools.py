from pathlib import Path
from typing import Any, Callable

DEFAULT_WORKSPACE = Path("workspace")


class ToolExecutionError(Exception):
    """Error khusus saat aksi tool ditolak atau gagal dijalankan."""


def _resolve_safe_path(rel_path: str, workspace_root: Path = DEFAULT_WORKSPACE) -> Path:
    """Pastikan target path berada di dalam folder sandbox workspace (anti path-traversal)."""
    if not rel_path or not isinstance(rel_path, str):
        raise ToolExecutionError("Parameter 'path' wajib diisi.")

    try:
        root = workspace_root.resolve()
        root.mkdir(parents=True, exist_ok=True)
        target = (root / rel_path).resolve()
    except OSError as exc:
        raise ToolExecutionError("Path target tidak valid atau gagal diakses.") from exc

    if not target.is_relative_to(root) or target == root:
        raise ToolExecutionError("Akses ditolak: path keluar dari batas sandbox workspace.")

    return target


def tool_write_file(params: dict[str, Any], workspace_root: Path = DEFAULT_WORKSPACE) -> dict[str, Any]:
    target = _resolve_safe_path(params.get("path", ""), workspace_root)
    content = params.get("content", "")
    if not isinstance(content, str):
        raise ToolExecutionError("Parameter 'content' harus berupa string.")

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ToolExecutionError("Gagal menulis file ke workspace karena kesalahan I/O.") from exc

    return {"written_path": str(target.relative_to(workspace_root.resolve())), "bytes": len(content.encode("utf-8"))}


def tool_read_file(params: dict[str, Any], workspace_root: Path = DEFAULT_WORKSPACE) -> dict[str, Any]:
    target = _resolve_safe_path(params.get("path", ""), workspace_root)
    if not target.is_file():
        raise ToolExecutionError("File tidak ditemukan di workspace.")

    try:
        content = target.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ToolExecutionError("File tidak dapat dibaca sebagai teks UTF-8 (kemungkinan file biner).") from exc
    except OSError as exc:
        raise ToolExecutionError("Gagal membaca file dari workspace karena kesalahan I/O.") from exc

    return {"path": str(target.relative_to(workspace_root.resolve())), "content": content}


def tool_delete_file(params: dict[str, Any], workspace_root: Path = DEFAULT_WORKSPACE) -> dict[str, Any]:
    target = _resolve_safe_path(params.get("path", ""), workspace_root)
    if not target.is_file():
        raise ToolExecutionError("File tidak ditemukan atau bukan file reguler.")

    try:
        target.unlink()
    except OSError as exc:
        raise ToolExecutionError("Gagal menghapus file dari workspace karena kesalahan I/O.") from exc

    return {"deleted_path": str(target.relative_to(workspace_root.resolve()))}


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