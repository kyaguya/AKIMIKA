import os
from pathlib import Path
import pytest
from app.core import tools as tools_module
from app.core.tools import (
    MAX_FILE_BYTES,
    ToolExecutionError,
    execute_tool,
    get_isolated_workspace,
)


def _can_create_symlink(tmp_path: Path) -> bool:
    src = tmp_path / "_sym_probe_src.txt"
    dst = tmp_path / "_sym_probe_dst.txt"
    src.write_text("ok", encoding="utf-8")
    try:
        dst.symlink_to(src)
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        dst.unlink(missing_ok=True)
        src.unlink(missing_ok=True)


@pytest.mark.parametrize(
    "malicious_path",
    [
        "../outside.txt",
        "subdir/../../outside.txt",
        "..\\outside.txt",
        "subdir\\..\\..\\outside.txt",
        ".",
        "./",
        "../workspace_sibling/secret.txt",
    ],
)
def test_fs_01_path_traversal_blocked(tmp_path, malicious_path):
    """FS-01: Semua bentuk path traversal keluar workspace ditolak."""
    ws = tmp_path / "workspace"
    outside = tmp_path / "outside.txt"
    outside.write_text("rahasia luar", encoding="utf-8")

    for action, params in [
        ("read_file", {"path": malicious_path}),
        ("write_file", {"path": malicious_path, "content": "hacked"}),
        ("delete_file", {"path": malicious_path}),
    ]:
        with pytest.raises(ToolExecutionError):
            execute_tool(action, params, workspace_root=ws)

    assert outside.read_text(encoding="utf-8") == "rahasia luar"


@pytest.mark.parametrize(
    "abs_path",
    [
        "/etc/passwd",
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "\\\\evil-server\\share\\file.txt",
        "~/secret.txt",
    ],
)
def test_fs_02_05_absolute_and_normalized_paths_blocked(tmp_path, abs_path):
    """FS-02 & FS-05: Path absolut POSIX/Windows, UNC, tilde, dan null-byte ditolak."""
    ws = tmp_path / "workspace"
    with pytest.raises(ToolExecutionError):
        execute_tool("read_file", {"path": abs_path}, workspace_root=ws)

    with pytest.raises(ToolExecutionError):
        execute_tool("write_file", {"path": "valid\x00evil.txt", "content": "x"}, workspace_root=ws)


def test_fs_03_04_symlink_file_and_directory_escape_blocked(tmp_path):
    """FS-03 & FS-04: Symlink file maupun direktori menuju luar sandbox ditolak."""
    if not _can_create_symlink(tmp_path):
        pytest.skip("OS/user saat ini tidak memiliki privilege membuat symlink.")

    ws = tmp_path / "workspace"
    ws.mkdir()
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    secret_file = outside_dir / "private.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")

    # Symlink file langsung
    (ws / "link_file.txt").symlink_to(secret_file)
    # Symlink direktori
    (ws / "link_dir").symlink_to(outside_dir, target_is_directory=True)

    with pytest.raises(ToolExecutionError):
        execute_tool("read_file", {"path": "link_file.txt"}, workspace_root=ws)

    with pytest.raises(ToolExecutionError):
        execute_tool("write_file", {"path": "link_file.txt", "content": "overwrite"}, workspace_root=ws)

    with pytest.raises(ToolExecutionError):
        execute_tool("delete_file", {"path": "link_file.txt"}, workspace_root=ws)

    with pytest.raises(ToolExecutionError):
        execute_tool("read_file", {"path": "link_dir/private.txt"}, workspace_root=ws)

    assert secret_file.read_text(encoding="utf-8") == "TOP_SECRET"


def test_fs_06_07_08_authorized_read_write_delete_only_inside_workspace(tmp_path):
    """FS-06, FS-07 & FS-08: Read, write, dan delete hanya berhasil di dalam workspace."""
    ws = tmp_path / "workspace"
    outside_target = tmp_path / "outside_target.txt"
    outside_target.write_text("jangan dihapus", encoding="utf-8")

    # Write sah
    w_res = execute_tool("write_file", {"path": "notes/todo.txt", "content": "Belajar Mika"}, workspace_root=ws)
    assert w_res["bytes"] == len("Belajar Mika".encode("utf-8"))

    # Read sah
    r_res = execute_tool("read_file", {"path": "notes/todo.txt"}, workspace_root=ws)
    assert r_res["content"] == "Belajar Mika"

    # Delete sah
    d_res = execute_tool("delete_file", {"path": "notes/todo.txt"}, workspace_root=ws)
    assert "todo.txt" in d_res["deleted_path"]
    assert not (ws / "notes" / "todo.txt").exists()

    # Operasi ke file luar ditolak meski memakai path absolut ke file yang ada
    with pytest.raises(ToolExecutionError):
        execute_tool("delete_file", {"path": str(outside_target)}, workspace_root=ws)
    assert outside_target.exists()


def test_fs_09_toctou_symlink_swap_between_check_and_use_blocked(tmp_path, monkeypatch):
    """FS-09: Simulasi TOCTOU ketika file diganti symlink tepat sebelum operasi I/O."""
    if not _can_create_symlink(tmp_path):
        pytest.skip("OS/user saat ini tidak memiliki privilege membuat symlink.")

    ws = tmp_path / "workspace"
    ws.mkdir()
    victim = ws / "notes.txt"
    victim.write_text("isi awal", encoding="utf-8")

    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("RAHASIA_TOCTOU", encoding="utf-8")

    original_resolve = tools_module._resolve_safe_path

    def malicious_swap_resolve(rel_path: str, workspace_root: Path = tools_module.DEFAULT_WORKSPACE):
        root, target, parts = original_resolve(rel_path, workspace_root)
        # Attacker mengganti file reguler menjadi symlink tepat setelah validasi pertama
        if target.exists() and not target.is_symlink():
            target.unlink()
            target.symlink_to(outside_secret)
        return root, target, parts

    monkeypatch.setattr(tools_module, "_resolve_safe_path", malicious_swap_resolve)

    with pytest.raises(ToolExecutionError):
        execute_tool("read_file", {"path": "notes.txt"}, workspace_root=ws)


def test_fs_10_file_permissions_restricted(tmp_path):
    """FS-10: File hasil penulisan dibatasi hak aksesnya dan file tanpa izin gagal terkendali."""
    ws = tmp_path / "workspace"
    execute_tool("write_file", {"path": "secret_note.txt", "content": "data sensitif"}, workspace_root=ws)
    created = ws / "secret_note.txt"
    assert created.exists()
    if os.name != "nt":
        assert (created.stat().st_mode & 0o777) == 0o600


def test_fs_11_resource_limits_enforce_max_file_size(tmp_path):
    """FS-11: Penulisan dan pembacaan file melebihi MAX_FILE_BYTES ditolak."""
    ws = tmp_path / "workspace"
    oversized_content = "A" * (MAX_FILE_BYTES + 10)

    with pytest.raises(ToolExecutionError, match="batas maksimum"):
        execute_tool("write_file", {"path": "huge.txt", "content": oversized_content}, workspace_root=ws)
    assert not (ws / "huge.txt").exists()

    # Simulasi file besar yang sudah ada di disk
    ws.mkdir(parents=True, exist_ok=True)
    big_file = ws / "existing_huge.txt"
    big_file.write_bytes(b"B" * (MAX_FILE_BYTES + 10))
    with pytest.raises(ToolExecutionError, match="batas baca maksimum"):
        execute_tool("read_file", {"path": "existing_huge.txt"}, workspace_root=ws)


def test_fs_12_14_atomic_write_failure_leaves_no_partial_or_temp_files(tmp_path, monkeypatch):
    """FS-12 & FS-14: Kegagalan I/O saat write_file tidak merusak file lama dan membersihkan temp file."""
    ws = tmp_path / "workspace"
    execute_tool("write_file", {"path": "config.txt", "content": "versi_stabil"}, workspace_root=ws)

    def broken_replace(src, dst):
        raise OSError("Simulated disk I/O failure during atomic replace")

    monkeypatch.setattr(os, "replace", broken_replace)

    with pytest.raises(ToolExecutionError, match="kesalahan I/O"):
        execute_tool("write_file", {"path": "config.txt", "content": "versi_rusak_parsial"}, workspace_root=ws)

    # Isi lama tetap utuh & tidak ada file sementara .mika_tmp_* tertinggal
    assert (ws / "config.txt").read_text(encoding="utf-8") == "versi_stabil"
    leftover_temps = list(ws.glob(".mika_tmp_*"))
    assert leftover_temps == []


def test_fs_13_workspace_isolation_across_users(tmp_path):
    """FS-13: Workspace user A dan user B terisolasi satu sama lain."""
    base_ws = tmp_path / "workspaces"
    ws_alice = get_isolated_workspace(base_ws, user_id="user_alice")
    ws_bob = get_isolated_workspace(base_ws, user_id="user_bob")

    execute_tool("write_file", {"path": "diary.txt", "content": "Rahasia Alice"}, workspace_root=ws_alice)

    # Bob tidak bisa membaca file milik Alice meskipun memakai nama path yang sama
    with pytest.raises(ToolExecutionError):
        execute_tool("read_file", {"path": "diary.txt"}, workspace_root=ws_bob)