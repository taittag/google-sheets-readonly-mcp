"""Unit tests for google-sheets-readonly-mcp."""
from __future__ import annotations

import pytest

from google_sheets_readonly_mcp import pii, server


def test_extract_spreadsheet_id_and_gid() -> None:
    url = "https://docs.google.com/spreadsheets/d/1AbCdEfGhIjKlMnOpQrStUvWxYz_123/edit?gid=987654#gid=987654"
    assert server.extract_spreadsheet_id(url) == "1AbCdEfGhIjKlMnOpQrStUvWxYz_123"
    assert server.extract_gid(url) == "987654"
    assert server.extract_gid("https://docs.google.com/spreadsheets/d/1AbCdEfGhIjKlMnOpQrStUvWxYz_123/edit") == "0"
    with pytest.raises(ValueError):
        server.extract_spreadsheet_id("bad id!!")


def test_assert_readonly_scopes_rejects_write() -> None:
    assert server.assert_readonly_scopes(server.READONLY_SCOPE) == [server.READONLY_SCOPE]
    with pytest.raises(PermissionError):
        server.assert_readonly_scopes("https://www.googleapis.com/auth/spreadsheets")
    with pytest.raises(PermissionError):
        server.assert_readonly_scopes(f"{server.READONLY_SCOPE} https://www.googleapis.com/auth/drive")
    with pytest.raises(PermissionError):
        server.assert_readonly_scopes("")


def test_pii_scanner_and_markdown_helpers() -> None:
    assert pii.find_pii("Call 0912 345 678") == ["phone"]
    assert pii.find_pii("user@example.com") == ["email"]
    assert pii.find_pii("2026-12-06") == []

    rows = [
        ["Row", "Seg A", "Seg B"],
        ["Example", "0912345678", "test@example.com"],
        ["AOV", "$50?", "$300"],
    ]
    assert server._scan_rows_for_pii(rows) == ["B2", "C2"]
    q_cells = server._extract_question_cells(rows)
    assert len(q_cells) == 1
    assert q_cells[0]["cell"] == "B3"
    md = server._format_markdown_table(rows)
    assert "| Row | Seg A | Seg B |" in md


def test_mcp_server_exposes_only_readonly_tools() -> None:
    mcp_srv = server.build_mcp_server()
    tools = mcp_srv._tool_manager.list_tools()
    names = {t.name for t in tools}
    assert names == {
        "sheets_get_metadata",
        "sheets_read_tab",
        "sheets_read_persona_matrix",
        "sheets_read_public_csv",
    }
    for t in tools:
        assert t.annotations is not None
        assert t.annotations.read_only_hint is True
        assert t.annotations.destructive_hint is False
