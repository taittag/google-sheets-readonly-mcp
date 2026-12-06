"""Strict READ-ONLY Google Sheets MCP Server.

Read-only enforcement across 3 independent layers:
1. OAuth 2.0 PKCE requests ONLY `https://www.googleapis.com/auth/spreadsheets.readonly`.
2. Token verification refuses to run if `token.json` contains any non-readonly scope.
3. All spreadsheet calls execute strictly HTTP GET against allowlisted Google hosts,
   exposing ONLY read tools (`read_only_hint=True, destructive_hint=False`).

CLI usage:
    google-sheets-readonly-mcp --auth     # One-time browser OAuth (spreadsheets.readonly)
    google-sheets-readonly-mcp --status   # Check local credentials/token status (no secrets printed)
    google-sheets-readonly-mcp            # Run MCP server over stdio
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import http.server
import io
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

try:
    import truststore

    truststore.inject_into_ssl()
except ImportError:
    pass

from .pii import find_pii

READONLY_SCOPE = "https://www.googleapis.com/auth/spreadsheets.readonly"
ALLOWED_SCOPES = frozenset({READONLY_SCOPE})
SHEETS_API_HOST = "sheets.googleapis.com"
PUBLIC_EXPORT_HOSTS = frozenset({"docs.google.com"})
SHEETS_URL_RE = re.compile(r"/spreadsheets/d/([a-zA-Z0-9-_]+)")
GID_RE = re.compile(r"(?:[?&#]|^)gid=(\d+)")
SPREADSHEET_ID_RE = re.compile(r"^[a-zA-Z0-9-_]{10,128}$")
DEFAULT_CONFIG_DIR = Path.home() / ".config" / "google-sheets-readonly-mcp"


def config_dir() -> Path:
    return Path(os.environ.get("GSHEETS_CONFIG_DIR") or DEFAULT_CONFIG_DIR).expanduser()


def credentials_path() -> Path:
    return Path(os.environ.get("GSHEETS_CREDENTIALS_PATH") or (config_dir() / "credentials.json")).expanduser()


def token_path() -> Path:
    return Path(os.environ.get("GSHEETS_TOKEN_PATH") or (config_dir() / "token.json")).expanduser()


def extract_spreadsheet_id(spreadsheet_id_or_url: str) -> str:
    """Extract Google Spreadsheet ID from a full URL or bare ID string."""
    raw = (spreadsheet_id_or_url or "").strip()
    m = SHEETS_URL_RE.search(raw)
    sid = m.group(1) if m else raw
    if not SPREADSHEET_ID_RE.match(sid):
        raise ValueError("Invalid Google Spreadsheet ID or URL.")
    return sid


def extract_gid(spreadsheet_url: str, fallback: str = "0") -> str:
    """Extract numeric `gid` from a Google Sheets URL if present."""
    m = GID_RE.search(spreadsheet_url or "")
    return m.group(1) if m else fallback


def assert_readonly_scopes(raw_scopes: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Reject any missing scope or any scope outside `spreadsheets.readonly`."""
    if isinstance(raw_scopes, str):
        scopes = [s for s in raw_scopes.split() if s]
    elif isinstance(raw_scopes, (list, tuple)):
        scopes = [str(s) for s in raw_scopes if s]
    else:
        scopes = []
    if not scopes:
        raise PermissionError("Token is missing scope metadata; refusing to run in READ-ONLY mode.")
    forbidden = sorted(set(scopes) - ALLOWED_SCOPES)
    if forbidden:
        raise PermissionError(
            f"Token contains non-readonly scopes ({', '.join(forbidden)}). "
            "Re-run `--auth` to issue a token limited strictly to `spreadsheets.readonly`."
        )
    return scopes


def _load_client_config(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise FileNotFoundError(
            f"OAuth desktop client credentials not found at `{path}`. "
            "Download a Desktop App OAuth client JSON from Google Cloud Console and save it there."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    cfg = data.get("installed") or data.get("web") or data
    for key in ("client_id", "auth_uri", "token_uri"):
        if not cfg.get(key):
            raise ValueError(f"credentials.json is missing required field `{key}`.")
    return {
        "client_id": str(cfg["client_id"]),
        "client_secret": str(cfg.get("client_secret") or ""),
        "auth_uri": str(cfg["auth_uri"]),
        "token_uri": str(cfg["token_uri"]),
    }


def _save_token(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    os.chmod(path, 0o600)


def _post_oauth_token(token_uri: str, form_fields: dict[str, str]) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(token_uri)
    if parsed.scheme != "https" or parsed.hostname not in ("oauth2.googleapis.com", "accounts.google.com"):
        raise ValueError(f"Unsupported OAuth token_uri host: {parsed.hostname}")
    body = urllib.parse.urlencode(form_fields).encode("utf-8")
    req = urllib.request.Request(
        token_uri,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"OAuth token exchange failed (HTTP {exc.code}): {detail}") from exc


def run_oauth_flow() -> Path:
    """Run local loopback OAuth 2.0 PKCE flow requesting strictly `spreadsheets.readonly`."""
    client = _load_client_config(credentials_path())
    code_verifier = secrets.token_urlsafe(64)
    challenge_bytes = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(challenge_bytes).rstrip(b"=").decode("ascii")
    expected_state = secrets.token_urlsafe(24)

    result: dict[str, str] = {}

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if "error" in qs:
                result["error"] = qs["error"][0]
            elif "code" in qs:
                result["code"] = qs["code"][0]
                result["state"] = qs.get("state", [""])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            msg = (
                "<h3>Google Sheets READ-ONLY authorization succeeded.</h3>"
                "<p>You may close this browser tab and return to your terminal.</p>"
                if "code" in result
                else "<h3>Authorization did not complete.</h3><p>Check your terminal output for details.</p>"
            )
            self.wfile.write(msg.encode("utf-8"))

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), CallbackHandler)
    port = server.server_address[1]
    redirect_uri = f"http://127.0.0.1:{port}/callback"
    params = {
        "client_id": client["client_id"],
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": READONLY_SCOPE,
        "access_type": "offline",
        "prompt": "consent",
        "state": expected_state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    auth_url = f"{client['auth_uri']}?{urllib.parse.urlencode(params)}"
    print("Opening browser for Google OAuth (strictly READ-ONLY Google Sheets scope)...")
    print(f"If your browser does not open automatically, visit:\n{auth_url}\n")
    webbrowser.open(auth_url)

    server.timeout = 180
    server.handle_request()
    server.server_close()

    if "error" in result:
        raise RuntimeError(f"Google OAuth returned error: {result['error']}")
    if not result.get("code"):
        raise RuntimeError("Timed out or no authorization code received.")
    if result.get("state") != expected_state:
        raise RuntimeError("OAuth state mismatch (possible CSRF); aborted.")

    form = {
        "client_id": client["client_id"],
        "code": result["code"],
        "code_verifier": code_verifier,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri,
    }
    if client["client_secret"]:
        form["client_secret"] = client["client_secret"]
    tok = _post_oauth_token(client["token_uri"], form)
    scopes = assert_readonly_scopes(tok.get("scope"))
    expires_in = int(tok.get("expires_in", 3600))
    saved = {
        "access_token": tok["access_token"],
        "refresh_token": tok.get("refresh_token", ""),
        "token_type": tok.get("token_type", "Bearer"),
        "scope": " ".join(scopes),
        "expires_at": int(time.time()) + expires_in,
    }
    out = token_path()
    _save_token(out, saved)
    return out


def get_valid_access_token() -> str:
    """Return a valid READ-ONLY access token, refreshing automatically when needed."""
    tpath = token_path()
    if not tpath.is_file():
        raise FileNotFoundError(
            f"OAuth token not found at `{tpath}`. "
            "Run `google-sheets-readonly-mcp --auth` first, or use `sheets_read_public_csv` for view-only shared links."
        )
    tok = json.loads(tpath.read_text(encoding="utf-8"))
    assert_readonly_scopes(tok.get("scope"))
    now = int(time.time())
    if tok.get("access_token") and int(tok.get("expires_at", 0)) > now + 60:
        return str(tok["access_token"])

    refresh_token = tok.get("refresh_token")
    if not refresh_token:
        raise RuntimeError("Access token expired and no refresh_token available; re-run `--auth`.")

    client = _load_client_config(credentials_path())
    form = {
        "client_id": client["client_id"],
        "grant_type": "refresh_token",
        "refresh_token": str(refresh_token),
    }
    if client["client_secret"]:
        form["client_secret"] = client["client_secret"]
    refreshed = _post_oauth_token(client["token_uri"], form)
    scopes = assert_readonly_scopes(refreshed.get("scope") or tok.get("scope"))
    tok["access_token"] = refreshed["access_token"]
    tok["scope"] = " ".join(scopes)
    tok["expires_at"] = now + int(refreshed.get("expires_in", 3600))
    _save_token(tpath, tok)
    return str(tok["access_token"])


def sheets_get_json(path_and_query: str) -> dict[str, Any]:
    """Execute strictly HTTP GET against `sheets.googleapis.com`."""
    url = f"https://{SHEETS_API_HOST}{path_and_query}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != SHEETS_API_HOST:
        raise PermissionError(f"Blocked request to non-allowlisted host: {parsed.hostname}")
    token = get_valid_access_token()
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"Google Sheets API HTTP {exc.code}: {detail}") from exc


def _col_letter(idx: int) -> str:
    out = []
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out.append(chr(ord("A") + rem))
    return "".join(reversed(out))


def _scan_rows_for_pii(rows: list[list[str]]) -> list[str]:
    warnings: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        for c_idx, val in enumerate(row):
            if val and find_pii(str(val)):
                warnings.append(f"{_col_letter(c_idx)}{r_idx}")
    return warnings


def _extract_question_cells(rows: list[list[str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    headers = rows[0] if rows else []
    for r_idx, row in enumerate(rows[1:], start=2):
        row_label = row[0].strip() if row else ""
        for c_idx, val in enumerate(row):
            cell_text = val.strip()
            if "?" in cell_text:
                col_label = headers[c_idx].strip() if c_idx < len(headers) else _col_letter(c_idx)
                out.append({
                    "cell": f"{_col_letter(c_idx)}{r_idx}",
                    "row_label": row_label,
                    "column_label": col_label,
                    "value": cell_text,
                })
    return out


def _format_markdown_table(rows: list[list[str]]) -> str:
    if not rows:
        return "(Empty sheet)"
    width = max(len(r) for r in rows)
    norm = [
        [str(c).replace("\n", " / ").replace("|", "\\|").strip() for c in r] + [""] * (width - len(r))
        for r in rows
    ]
    header = "| " + " | ".join(norm[0]) + " |"
    sep = "| " + " | ".join(["---"] * width) + " |"
    body = ["| " + " | ".join(r) + " |" for r in norm[1:]]
    return "\n".join([header, sep, *body])


def _quote_tab(tab_name: str) -> str:
    return "'" + tab_name.replace("'", "''") + "'"


def fetch_metadata(spreadsheet: str) -> dict[str, Any]:
    sid = extract_spreadsheet_id(spreadsheet)
    fields = urllib.parse.quote(
        "spreadsheetId,properties(title,locale,timeZone),sheets(properties(sheetId,title,index,gridProperties(rowCount,columnCount)))",
        safe="(),",
    )
    data = sheets_get_json(f"/v4/spreadsheets/{sid}?fields={fields}")
    props = data.get("properties") or {}
    tabs = []
    for s in data.get("sheets") or []:
        sp = s.get("properties") or {}
        gp = sp.get("gridProperties") or {}
        tabs.append({
            "title": sp.get("title", ""),
            "sheet_id": sp.get("sheetId"),
            "index": sp.get("index"),
            "rows": gp.get("rowCount"),
            "columns": gp.get("columnCount"),
        })
    return {
        "spreadsheet_id": sid,
        "url": f"https://docs.google.com/spreadsheets/d/{sid}",
        "title": props.get("title", ""),
        "locale": props.get("locale", ""),
        "tabs": tabs,
        "access_mode": "read_only",
    }


def fetch_tab_values(spreadsheet: str, tab_name: str, a1_range: str = "", max_rows: int = 200) -> dict[str, Any]:
    sid = extract_spreadsheet_id(spreadsheet)
    target = f"{_quote_tab(tab_name)}!{a1_range}" if a1_range.strip() else _quote_tab(tab_name)
    encoded = urllib.parse.quote(target, safe="!:'")
    data = sheets_get_json(f"/v4/spreadsheets/{sid}/values/{encoded}?majorDimension=ROWS&valueRenderOption=FORMATTED_VALUE")
    raw_rows = [[str(c) for c in r] for r in (data.get("values") or [])]
    truncated = len(raw_rows) > max_rows
    rows = raw_rows[:max_rows]
    return {
        "spreadsheet_id": sid,
        "url": f"https://docs.google.com/spreadsheets/d/{sid}",
        "tab_name": tab_name,
        "resolved_range": data.get("range", target),
        "total_rows": len(raw_rows),
        "returned_rows": len(rows),
        "truncated": truncated,
        "pii_warning_cells": _scan_rows_for_pii(rows),
        "markdown_table": _format_markdown_table(rows),
        "rows": rows,
        "access_mode": "read_only",
    }


def fetch_persona_matrix(spreadsheet: str, tab_name: str = "") -> dict[str, Any]:
    meta = fetch_metadata(spreadsheet)
    tabs = meta["tabs"]
    if not tabs:
        raise ValueError("Spreadsheet has no tabs.")
    chosen_tab = tab_name.strip() or str(tabs[0]["title"])
    tab_data = fetch_tab_values(meta["spreadsheet_id"], chosen_tab, max_rows=250)
    rows = tab_data["rows"]
    return {
        "spreadsheet_id": meta["spreadsheet_id"],
        "spreadsheet_title": meta["title"],
        "url": meta["url"],
        "available_tabs": [t["title"] for t in tabs],
        "selected_tab": chosen_tab,
        "total_rows": tab_data["total_rows"],
        "pii_warning_cells": tab_data["pii_warning_cells"],
        "hypothesis_candidates_with_question_mark": _extract_question_cells(rows),
        "markdown_table": tab_data["markdown_table"],
        "access_mode": "read_only",
    }


def fetch_public_csv(spreadsheet: str, gid: str = "", max_rows: int = 200) -> dict[str, Any]:
    """Read a view-only / link-shared Google Sheet tab via HTTP GET CSV export (zero OAuth)."""
    sid = extract_spreadsheet_id(spreadsheet)
    resolved_gid = gid.strip() or extract_gid(spreadsheet, fallback="0")
    if not resolved_gid.isdigit():
        raise ValueError("gid must be a numeric sheet tab ID.")
    url = f"https://docs.google.com/spreadsheets/d/{sid}/export?format=csv&gid={resolved_gid}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in PUBLIC_EXPORT_HOSTS:
        raise PermissionError(f"Blocked request to non-allowlisted host: {parsed.hostname}")
    req = urllib.request.Request(url, headers={"User-Agent": "google-sheets-readonly-mcp/0.1"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            raw_bytes = resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise PermissionError(
                f"Spreadsheet is private (HTTP {exc.code}). Run `google-sheets-readonly-mcp --auth` and use OAuth tools."
            ) from exc
        raise RuntimeError(f"Public CSV export failed with HTTP {exc.code}.") from exc

    if "text/csv" not in ctype and "text/plain" not in ctype:
        raise PermissionError("Sheet is not publicly viewable as CSV (login wall detected); use OAuth tools instead.")

    text = raw_bytes.decode("utf-8-sig")
    raw_rows = list(csv.reader(io.StringIO(text)))
    truncated = len(raw_rows) > max_rows
    rows = raw_rows[:max_rows]
    return {
        "spreadsheet_id": sid,
        "gid": resolved_gid,
        "url": f"https://docs.google.com/spreadsheets/d/{sid}/edit#gid={resolved_gid}",
        "total_rows": len(raw_rows),
        "returned_rows": len(rows),
        "truncated": truncated,
        "pii_warning_cells": _scan_rows_for_pii(rows),
        "hypothesis_candidates_with_question_mark": _extract_question_cells(rows),
        "markdown_table": _format_markdown_table(rows),
        "rows": rows,
        "access_mode": "read_only_public_csv",
    }


def build_mcp_server():
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    ro = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)
    server = MCPServer(
        name="google-sheets-readonly",
        instructions=(
            "Strict READ-ONLY Google Sheets MCP server. "
            "Supports OAuth 2.0 (`spreadsheets.readonly` only) for private sheets and HTTP GET CSV export for view-only links. "
            "Flags phone/email PII cells automatically; redact PII before saving into shared knowledge bases."
        ),
    )

    @server.tool(
        name="sheets_get_metadata",
        description="Read Google Spreadsheet title and list of tabs/dimensions via OAuth spreadsheets.readonly (READ ONLY).",
        annotations=ro,
    )
    def sheets_get_metadata(spreadsheet: str) -> dict[str, Any]:
        """spreadsheet: Google Sheets URL or bare spreadsheet ID."""
        return fetch_metadata(spreadsheet)

    @server.tool(
        name="sheets_read_tab",
        description="Read a Google Sheet tab or A1 range via OAuth spreadsheets.readonly as Markdown + rows with PII cell warnings (READ ONLY).",
        annotations=ro,
    )
    def sheets_read_tab(spreadsheet: str, tab_name: str, a1_range: str = "", max_rows: int = 200) -> dict[str, Any]:
        """Read one tab or A1 range from a private or shared Google Sheet."""
        return fetch_tab_values(spreadsheet, tab_name, a1_range=a1_range, max_rows=max_rows)

    @server.tool(
        name="sheets_read_persona_matrix",
        description="Read a matrix/persona tab via OAuth spreadsheets.readonly, extracting `?` hypothesis cells and PII warnings (READ ONLY).",
        annotations=ro,
    )
    def sheets_read_persona_matrix(spreadsheet: str, tab_name: str = "") -> dict[str, Any]:
        """Read a structured matrix tab (defaults to first tab if tab_name is omitted)."""
        return fetch_persona_matrix(spreadsheet, tab_name=tab_name)

    @server.tool(
        name="sheets_read_public_csv",
        description="Read a link-shared (view-only) Google Sheet tab via HTTP GET CSV export with zero OAuth setup, plus PII & `?` cell highlights (READ ONLY).",
        annotations=ro,
    )
    def sheets_read_public_csv(spreadsheet: str, gid: str = "", max_rows: int = 200) -> dict[str, Any]:
        """spreadsheet: Google Sheets URL (with optional #gid=...) or bare ID; gid: optional numeric tab ID."""
        return fetch_public_csv(spreadsheet, gid=gid, max_rows=max_rows)

    return server


def check_status() -> dict[str, Any]:
    cpath, tpath = credentials_path(), token_path()
    info: dict[str, Any] = {
        "config_dir": str(config_dir()),
        "credentials_exists": cpath.is_file(),
        "token_exists": tpath.is_file(),
        "readonly_scope_ok": False,
        "oauth_ready": False,
        "public_csv_tool_ready": True,
    }
    if tpath.is_file():
        try:
            tok = json.loads(tpath.read_text(encoding="utf-8"))
            scopes = assert_readonly_scopes(tok.get("scope"))
            info["scopes"] = scopes
            info["readonly_scope_ok"] = True
            info["has_refresh_token"] = bool(tok.get("refresh_token"))
            info["oauth_ready"] = cpath.is_file() and bool(tok.get("access_token") or tok.get("refresh_token"))
        except Exception as exc:
            info["error"] = str(exc)
    return info


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Strict READ-ONLY Google Sheets MCP Server")
    parser.add_argument("--auth", action="store_true", help="Run browser OAuth 2.0 PKCE flow (spreadsheets.readonly only)")
    parser.add_argument("--status", action="store_true", help="Check local credentials/token status (never prints secrets)")
    args = parser.parse_args(argv)

    if args.status:
        print(json.dumps(check_status(), indent=2, ensure_ascii=False))
        return 0
    if args.auth:
        out = run_oauth_flow()
        print(f"Saved READ-ONLY token to: {out} (mode 0600)")
        return 0

    build_mcp_server().run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
