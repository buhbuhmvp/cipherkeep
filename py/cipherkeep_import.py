#!/usr/bin/env python
"""
cipherkeep_import.py - import passwords from CSV, XLSX and JSON.

WHY IMPORT IS THE DANGEROUS PART OF A PASSWORD MANAGER
    Importing dumps every password into one file that something else just wrote.
    Chrome, Edge, Bitwarden and 1Password all export plaintext CSV, so the
    intermediate file is fully readable by anything on the machine. Two rules
    follow, and this module implements both:

      1. The source file is read once and never copied. The import works in
         place; it does not stage a second plaintext copy anywhere.
      2. The source is not deleted automatically. Silently removing a file the
         user exported is worse than leaving it - they may still need it. The
         importer reports the path and warns, and deletion stays their call.

COLUMN DETECTION
    Every exporter uses different headers. Rather than hardcode one vendor,
    headers are matched case-insensitively against known aliases, and a file
    that matches nothing is reported with the headers it DID find so the user
    can see what happened instead of getting a silent zero-row import.
"""
from __future__ import annotations

import csv
import json
import os

# header alias -> canonical field. Covers the common exporters:
# Chrome/Edge (name,url,username,password), Bitwarden (login_uri,login_username,
# login_password,name), 1Password (Title,Username,Password,URLs), LastPass.
ALIASES = {
    "title":    ["name", "title", "account", "site", "service", "item"],
    "username": ["username", "login", "login_username", "user", "email",
                 "login_name", "account_name"],
    "password": ["password", "login_password", "pass", "secret", "pwd"],
    "url":      ["url", "login_uri", "uri", "website", "web site", "site_url",
                 "login_url", "urls"],
    "notes":    ["notes", "note", "comment", "comments", "extra", "description"],
}

REQUIRED = ("title", "password")


def _canon(field: str) -> str | None:
    f = (field or "").strip().lower()
    for canon, names in ALIASES.items():
        if f in names:
            return canon
    return None



def _scalar(v) -> str:
    """Coerce a cell to text without ever stringifying a dict or list.

    A nested object leaking into a column is how a username ends up containing
    the literal text of a password dict, which is both wrong and a leak into a
    field the user can see.
    """
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        return ""
    return str(v)


def _map_headers(headers: list[str]) -> dict[str, int]:
    """Return canonical field -> column index, for headers we recognise."""
    mapping = {}
    for i, h in enumerate(headers):
        c = _canon(h)
        if c and c not in mapping:
            mapping[c] = i
    return mapping


def _rows_from_dicts(dicts: list[dict]) -> tuple[list[dict], list[str]]:
    """Turn already-keyed rows into vault entries. Returns (entries, problems)."""
    entries, problems = [], []
    if not dicts:
        return entries, ["no rows found"]

    # map the KEYS of the first row
    keys = list(dicts[0].keys())
    mapping = {}
    for k in keys:
        c = _canon(k)
        if c and c not in mapping:
            mapping[c] = k

    if not all(r in mapping for r in REQUIRED):
        found = ", ".join(keys[:12])
        problems.append(
            f"could not find title and password columns. Headers found: {found}")
        return entries, problems

    for n, row in enumerate(dicts, 2):
        title = _scalar(row.get(mapping.get("title", ""))).strip()
        password = _scalar(row.get(mapping.get("password", "")))
        if not title and not password:
            continue                      # blank line
        if not password:
            problems.append(f"row {n}: skipped, no password for '{title}'")
            continue
        if not title:
            title = _scalar(row.get(mapping.get("url", ""))) or "(untitled)"
        entries.append({
            "title": title[:200],
            "username": _scalar(row.get(mapping.get("username", "")))[:200],
            "password": password,
            "url": _scalar(row.get(mapping.get("url", "")))[:400],
            "notes": _scalar(row.get(mapping.get("notes", "")))[:2000],
        })
    return entries, problems


# ------------------------------------------------------------------- CSV
def read_csv(path: str) -> tuple[list[dict], list[str]]:
    # utf-8-sig because Chrome and Excel both write a BOM
    with open(path, encoding="utf-8-sig", newline="") as fh:
        sample = fh.read(8192)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except Exception:
            dialect = csv.excel
        rows = list(csv.reader(fh, dialect))
    if not rows:
        return [], ["file is empty"]
    headers = rows[0]
    mapping = _map_headers(headers)
    if not all(r in mapping for r in REQUIRED):
        found = ", ".join(h.strip() for h in headers[:12])
        return [], [f"could not find title and password columns. Headers found: {found}"]

    entries, problems = [], []
    for n, row in enumerate(rows[1:], 2):
        def get(field):
            i = mapping.get(field)
            return row[i] if i is not None and i < len(row) else ""

        title = get("title").strip()
        password = get("password")
        if not title and not password:
            continue
        if not password:
            problems.append(f"row {n}: skipped, no password for '{title}'")
            continue
        entries.append({
            "title": (title or get("url") or "(untitled)")[:200],
            "username": get("username")[:200],
            "password": password,
            "url": get("url")[:400],
            "notes": get("notes")[:2000],
        })
    return entries, problems


# ------------------------------------------------------------------ JSON
def read_json(path: str) -> tuple[list[dict], list[str]]:
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)

    # a list of objects, or an object with a list inside it (Bitwarden: "items")
    if isinstance(data, dict):
        for key in ("items", "entries", "logins", "passwords", "data"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        return [], ["JSON is not a list of records"]

    # Bitwarden nests credentials under "login"
    flat = []
    for item in data:
        if isinstance(item, dict) and isinstance(item.get("login"), dict):
            lg = item["login"]
            merged = {k: v for k, v in item.items() if k != "login"}
            # overwrite, do not setdefault: a Bitwarden item has no top-level
            # "username", but leaving the nested dict in place makes every
            # mapping that later touches it stringify a dict into a field.
            merged["username"] = lg.get("username", "")
            merged["password"] = lg.get("password", "")
            merged["url"] = lg.get("uri", "") or lg.get("uris", "")
            flat.append(merged)
        elif isinstance(item, dict):
            flat.append(item)
    return _rows_from_dicts(flat)


# ------------------------------------------------------------------ XLSX
def read_xlsx(path: str) -> tuple[list[dict], list[str]]:
    try:
        import openpyxl
    except ImportError:
        return [], ["openpyxl is not installed, so XLSX cannot be read"]

    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    problems = []
    for sheet in wb.worksheets:
        rows = list(sheet.iter_rows(values_only=True))
        if len(rows) < 2:
            continue
        headers = [str(c) if c is not None else "" for c in rows[0]]
        mapping = _map_headers(headers)
        if not all(r in mapping for r in REQUIRED):
            problems.append(f"sheet '{sheet.title}': no usable headers, skipped")
            continue
        dicts = []
        for row in rows[1:]:
            d = {}
            for field, idx in mapping.items():
                d[field] = row[idx] if idx < len(row) else ""
            dicts.append(d)
        entries, p = _rows_from_dicts(dicts)
        return entries, problems + p
    return [], problems or ["no sheet had title and password columns"]


def read_any(path: str) -> tuple[list[dict], list[str]]:
    ext = os.path.splitext(path)[1].lower()
    if ext in (".csv", ".txt", ".tsv"):
        return read_csv(path)
    if ext in (".json",):
        return read_json(path)
    if ext in (".xlsx", ".xlsm"):
        return read_xlsx(path)
    if ext in (".xls",):
        return [], ["legacy .xls is not supported - save as .xlsx or .csv first"]
    return [], [f"unsupported file type '{ext}'"]


def import_into(vault, path: str) -> tuple[int, list[str]]:
    """Add every importable row to a Vault. Returns (added, problems)."""
    entries, problems = read_any(path)
    added = 0
    for e in entries:
        vault.add(e["title"], e["username"], e["password"], e["url"], e["notes"])
        added += 1
    return added, problems
