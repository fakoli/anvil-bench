"""Headless Chrome CDP Viewport & Strict-CSP Qualification Suite (PRD-bench-web-mvp F004 / R008 / T508).

Uses pure Python stdlib (http.server, socket, hashlib, base64, struct, json,
subprocess) to drive /usr/bin/google-chrome over Chrome DevTools Protocol (CDP)
against the REAL built web/dist/ bundle served with strict per-response nonce CSP
matching internal/api/server.go.

Verifies across ALL 5 workspaces (#active, #swarm, #benches, #capabilities,
#admin + all 4 Operator Console tabs: Users & Grants, Router Approvals,
Fleet & Storage, Edge & Health) at BOTH desktop (1280x800) and mobile (390x844)
viewports in BOTH Vellum Drafting daylight (data-theme="light") and Blueprint
Night (data-theme="dark"):
- HTTP 200 on HTML document and static assets
- Strict nonce CSP header present (zero 'unsafe-inline' scripts, zero external CDN requests)
- 0 browser console errors and 0 uncaught JS exceptions
- 0px horizontal overflow (document.documentElement.scrollWidth <= clientWidth)
"""

from __future__ import annotations

import base64
import hashlib
import html
import http.server
import json
import mimetypes
import os
import pathlib
import re
import secrets
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WEB_DIST_DIR = REPO_ROOT / "web" / "dist"
CHROME_CANDIDATES: tuple[str, ...] = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
)
RUNTIME_ORIGIN = "https://runtime.bench.example.test"


def _discover_chrome_binary() -> str:
    """Resolve headless Chrome/Chromium binary via CHROME_BIN or PATH; fail loudly if absent."""
    override = os.environ.get("CHROME_BIN", "").strip()
    if override:
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        raise AssertionError(f"CHROME_BIN is set to non-executable path: {override!r}")
    for candidate in CHROME_CANDIDATES:
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    raise AssertionError(
        f"No headless Chrome/Chromium binary found on PATH (searched {CHROME_CANDIDATES}; "
        f"set CHROME_BIN to override)."
    )
CSP_NONCE_PLACEHOLDER = "__ANVIL_CSP_NONCE__"
RUNTIME_ORIGIN_PLACEHOLDER = "__ANVIL_RUNTIME_ORIGIN__"

VIEWPORTS: tuple[tuple[str, int, int, bool], ...] = (
    ("desktop", 1280, 800, False),
    ("mobile", 390, 844, True),
)
THEMES: tuple[str, ...] = ("light", "dark")
WORKSPACES: tuple[tuple[str, str], ...] = (
    ("active", "Active Bench"),
    ("swarm", "State & Swarm Control Room"),
    ("benches", "Benches & Invites"),
    ("capabilities", "Capabilities"),
    ("admin", "Operator Console"),
)
ADMIN_TABS: tuple[tuple[str, str], ...] = (
    ("Users & Grants", "bob@example.test"),
    ("Router Approvals", "Need coder model access"),
    ("Fleet & Storage", "sbx-bob"),
    ("Edge & Health", "Cloudflare Tunnel"),
)

ALICE_PRINCIPAL = "human:" + "a" * 64
BOB_PRINCIPAL = "human:" + "b" * 64
CAROL_PRINCIPAL = "human:" + "c" * 64
CSRF_TOKEN = "csrf1.qualificationpayload.qualificationsig"


def _build_html_csp(nonce: str, runtime_origin: str = RUNTIME_ORIGIN) -> str:
    """Matches internal/api/server.go buildHTMLCSP exactly."""
    return (
        f"default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        f"style-src 'self' 'nonce-{nonce}'; "
        f"img-src 'self' data:; "
        f"font-src 'self'; "
        f"connect-src 'self'; "
        f"frame-src {runtime_origin}; "
        f"frame-ancestors 'none'; "
        f"object-src 'none'; "
        f"base-uri 'self'; "
        f"form-action 'self'"
    )


def _stub_api_payloads() -> dict[str, Any]:
    """Synthetic, public-safe /api/v1/* payloads populating all 5 workspaces and 4 admin tabs."""
    gib = 1024 * 1024 * 1024
    return {
        "/api/v1/me/session": {
            "principal": ALICE_PRINCIPAL,
            "username": "alice",
            "role": "admin",
            "csrf_token": CSRF_TOKEN,
            "expires_at": "2026-12-27T12:00:00Z",
        },
        "/api/v1/me/bench": {
            "principal": ALICE_PRINCIPAL,
            "username": "alice",
            "role": "admin",
            "track": "admin",
            "sandbox_id": "sbx-alice",
            "status": "ready",
            "open_url": f"{RUNTIME_ORIGIN}/",
            "storage": {
                "used_bytes": int(2.4 * gib),
                "limit_bytes": 16 * gib,
                "used_inodes": 18420,
                "limit_inodes": 524288,
            },
            "runtime": {
                "adapter": "pi-roam",
                "version": "1.11.0",
                "image_current": True,
                "toolchains": ["Go 1.24", "Node v24", "Python 3.12", "Rust 1.86"],
                "ui": {
                    "adapter": "pi-roam",
                    "display_name": "Pi Roam",
                    "version": "1.11.0",
                    "embed_url": f"{RUNTIME_ORIGIN}/",
                    "capabilities": {
                        "embedded_viewport": True,
                        "deep_link_conversation": True,
                        "native_swarm_board": True,
                        "guest_invites": True,
                        "theme_sync": True,
                    },
                },
            },
            "capabilities": {
                "inference_attached": True,
                "memory_enrolled": True,
                "internet_egress": True,
            },
        },
        "/api/v1/me/benches": {
            "active_sandbox_id": "sbx-alice",
            "owned": [
                {
                    "sandbox_id": "sbx-alice",
                    "owner_principal": ALICE_PRINCIPAL,
                    "owner_username": "alice",
                    "track": "admin",
                    "status": "ready",
                    "relationship": "owner",
                    "switch_path": "/_anvil/mine",
                    "storage": {
                        "used_bytes": int(2.4 * gib),
                        "limit_bytes": 16 * gib,
                        "used_inodes": 18420,
                        "limit_inodes": 524288,
                    },
                    "toolchains": ["Go 1.24", "Node v24", "Python 3.12", "Rust 1.86"],
                }
            ],
            "invited": [
                {
                    "sandbox_id": "sbx-bob",
                    "owner_principal": BOB_PRINCIPAL,
                    "owner_username": "bob",
                    "track": "guest",
                    "status": "ready",
                    "relationship": "collaborator",
                    "switch_path": "/_anvil/switch/sbx-bob",
                    "storage": {
                        "used_bytes": int(4.1 * gib),
                        "limit_bytes": 16 * gib,
                        "used_inodes": 31200,
                        "limit_inodes": 524288,
                    },
                    "toolchains": ["Node v24", "Python 3.12"],
                }
            ],
            "invites": [
                {
                    "invite_id": "inv-pair-01",
                    "sandbox_id": "sbx-alice",
                    "join_path": "/_anvil/join/sbx-alice/tok-pair-01",
                    "label": "Pairing session with @bob",
                    "created_at": "2026-12-26T08:00:00Z",
                    "expires_at": "2026-12-27T08:00:00Z",
                    "max_uses": 3,
                    "uses": 1,
                }
            ],
        },
        "/api/v1/me/capabilities": {
            "memory_enrolled": True,
            "memory_bank_id": "bank-alice-personal",
            "available_models": [
                "anvil/llm.primary",
                "anvil/llm.fast",
                "anvil/llm.coder",
                "anvil/embed.default",
            ],
            "router_keys": [
                {
                    "key_id": "rk-primary-01",
                    "label": "CLI & Local Tooling",
                    "allowed_models": ["anvil/llm.primary", "anvil/llm.fast"],
                    "status": "active",
                    "created_at": "2026-12-20T10:00:00Z",
                    "last_used_at": "2026-12-26T09:15:00Z",
                }
            ],
            "device_login_url": "https://auth.example.test/device",
            "account_url": "https://auth.example.test/account",
            "cli_download_url": "https://portal.example.test/cli",
        },
        "/api/v1/me/state/prds": {
            "prds": [
                {
                    "id": "PRD-bench-web-mvp",
                    "title": "Anvil Bench Web MVP",
                    "status": "approved",
                    "revision": 4,
                    "open_decisions": 1,
                    "ready_tasks": 2,
                    "active_claims": 1,
                    "total_tasks": 11,
                    "conflict_count": 1,
                },
                {
                    "id": "PRD-bench-state-and-swarm",
                    "title": "State & Persistent Bot Swarm",
                    "status": "approved",
                    "revision": 2,
                    "open_decisions": 0,
                    "ready_tasks": 0,
                    "active_claims": 0,
                    "total_tasks": 6,
                    "conflict_count": 0,
                },
            ]
        },
        "/api/v1/me/state/tasks": {
            "prd_id": "PRD-bench-web-mvp",
            "counts": {
                "ready": 1,
                "active": 1,
                "in_review": 1,
                "done": 8,
                "blocked": 0,
                "conflicts": 1,
            },
            "tasks": [
                {
                    "id": "bench-web-mvp:T508",
                    "title": "First-Customer MVP E2E qualification and viewport suite",
                    "status": "active",
                    "priority": "critical",
                    "wave": 4,
                    "holder": "t508-qual",
                    "dependencies": ["T503", "T504", "T505", "T506", "T507"],
                    "conflict": False,
                    "conflict_files": [],
                    "worktree_path": ".anvil-rs-worktrees/wt-bench-web-mvp-t508",
                    "branch": "agent/bench-web-mvp-t508",
                },
                {
                    "id": "bench-web-mvp:T505",
                    "title": "3-pane State & Swarm Control Room",
                    "status": "in_review",
                    "priority": "critical",
                    "wave": 3,
                    "holder": "impl-1",
                    "dependencies": ["T502"],
                    "conflict": True,
                    "conflict_reason": "Overlapping CSS rule review pending",
                    "conflict_files": ["web/src/views/SwarmBoard.css"],
                    "worktree_path": ".anvil-rs-worktrees/wt-bench-web-mvp-t505",
                    "branch": "agent/bench-web-mvp-t505",
                },
                {
                    "id": "bench-web-mvp:T509",
                    "title": "Proxy Vellum HTML interstitials",
                    "status": "done",
                    "priority": "critical",
                    "wave": 2,
                    "holder": None,
                    "dependencies": ["T501"],
                    "conflict": False,
                    "conflict_files": [],
                    "worktree_path": None,
                    "branch": None,
                },
            ],
        },
        "/api/v1/me/swarms": {
            "swarms": [
                {
                    "id": "swarm-bench-web-mvp",
                    "goal": "Coordinate Wave 4 First-Customer MVP verification and release sign-off.",
                    "status": "active",
                    "policy": {
                        "defaultModel": "anvil/llm.primary",
                        "allowedProviders": ["anvil"],
                        "meteredProviders": ["openrouter"],
                        "requireOptInForMetered": True,
                        "maxWorkers": 8,
                        "defaultOnLimit": "pause",
                        "defaultMaxTokens": 200000,
                    },
                    "availableModels": [
                        "anvil/llm.primary",
                        "anvil/llm.fast",
                        "anvil/llm.coder",
                    ],
                    "members": [
                        {
                            "name": "prd-lead",
                            "roleId": "prd-lead",
                            "roleTitle": "PRD Lead",
                            "roleSource": "anvil.state",
                            "conversation": "conv-prd-lead-1",
                            "workspaceMode": "inherit",
                            "worktreePath": None,
                            "model": "anvil/llm.primary",
                            "budget": {
                                "allowedProviders": ["anvil"],
                                "maxTokens": 200000,
                                "onLimit": "pause",
                            },
                            "tokensUsed": 42000,
                            "paused": False,
                            "fallbackActive": False,
                            "archived": False,
                            "joinedAt": 1735200000000,
                        },
                        {
                            "name": "impl-1",
                            "roleId": "implementer",
                            "roleTitle": "Implementer",
                            "roleSource": "anvil.state",
                            "conversation": "conv-impl-1",
                            "workspaceMode": "branch",
                            "worktreePath": ".anvil-rs-worktrees/wt-bench-web-mvp-t508",
                            "model": "anvil/llm.primary",
                            "budget": {
                                "allowedProviders": ["anvil"],
                                "maxTokens": 120000,
                                "onLimit": "pause",
                            },
                            "tokensUsed": 94800,
                            "paused": False,
                            "fallbackActive": False,
                            "archived": False,
                            "joinedAt": 1735200001000,
                        },
                        {
                            "name": "verifier",
                            "roleId": "verifier",
                            "roleTitle": "Verifier",
                            "roleSource": "local",
                            "conversation": "conv-verifier-1",
                            "workspaceMode": "inherit",
                            "worktreePath": None,
                            "model": "anvil/llm.primary",
                            "budget": {
                                "allowedProviders": ["anvil"],
                                "maxTokens": 200000,
                                "onLimit": "fallback-local",
                            },
                            "tokensUsed": 18500,
                            "paused": False,
                            "fallbackActive": False,
                            "archived": False,
                            "joinedAt": 1735200002000,
                        },
                    ],
                    "posts": [
                        {
                            "seq": 1,
                            "at": 1735200010000,
                            "from": "prd-lead",
                            "kind": "brief",
                            "body": "@impl-1 wire App.tsx and build deterministic web/dist/.",
                            "mentions": ["impl-1"],
                            "requestId": "req-qual-1",
                        },
                        {
                            "seq": 2,
                            "at": 1735200020000,
                            "from": "impl-1",
                            "kind": "message",
                            "body": "Wired all 5 workspaces and Operator Console tabs. @verifier ready for viewport audit.",
                            "mentions": ["verifier"],
                            "requestId": "req-qual-2",
                        },
                        {
                            "seq": 3,
                            "at": 1735200030000,
                            "from": "verifier",
                            "kind": "review",
                            "body": "@prd-lead verified strict nonce CSP and zero overflow across desktop and mobile.",
                            "mentions": ["prd-lead"],
                            "requestId": "req-qual-3",
                        },
                    ],
                }
            ]
        },
        "/api/v1/admin/users": {
            "users": [
                {
                    "principal": ALICE_PRINCIPAL,
                    "username": "alice",
                    "email": "alice@example.test",
                    "role": "admin",
                    "track": "admin",
                    "grants": ["bench:admin", "bench:member", "router:inference", "memory:personal"],
                    "disabled": False,
                    "protected": True,
                    "sandbox_id": "sbx-alice",
                    "password_setup_requested": False,
                    "created_at": "2026-12-01T10:00:00Z",
                },
                {
                    "principal": BOB_PRINCIPAL,
                    "username": "bob",
                    "email": "bob@example.test",
                    "role": "member",
                    "track": "guest",
                    "grants": ["bench:member", "router:inference", "memory:personal"],
                    "disabled": False,
                    "protected": False,
                    "sandbox_id": "sbx-bob",
                    "password_setup_requested": False,
                    "created_at": "2026-12-10T14:30:00Z",
                },
                {
                    "principal": CAROL_PRINCIPAL,
                    "username": "carol",
                    "email": "carol@example.test",
                    "role": "member",
                    "track": "guest",
                    "grants": ["bench:member"],
                    "disabled": True,
                    "protected": False,
                    "sandbox_id": "sbx-carol",
                    "password_setup_requested": True,
                    "created_at": "2026-12-22T09:00:00Z",
                },
            ]
        },
        "/api/v1/admin/approvals": {
            "approvals": [
                {
                    "approval_id": "appr-bob-01",
                    "principal": BOB_PRINCIPAL,
                    "username": "bob",
                    "requested_models": ["anvil/llm.primary", "anvil/llm.coder"],
                    "reason": "Need coder model access for Rust workspace builds.",
                    "status": "pending",
                    "created_at": "2026-12-26T06:00:00Z",
                }
            ]
        },
        "/api/v1/admin/fleet": {
            "capacity": {
                "active_guests": 2,
                "max_sandboxes": 12,
                "data_free_bytes": 180 * gib,
                "data_min_free_bytes": 32 * gib,
            },
            "edge": {
                "tunnel_healthy": True,
                "active_connectors": 4,
                "caddy_leaf_expires_in_seconds": 60 * 86400,
                "connect_gateway_cert_expires_seconds": 18 * 3600,
                "authelia_healthy": True,
                "proxy_healthy": True,
                "provisioner_healthy": True,
                "egress_proxy_healthy": True,
            },
            "sandboxes": [
                {
                    "sandbox_id": "sbx-alice",
                    "username": "alice",
                    "role": "admin",
                    "phase": "ready",
                    "port": 18501,
                    "disk_used_bytes": int(2.4 * gib),
                    "disk_limit_bytes": 16 * gib,
                    "inodes_used": 18420,
                    "inodes_limit": 524288,
                    "memory_attached": True,
                    "image_current": True,
                    "active_ws_connections": 2,
                },
                {
                    "sandbox_id": "sbx-bob",
                    "username": "bob",
                    "role": "member",
                    "phase": "ready",
                    "port": 18502,
                    "disk_used_bytes": int(4.1 * gib),
                    "disk_limit_bytes": 16 * gib,
                    "inodes_used": 31200,
                    "inodes_limit": 524288,
                    "memory_attached": True,
                    "image_current": False,
                    "active_ws_connections": 1,
                },
            ],
        },
        "/api/v1/admin/health": {
            "status": "healthy",
            "checked_at": "2026-12-26T12:00:00Z",
            "probes": [
                {
                    "name": "cloudflare_tunnel",
                    "status": "healthy",
                    "message": "4 active connectors registered.",
                    "active_connectors": 4,
                    "latency_ms": 14,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
                {
                    "name": "caddy_leaf_cert",
                    "status": "healthy",
                    "message": "TLS leaf valid for 60 days.",
                    "seconds_to_expiry": 60 * 86400,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
                {
                    "name": "connect_gateway_cert",
                    "status": "healthy",
                    "message": "24h Connect gateway cert valid.",
                    "seconds_to_expiry": 18 * 3600,
                    "restart_window": False,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
                {
                    "name": "authelia",
                    "status": "healthy",
                    "message": "Identity provider reachable.",
                    "latency_ms": 8,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
                {
                    "name": "bench-proxy",
                    "status": "healthy",
                    "message": "Loopback proxy listening.",
                    "latency_ms": 2,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
                {
                    "name": "bench-egress",
                    "status": "healthy",
                    "message": "SSRF-filtered egress online.",
                    "latency_ms": 3,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
                {
                    "name": "bench-api",
                    "status": "healthy",
                    "message": "Control API healthy.",
                    "latency_ms": 1,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
                {
                    "name": "bench-provisioner",
                    "status": "healthy",
                    "message": "Provisioner socket ready.",
                    "latency_ms": 2,
                    "checked_at": "2026-12-26T12:00:00Z",
                },
            ],
            "backup": {
                "healthy": True,
                "method": "restic-mounted-tree",
                "last_snapshot_id": "snap-20261226-001",
                "last_snapshot_at": "2026-12-26T04:00:00Z",
                "last_verified_at": "2026-12-26T04:12:00Z",
                "status": "verified",
                "preserves_data_dir": True,
            },
        },
    }


class _BenchTestHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], dist_dir: pathlib.Path) -> None:
        self.dist_dir = dist_dir
        self.api_payloads = _stub_api_payloads()
        self.stop_event = threading.Event()
        super().__init__(server_address, _BenchTestRequestHandler)


class _BenchTestRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _serve_sse(self, initial_frame: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        try:
            self.wfile.write(initial_frame)
            self.wfile.flush()
            # Keep the SSE stream open briefly so the UI sees a clean "Live" connection
            # without spinning reconnect loops during viewport inspection.
            self.server.stop_event.wait(timeout=3.0)  # type: ignore[attr-defined]
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        req_path = parsed.path
        server: _BenchTestHTTPServer = self.server  # type: ignore[assignment]

        # SSE endpoints
        if req_path == "/api/v1/me/bench/events":
            frame = (
                b"id: 1\n"
                b"event: provisioning_progress\n"
                b'data: {"event":"provisioning_progress","sandbox_id":"sbx-alice","stage":"ready","step":6,"total_steps":6,"message":"Bench ready"}\n\n'
            )
            self._serve_sse(frame)
            return

        if req_path.startswith("/api/v1/me/swarms/") and req_path.endswith("/board/events"):
            frame = b": connected\n\n"
            self._serve_sse(frame)
            return

        # JSON Control API endpoints
        if req_path.startswith("/api/v1/"):
            payload = server.api_payloads.get(req_path)
            if payload is None:
                self._send_bytes(
                    404,
                    "application/json; charset=utf-8",
                    json.dumps({"error": "not_found", "message": f"unknown endpoint {req_path}"}).encode("utf-8"),
                    {
                        "Cache-Control": "no-store",
                        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                    },
                )
                return
            headers = {
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                "X-Anvil-CSRF-Token": CSRF_TOKEN,
            }
            self._send_bytes(
                200,
                "application/json; charset=utf-8",
                json.dumps(payload).encode("utf-8"),
                headers,
            )
            return

        # Static files from web/dist/
        rel = req_path.lstrip("/")
        if rel == "" or rel == "index.html":
            self._serve_index_html(server.dist_dir)
            return

        candidate = (server.dist_dir / rel).resolve()
        dist_root = server.dist_dir.resolve()
        try:
            candidate.relative_to(dist_root)
        except ValueError:
            self._send_bytes(404, "text/plain; charset=utf-8", b"not found")
            return

        if candidate.is_file():
            data = candidate.read_bytes()
            ctype, _ = mimetypes.guess_type(str(candidate))
            if not ctype:
                ctype = "application/octet-stream"
            cache = "public, max-age=31536000, immutable" if rel.startswith("assets/") else "no-cache"
            self._send_bytes(
                200,
                ctype,
                data,
                {
                    "Cache-Control": cache,
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
                },
            )
            return

        if "." in pathlib.PurePosixPath(rel).name:
            self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"asset_not_found"}')
            return

        self._serve_index_html(server.dist_dir)

    def _serve_index_html(self, dist_dir: pathlib.Path) -> None:
        html_bytes = (dist_dir / "index.html").read_bytes()
        nonce = base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode("ascii")
        rendered = html_bytes.replace(CSP_NONCE_PLACEHOLDER.encode("ascii"), nonce.encode("ascii"))
        rendered = rendered.replace(
            RUNTIME_ORIGIN_PLACEHOLDER.encode("ascii"),
            html.escape(RUNTIME_ORIGIN, quote=True).encode("ascii"),
        )
        self._send_bytes(
            200,
            "text/html; charset=utf-8",
            rendered,
            {
                "Cache-Control": "no-store",
                "Content-Security-Policy": _build_html_csp(nonce, RUNTIME_ORIGIN),
            },
        )


class _CDPWebSocket:
    """Minimal stdlib RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: float = 20.0) -> None:
        parsed = urllib.parse.urlsplit(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self._timeout = timeout
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()
        self._next_id = 0

        # Recorded diagnostics across the session
        self.console_errors: list[str] = []
        self.exceptions: list[str] = []
        self.responses: list[dict[str, Any]] = []
        self.loading_failures: list[dict[str, Any]] = []

        self._handshake(host, port, path)

    def _handshake(self, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")
        self._sock.sendall(req)

        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket closed during handshake")
            self._buf.extend(chunk)

        sep = self._buf.index(b"\r\n\r\n")
        header_bytes = bytes(self._buf[:sep])
        del self._buf[: sep + 4]

        header_text = header_bytes.decode("iso-8859-1")
        status_line = header_text.splitlines()[0]
        if "101" not in status_line:
            raise RuntimeError(f"CDP WebSocket handshake rejected: {status_line}")

        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in header_text:
            raise RuntimeError("CDP WebSocket Sec-WebSocket-Accept mismatch")

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("CDP WebSocket closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray()
        header.append(0x80 | opcode)
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

            if opcode == 0x8:  # close
                raise EOFError("CDP WebSocket closed by browser")
            if opcode == 0x9:  # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # pong
                continue
            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8")

    def _handle_event(self, msg: dict[str, Any]) -> None:
        method = msg.get("method", "")
        params = msg.get("params", {})

        if method == "Fetch.requestPaused":
            req_id = params.get("requestId")
            url = params.get("request", {}).get("url", "")
            if req_id and url.startswith(RUNTIME_ORIGIN):
                body_html = (
                    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                    "<title>Synthetic Runtime</title></head>"
                    "<body><main>Synthetic isolated runtime viewport</main></body></html>"
                )
                self._send_raw_command(
                    "Fetch.fulfillRequest",
                    {
                        "requestId": req_id,
                        "responseCode": 200,
                        "responseHeaders": [
                            {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                            {"name": "Cache-Control", "value": "no-store"},
                        ],
                        "body": base64.b64encode(body_html.encode("utf-8")).decode("ascii"),
                    },
                )
            elif req_id:
                self._send_raw_command("Fetch.continueRequest", {"requestId": req_id})
            return

        if method == "Runtime.consoleAPICalled":
            if params.get("type") == "error":
                args = params.get("args", [])
                text = " ".join(str(a.get("value", a.get("description", ""))) for a in args)
                self.console_errors.append(text.strip() or "<console error>")
            return

        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            desc = details.get("exception", {}).get("description") or details.get("text") or "uncaught exception"
            self.exceptions.append(str(desc))
            return

        if method == "Log.entryAdded":
            entry = params.get("entry", {})
            if entry.get("level") == "error":
                self.console_errors.append(f"[{entry.get('source', 'log')}] {entry.get('text', '')}")
            return

        if method == "Network.responseReceived":
            resp = params.get("response", {})
            self.responses.append(
                {
                    "url": resp.get("url", ""),
                    "status": resp.get("status", 0),
                    "headers": {k.lower(): v for k, v in (resp.get("headers") or {}).items()},
                    "type": params.get("type", ""),
                }
            )
            return

        if method == "Network.loadingFailed":
            if not params.get("canceled"):
                self.loading_failures.append(params)

    def _send_raw_command(self, method: str, params: dict[str, Any] | None = None) -> int:
        self._next_id += 1
        cmd_id = self._next_id
        payload = {"id": cmd_id, "method": method}
        if params:
            payload["params"] = params
        self._send_frame(0x1, json.dumps(payload).encode("utf-8"))
        return cmd_id

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cmd_id = self._send_raw_command(method, params)
        while True:
            raw = self._recv_message()
            msg = json.loads(raw)
            if "method" in msg:
                self._handle_event(msg)
                continue
            if msg.get("id") == cmd_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result", {})

    def drain_events(self, duration: float = 0.15) -> None:
        """Read any pending CDP frames without shrinking the per-frame socket timeout."""
        deadline = time.monotonic() + duration
        self._sock.settimeout(self._timeout)
        while True:
            if not self._buf:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                readable, _, _ = select.select([self._sock], [], [], remaining)
                if not readable:
                    break
            raw = self._recv_message()
            msg = json.loads(raw)
            if "method" in msg:
                self._handle_event(msg)
            if time.monotonic() >= deadline and not self._buf:
                break

    def eval_js(self, expression: str) -> Any:
        result = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
        )
        if "exceptionDetails" in result:
            raise RuntimeError(f"JS evaluation failed: {result['exceptionDetails']}")
        return result.get("result", {}).get("value")

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


def _wait_for_cdp_port(user_data_dir: pathlib.Path, proc: subprocess.Popen[bytes], timeout: float = 15.0) -> int:
    port_file = user_data_dir / "DevToolsActivePort"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"Chrome exited early (rc={proc.returncode}): {stderr}")
        if port_file.is_file():
            lines = port_file.read_text(encoding="utf-8").splitlines()
            if lines and lines[0].strip().isdigit():
                return int(lines[0].strip())
        time.sleep(0.05)
    raise TimeoutError("Timed out waiting for Chrome DevToolsActivePort")


def _open_page_ws_url(cdp_port: int) -> str:
    req = urllib.request.Request(f"http://127.0.0.1:{cdp_port}/json/list")
    with urllib.request.urlopen(req, timeout=5) as resp:
        targets = json.loads(resp.read().decode("utf-8"))
    for target in targets:
        if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
            return str(target["webSocketDebuggerUrl"])
    raise RuntimeError(f"No Chrome page target found in {targets}")


class TestUIViewportsAndStrictCSP(unittest.TestCase):
    """Drives real headless Chrome against built web/dist/ across desktop & mobile in both themes."""

    server: _BenchTestHTTPServer
    server_thread: threading.Thread
    base_url: str
    chrome_proc: subprocess.Popen[bytes]
    chrome_dir: pathlib.Path
    cdp: _CDPWebSocket

    @classmethod
    def setUpClass(cls) -> None:
        if not WEB_DIST_DIR.is_dir() or not (WEB_DIST_DIR / "index.html").is_file():
            raise AssertionError(
                f"Built frontend artifact missing at {WEB_DIST_DIR / 'index.html'}; "
                "run `npm --prefix web run build` before running viewport qualification."
            )
        chrome_bin = _discover_chrome_binary()

        cls.server = _BenchTestHTTPServer(("127.0.0.1", 0), WEB_DIST_DIR)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

        cls.chrome_dir = pathlib.Path(tempfile.mkdtemp(prefix="anvil-bench-cdp-"))
        cls.chrome_proc = subprocess.Popen(
            [
                chrome_bin,
                "--headless",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--no-first-run",
                "--no-default-browser-check",
                "--remote-debugging-port=0",
                f"--user-data-dir={cls.chrome_dir}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        try:
            cdp_port = _wait_for_cdp_port(cls.chrome_dir, cls.chrome_proc)
            ws_url = _open_page_ws_url(cdp_port)
            cls.cdp = _CDPWebSocket(ws_url)
            cls.cdp.call("Page.enable")
            cls.cdp.call("Runtime.enable")
            cls.cdp.call("Log.enable")
            cls.cdp.call("Network.enable")
            cls.cdp.call(
                "Fetch.enable",
                {
                    "patterns": [
                        {"urlPattern": f"{RUNTIME_ORIGIN}*", "requestStage": "Request"},
                    ]
                },
            )
            cls.cdp.call("Page.navigate", {"url": f"{cls.base_url}/#active"})
            cls._wait_until(
                "Boolean(document.querySelector('[data-testid=\"app-shell\"]') && !document.body.innerText.includes('Loading bench'))",
                timeout=15.0,
                label="initial shell bootstrap",
            )
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "cdp") and cls.cdp is not None:
            cls.cdp.close()
        if hasattr(cls, "chrome_proc") and cls.chrome_proc is not None:
            try:
                cls.chrome_proc.terminate()
                cls.chrome_proc.wait(timeout=5)
            except Exception:
                try:
                    cls.chrome_proc.kill()
                    cls.chrome_proc.wait(timeout=5)
                except Exception:
                    pass
        if hasattr(cls, "chrome_dir") and cls.chrome_dir.exists():
            shutil.rmtree(cls.chrome_dir, ignore_errors=True)
        if hasattr(cls, "server") and cls.server is not None:
            cls.server.stop_event.set()
            cls.server.shutdown()
            cls.server.server_close()

    @classmethod
    def _wait_until(cls, js_predicate: str, *, timeout: float = 8.0, label: str = "condition") -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            cls.cdp.drain_events(0.05)
            if cls.cdp.eval_js(js_predicate):
                return
            time.sleep(0.05)
        snippet = cls.cdp.eval_js("document.body ? document.body.innerText.slice(0, 400) : ''")
        raise AssertionError(f"Timed out waiting for {label}; body snippet={snippet!r}")

    def _set_viewport(self, width: int, height: int, mobile: bool) -> None:
        self.cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {
                "width": width,
                "height": height,
                "deviceScaleFactor": 1,
                "mobile": mobile,
            },
        )
        self.cdp.drain_events(0.05)

    def _set_theme(self, target_theme: str) -> None:
        current = self.cdp.eval_js("document.documentElement.dataset.theme")
        if current == target_theme:
            return
        clicked = self.cdp.eval_js(
            """(() => {
              const btn = Array.from(document.querySelectorAll('button')).find(
                (b) => /Switch to (Blueprint Night|Vellum Drafting daylight) theme/i.test(b.getAttribute('aria-label') || '')
              );
              if (!btn) return false;
              btn.click();
              return true;
            })()"""
        )
        self.assertTrue(clicked, f"Theme toggle button not found when switching to {target_theme}")
        self._wait_until(
            f"document.documentElement.dataset.theme === {json.dumps(target_theme)}",
            label=f"data-theme={target_theme}",
        )

    def _navigate_workspace(self, workspace_id: str) -> None:
        self.cdp.eval_js(
            f"""(() => {{
              window.location.hash = {json.dumps('#' + workspace_id)};
              window.dispatchEvent(new HashChangeEvent('hashchange'));
            }})()"""
        )
        if workspace_id == "active":
            self._wait_until(
                f"(() => {{ const f = document.querySelector('.ab-iframe'); return Boolean(f && (f.getAttribute('src') || '').startsWith({json.dumps(RUNTIME_ORIGIN)})); }})()",
                label="active workspace iframe ready",
            )
        elif workspace_id == "swarm":
            self._wait_until(
                "document.body.innerText.includes('State & Swarm Control Room') && document.body.innerText.includes('prd-lead')",
                label="swarm workspace ready",
            )
        elif workspace_id == "benches":
            self._wait_until(
                "document.body.innerText.includes('Benches & Invites') && document.body.innerText.includes('sbx-alice')",
                label="benches workspace ready",
            )
        elif workspace_id == "capabilities":
            self._wait_until(
                "document.body.innerText.includes('Capabilities') && document.body.innerText.includes('Router API Keys')",
                label="capabilities workspace ready",
            )
        elif workspace_id == "admin":
            self._wait_until(
                "Boolean(document.querySelector('[data-testid=\"operator-console\"]'))",
                label="admin operator console ready",
            )

    def _click_admin_tab(self, tab_label: str, expected_text: str) -> None:
        clicked = self.cdp.eval_js(
            f"""(() => {{
              const tabs = Array.from(document.querySelectorAll('[data-testid="operator-console"] [role="tab"]'));
              const match = tabs.find((el) => (el.textContent || '').includes({json.dumps(tab_label)}));
              if (!match) return false;
              match.click();
              return true;
            }})()"""
        )
        self.assertTrue(clicked, f"Operator Console tab not found: {tab_label}")
        self._wait_until(
            f"document.body.innerText.includes({json.dumps(expected_text)}) && !document.body.innerText.includes('Loading ')",
            label=f"admin tab {tab_label}",
        )

    def _assert_zero_horizontal_overflow(self, context_label: str) -> None:
        self.cdp.drain_events(0.08)
        metrics = self.cdp.eval_js(
            """(() => {
              const doc = document.documentElement;
              const scrollW = doc.scrollWidth;
              const clientW = doc.clientWidth;
              const offenders = [];
              const containers = document.querySelectorAll(
                '.shell, .topbar, .main, .workspace, .ws-head, .ws-body, .card, .title-block, .operator-console'
              );
              for (const el of containers) {
                const style = window.getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden') continue;
                const r = el.getBoundingClientRect();
                if (r.width > 0 && r.right > clientW + 1) {
                  offenders.push({
                    tag: el.tagName.toLowerCase(),
                    cls: typeof el.className === 'string' ? el.className : '',
                    right: Math.round(r.right),
                    width: Math.round(r.width),
                    clientW,
                  });
                  if (offenders.length >= 8) break;
                }
              }
              return { scrollW, clientW, offenders };
            })()"""
        )
        self.assertLessEqual(
            metrics["scrollW"],
            metrics["clientW"],
            f"Document horizontal overflow in {context_label}: "
            f"scrollWidth={metrics['scrollW']} > clientWidth={metrics['clientW']}; "
            f"offenders={metrics['offenders']}",
        )
        self.assertEqual(
            metrics["offenders"],
            [],
            f"Container overflow beyond viewport in {context_label}: {metrics['offenders']}",
        )

    def test_document_assets_and_strict_csp_headers(self) -> None:
        """Verify HTTP 200 on document & assets, strict nonce CSP, no-store on HTML, zero external CDNs."""
        self.cdp.drain_events(0.1)
        doc_responses = [
            r for r in self.cdp.responses
            if r["url"].rstrip("/") == self.base_url and r["type"] == "Document"
        ]
        self.assertGreater(len(doc_responses), 0, "Expected main HTML document response")
        doc = doc_responses[0]
        self.assertEqual(doc["status"], 200)
        self.assertIn("no-store", doc["headers"].get("cache-control", ""))

        csp = doc["headers"].get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertRegex(csp, r"script-src 'self' 'nonce-[A-Za-z0-9+/_-]+=*'")
        self.assertRegex(csp, r"style-src 'self' 'nonce-[A-Za-z0-9+/_-]+=*'")
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn(f"frame-src {RUNTIME_ORIGIN}", csp)
        self.assertIn("frame-ancestors 'none'", csp)

        asset_responses = [
            r for r in self.cdp.responses
            if r["url"].startswith(f"{self.base_url}/assets/")
        ]
        self.assertGreaterEqual(len(asset_responses), 2, "Expected built JS and CSS assets to load")
        for resp in asset_responses:
            self.assertEqual(resp["status"], 200, f"Asset failed: {resp}")

        # Verify server-injected runtime origin meta matches RUNTIME_ORIGIN
        meta_origin = self.cdp.eval_js(
            "document.querySelector('meta[name=\"anvil-runtime-origin\"]')?.getAttribute('content') || ''"
        )
        self.assertEqual(meta_origin, RUNTIME_ORIGIN)

        # Verify origin-isolated runtime iframe loaded cleanly under frame-src CSP
        runtime_responses = [
            r for r in self.cdp.responses
            if r["url"].startswith(RUNTIME_ORIGIN)
        ]
        self.assertGreater(
            len(runtime_responses),
            0,
            f"Expected origin-isolated runtime iframe response from {RUNTIME_ORIGIN}",
        )
        for resp in runtime_responses:
            self.assertEqual(resp["status"], 200, f"Runtime iframe failed: {resp}")

        # Zero external CDN or third-party origins loaded anywhere
        for resp in self.cdp.responses:
            url = resp["url"]
            allowed = (
                url.startswith(self.base_url)
                or url.startswith(RUNTIME_ORIGIN)
                or url.startswith("data:")
            )
            self.assertTrue(allowed, f"Unexpected external origin loaded: {url}")

    def test_all_workspaces_and_admin_tabs_across_viewports_and_themes(self) -> None:
        """Verify all 5 workspaces + 4 admin sub-tabs at 1280x800 & 390x844 in light & dark themes."""
        for vp_name, width, height, mobile in VIEWPORTS:
            self._set_viewport(width, height, mobile)
            for theme in THEMES:
                self._set_theme(theme)
                for ws_id, _ws_label in WORKSPACES:
                    self._navigate_workspace(ws_id)
                    if ws_id == "admin":
                        for tab_label, expected_heading in ADMIN_TABS:
                            self._click_admin_tab(tab_label, expected_heading)
                            self._assert_zero_horizontal_overflow(
                                f"{vp_name} ({width}x{height}) theme={theme} #admin[{tab_label}]"
                            )
                    else:
                        self._assert_zero_horizontal_overflow(
                            f"{vp_name} ({width}x{height}) theme={theme} #{ws_id}"
                        )

        self.cdp.drain_events(0.15)
        self.assertEqual(
            self.cdp.console_errors,
            [],
            f"Browser console errors detected: {self.cdp.console_errors}",
        )
        self.assertEqual(
            self.cdp.exceptions,
            [],
            f"Uncaught JS exceptions detected: {self.cdp.exceptions}",
        )
        non_sse_failures = [
            f for f in self.cdp.loading_failures
            if f.get("errorText") != "net::ERR_ABORTED"
        ]
        self.assertEqual(
            non_sse_failures,
            [],
            f"Unexpected network loading failures: {non_sse_failures}",
        )


if __name__ == "__main__":
    unittest.main()
