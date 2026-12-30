"""VerifyMCP Server v1.1 — Streamable HTTP (/mcp) + JWKS (/.well-known/jwks.json) + stdio MCP JSON-RPC 2.0.

100% pure Python stdlib (zero pip dependencies).
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from verifymcp_core import (
    DEFAULT_JWKS_URL,
    SNAPSHOT_VERSION,
    get_jwks,
    verify_eu_vat,
    verify_gleif_lei,
    verify_ofac_sanctions,
    verify_sam_exclusion,
    verify_usitc_hts_duty,
)

SERVER_INFO = {
    "name": "verifymcp",
    "version": "1.1.0",
    "receipt_version": "1.1",
    "signature_algorithm": "Ed25519",
    "jwks_url": DEFAULT_JWKS_URL,
    "registry_snapshot": SNAPSHOT_VERSION,
    "homepage": "https://hebadi.github.io/verifymcp/",
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "verify_ofac_sanctions",
        "description": "Deterministically screen an entity name against US Treasury OFAC SDN aliases with an Ed25519 signed Audit Receipt v1.1.",
        "price_per_call_usd": 0.05,
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_name": {"type": "string", "description": "Legal entity or counterparty name"},
                "country": {"type": "string", "description": "Optional ISO-2 country code"},
                "match_threshold": {"type": "number", "description": "Optional match threshold (0.1-1.0, default 0.5)"},
            },
            "required": ["entity_name"],
        },
    },
    {
        "name": "verify_eu_vat",
        "description": "Validate EU Member State VAT syntax, statutory checksums, and live EU VIES registration (returning checkId & verifiedAt) with an Ed25519 Audit Receipt v1.1.",
        "price_per_call_usd": 0.03,
        "inputSchema": {
            "type": "object",
            "properties": {
                "vat_number": {"type": "string", "description": "EU VAT ID with 2-letter country prefix"},
                "live_vies": {"type": "boolean", "description": "Query live EU Commission VIES REST API for registration checkId/verifiedAt (default true)"},
            },
            "required": ["vat_number"],
        },
    },
    {
        "name": "verify_gleif_lei",
        "description": "Validate a 20-character ISO 17442 Legal Entity Identifier (Mod-97-10 checksum) and query live official GLEIF registry status with an Ed25519 Audit Receipt v1.1.",
        "price_per_call_usd": 0.03,
        "inputSchema": {
            "type": "object",
            "properties": {
                "lei": {"type": "string", "description": "20-character ISO 17442 LEI (e.g. HWUPKR0MPOU8FGXBT394)"},
                "live_gleif": {"type": "boolean", "description": "Query live official GLEIF API (default true)"},
            },
            "required": ["lei"],
        },
    },
    {
        "name": "verify_sam_exclusion",
        "description": "Deterministically screen a US federal contractor name or UEI against GSA SAM.gov debarment records with an Ed25519 Audit Receipt v1.1.",
        "price_per_call_usd": 0.05,
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_name": {"type": "string", "description": "Contractor legal name"},
                "uei": {"type": "string", "description": "Optional 12-character SAM.gov UEI"},
                "match_threshold": {"type": "number", "description": "Optional match threshold (0.1-1.0, default 0.5)"},
            },
        },
    },
    {
        "name": "verify_usitc_hts_duty",
        "description": "Deterministically compute late-2026 USITC HTS Rev 24 stacked import duties (MFN + Sec 301 + Sec 232 + MPF + HMF) with an Ed25519 Audit Receipt v1.1.",
        "price_per_call_usd": 0.05,
        "inputSchema": {
            "type": "object",
            "properties": {
                "sku": {"type": "string"},
                "hts_code": {"type": "string"},
                "origin_country": {"type": "string"},
                "shipment_mode": {"type": "string", "enum": ["ocean", "air"]},
                "customs_value_per_entry_usd": {"type": "number"},
                "entries_per_year": {"type": "integer"},
            },
            "required": ["sku", "hts_code", "origin_country"],
        },
    },
]

TOOL_PRICES = {t["name"]: t["price_per_call_usd"] for t in TOOL_DEFINITIONS}


def _require_payment_enabled() -> bool:
    return os.environ.get("VERIFYMCP_REQUIRE_PAYMENT", "false").strip().lower() in ("1", "true", "yes")


def _valid_api_keys() -> set[str]:
    raw = os.environ.get("VERIFYMCP_API_KEYS", "")
    return {k.strip() for k in raw.split(",") if k.strip()}


def authorize_call(tool_name: str, headers: dict[str, str]) -> tuple[int, dict[str, Any] | None]:
    if not _require_payment_enabled():
        return 200, None
    norm = {k.lower(): v for k, v in headers.items()}
    auth = norm.get("authorization", "")
    if auth.startswith("Bearer ") and auth[7:].strip() in _valid_api_keys():
        return 200, None
    if norm.get("x-payment") or norm.get("x-stripe-payment-token"):
        return 200, None
    price = TOOL_PRICES.get(tool_name, 0.05)
    return 402, {
        "error": "payment_required",
        "protocol": ["x402", "stripe-mcp-spt", "bearer-api-subscription"],
        "tool": tool_name,
        "amount_usd": price,
        "subscription_plans_url": "https://hebadi.github.io/verifymcp/#pricing",
    }


def dispatch_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == "verify_ofac_sanctions":
        return verify_ofac_sanctions(
            str(arguments.get("entity_name", "")),
            str(arguments.get("country", "")),
            match_threshold=float(arguments.get("match_threshold", 0.5)),
        )
    if tool_name == "verify_eu_vat":
        return verify_eu_vat(
            str(arguments.get("vat_number", "")),
            live_vies=bool(arguments.get("live_vies", True)),
        )
    if tool_name == "verify_gleif_lei":
        return verify_gleif_lei(
            str(arguments.get("lei", "")),
            live_gleif=bool(arguments.get("live_gleif", True)),
        )
    if tool_name == "verify_sam_exclusion":
        return verify_sam_exclusion(
            str(arguments.get("entity_name", "")),
            str(arguments.get("uei", "")),
            match_threshold=float(arguments.get("match_threshold", 0.5)),
        )
    if tool_name == "verify_usitc_hts_duty":
        return verify_usitc_hts_duty(
            sku=str(arguments.get("sku", "SKU-1")),
            hts_code=str(arguments.get("hts_code", "")),
            origin_country=str(arguments.get("origin_country", "CN")),
            shipment_mode=str(arguments.get("shipment_mode", "ocean")),
            customs_value_per_entry_usd=float(arguments.get("customs_value_per_entry_usd", 25000.0)),
            entries_per_year=int(arguments.get("entries_per_year", 1)),
        )
    raise KeyError(f"Unknown tool: {tool_name}")


def handle_jsonrpc(req: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any] | None]:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return 202, None
    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return 200, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": SERVER_INFO,
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}
    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        code, challenge = authorize_call(tool_name, headers or {})
        if code == 402:
            return 402, {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": 402, "message": "Payment Required", "data": challenge},
            }
        try:
            output = dispatch_tool(tool_name, arguments)
        except (KeyError, ValueError) as exc:
            return 400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}
        return 200, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(output, sort_keys=True)}],
                "structuredContent": output,
            },
        }
    return 400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


class VerifyMcpHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8") if payload is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Payment, X-Stripe-Payment-Token, Mcp-Session-Id",
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        self._send_json(204, None)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/mcp/.well-known/glama.json", "/.well-known/glama.json"):
            self._send_json(
                200,
                {
                    "$schema": "https://glama.ai/mcp/schemas/connector.json",
                    "claim": os.environ.get("VERIFYMCP_GLAMA_CLAIM", "glama_claim__jcycpZQ5boacvt4sqkg8APcT4_TTNVG"),
                },
            )
            return
        if path == "/.well-known/jwks.json":
            self._send_json(200, get_jwks())
            return
        if path in ("/", "/health", "/.well-known/mcp.json"):
            self._send_json(
                200,
                {
                    "status": "ok",
                    "server": SERVER_INFO,
                    "transport": "streamable-http",
                    "mcp_endpoint": "/mcp",
                    "jwks_endpoint": "/.well-known/jwks.json",
                    "tools": [t["name"] for t in TOOL_DEFINITIONS],
                    "payment_gate_active": _require_payment_enabled(),
                },
            )
            return
        self._send_json(404, {"error": "not_found", "mcp_endpoint": "/mcp", "jwks_endpoint": "/.well-known/jwks.json"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path not in ("/mcp", "/"):
            self._send_json(404, {"error": "not_found", "mcp_endpoint": "/mcp"})
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 1_000_000:
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid body size"}})
            return
        try:
            req = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            return
        hdrs = {k: v for k, v in self.headers.items()}
        status, resp = handle_jsonrpc(req, hdrs)
        self._send_json(status, resp)


def serve_stdio() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req = json.loads(raw)
        _, resp = handle_jsonrpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def serve_http(port: int | None = None, host: str = "0.0.0.0") -> None:
    resolved_port = port if port is not None else int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer((host, resolved_port), VerifyMcpHandler)
    server.serve_forever()


if __name__ == "__main__":
    if "--stdio" in sys.argv:
        serve_stdio()
    else:
        serve_http()
