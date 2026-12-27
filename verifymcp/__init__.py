"""VerifyMCP v1.1 — Deterministic Compliance & Trade Verification MCP Server + Paid API."""

from verifymcp.core import (
    SNAPSHOT_VERSION,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    get_jwks,
    sign_audit_receipt,
    verify_audit_receipt,
    verify_eu_vat,
    verify_gleif_lei,
    verify_ofac_sanctions,
    verify_sam_exclusion,
    verify_usitc_hts_duty,
)
from verifymcp.server import (
    SERVER_INFO,
    TOOL_DEFINITIONS,
    authorize_call,
    dispatch_tool,
    handle_jsonrpc,
    serve_http,
    serve_stdio,
)

__version__ = "1.1.0"

__all__ = [
    "__version__",
    "SNAPSHOT_VERSION",
    "SERVER_INFO",
    "TOOL_DEFINITIONS",
    "authorize_call",
    "dispatch_tool",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "get_jwks",
    "handle_jsonrpc",
    "serve_http",
    "serve_stdio",
    "sign_audit_receipt",
    "verify_audit_receipt",
    "verify_eu_vat",
    "verify_gleif_lei",
    "verify_ofac_sanctions",
    "verify_sam_exclusion",
    "verify_usitc_hts_duty",
]
