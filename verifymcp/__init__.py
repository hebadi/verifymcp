"""VerifyMCP — Deterministic Compliance & Trade Verification MCP Server + Paid API."""

from verifymcp.core import (
    SNAPSHOT_VERSION,
    sign_audit_receipt,
    verify_audit_receipt,
    verify_eu_vat,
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

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "SNAPSHOT_VERSION",
    "SERVER_INFO",
    "TOOL_DEFINITIONS",
    "authorize_call",
    "dispatch_tool",
    "handle_jsonrpc",
    "serve_http",
    "serve_stdio",
    "verify_audit_receipt",
    "verify_eu_vat",
    "verify_ofac_sanctions",
    "verify_sam_exclusion",
    "verify_usitc_hts_duty",
]
