"""CLI entrypoint for `verifymcp` (`pip install verifymcp` / `uvx verifymcp`)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from verifymcp.core import (
    SNAPSHOT_VERSION,
    verify_eu_vat,
    verify_ofac_sanctions,
    verify_sam_exclusion,
    verify_usitc_hts_duty,
)
from verifymcp.server import SERVER_INFO, serve_http, serve_stdio


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verifymcp",
        description="VerifyMCP — Deterministic OFAC, EU VAT, SAM.gov & USITC HTS MCP server + CLI with HMAC-SHA256 audit receipts.",
    )
    parser.add_argument("--version", action="store_true", help="Print version and registry snapshot.")
    parser.add_argument("--stdio", action="store_true", help="Run MCP JSON-RPC 2.0 server over stdio (default when no subcommand given).")
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP MCP server (/mcp).")
    parser.add_argument("--host", default="0.0.0.0", help="HTTP bind host (default: 0.0.0.0).")
    parser.add_argument("--port", type=int, default=None, help="HTTP bind port (default: $PORT or 8080).")

    sub = parser.add_subparsers(dest="command")

    p_ofac = sub.add_parser("check-ofac", help="Screen an entity name against OFAC SDN aliases.")
    p_ofac.add_argument("entity_name", help="Legal entity or counterparty name.")
    p_ofac.add_argument("--country", default="", help="Optional ISO-2 country code.")

    p_vat = sub.add_parser("check-vat", help="Validate an EU Member State VAT number and checksum.")
    p_vat.add_argument("vat_number", help="EU VAT ID with 2-letter country prefix (e.g. BE0403170701).")

    p_sam = sub.add_parser("check-sam", help="Screen a contractor name or UEI against GSA SAM.gov exclusions.")
    p_sam.add_argument("--name", default="", help="Contractor legal name.")
    p_sam.add_argument("--uei", default="", help="12-character SAM.gov UEI.")

    p_hts = sub.add_parser("check-hts", help="Compute late-2026 USITC HTS Rev 24 stacked import duty.")
    p_hts.add_argument("hts_code", help="10-digit USITC HTS code (e.g. 8507.60.0020).")
    p_hts.add_argument("--sku", default="CLI-SKU", help="Optional SKU identifier.")
    p_hts.add_argument("--origin", default="CN", help="ISO-2 country of origin (default: CN).")
    p_hts.add_argument("--mode", choices=["ocean", "air"], default="ocean", help="Shipment mode (default: ocean).")
    p_hts.add_argument("--value", type=float, default=25000.0, help="Customs value per entry in USD.")
    p_hts.add_argument("--entries", type=int, default=1, help="Entries per year.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"verifymcp {SERVER_INFO['version']} (snapshot {SNAPSHOT_VERSION})")
        return 0

    if args.command == "check-ofac":
        result = verify_ofac_sanctions(args.entity_name, args.country)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    if args.command == "check-vat":
        result = verify_eu_vat(args.vat_number)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    if args.command == "check-sam":
        result = verify_sam_exclusion(args.name, args.uei)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    if args.command == "check-hts":
        result = verify_usitc_hts_duty(
            sku=args.sku,
            hts_code=args.hts_code,
            origin_country=args.origin,
            shipment_mode=args.mode,
            customs_value_per_entry_usd=args.value,
            entries_per_year=args.entries,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    if args.http:
        serve_http(port=args.port, host=args.host)
        return 0

    serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
