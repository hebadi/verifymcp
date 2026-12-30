# VerifyMCP v1.1 — Zero-Hallucination Compliance & Trade Verification for AI Agents

[![VerifyMCP Glama MCP server](https://glama.ai/mcp/servers/hebadi/verifymcp/badges/score.svg)](https://glama.ai/mcp/servers/hebadi/verifymcp)
[![VerifyMCP Glama Hosted Connector](https://glama.ai/mcp/connectors/app.run.us-east1.verifymcp-82337603743/verify-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/app.run.us-east1.verifymcp-82337603743/verify-mcp)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/hebadi/verifymcp)

![VerifyMCP — Zero-Hallucination Compliance for AI Agents](https://hebadi.github.io/verifymcp/og-card.jpg)

**Stop AI agents from guessing sanctions, EU VAT numbers, entity IDs, or US tariffs.** VerifyMCP gives Claude Desktop, Cursor, Windsurf, LangGraph, and FinOps agents **5 deterministic regulatory lookups** — and wraps every answer in an offline-verifiable **Ed25519 Audit Receipt (v1.1)** backed by public JWKS (`/.well-known/jwks.json`) with zero external Python dependencies.

> **Interactive Playground:** https://hebadi.github.io/verifymcp/ · **AI Agent Index (`llms.txt`):** https://hebadi.github.io/verifymcp/llms.txt
> **Hosted Streamable HTTP Endpoint (No Auth Sandbox):** `https://verifymcp-82337603743.us-east1.run.app/mcp`
> **Live Ed25519 Public JWKS:** https://verifymcp-82337603743.us-east1.run.app/.well-known/jwks.json
> **Glama Hosted Connector:** https://glama.ai/mcp/connectors/app.run.us-east1.verifymcp-82337603743/verify-mcp · **Glama Server Listing:** https://glama.ai/mcp/servers/hebadi/verifymcp
> **mcpservers.org Listing:** https://mcpservers.org/servers/hebadi/verifymcp · **Audit Receipt v1.1 Spec:** https://hebadi.github.io/verifymcp/deterministic-mcp-audit-receipts.html

## Deterministic MCP Tools (`JSON-RPC 2.0`)

| Tool | Authoritative Registry | Deterministic Guarantee |
|---|---|---|
| `verify_ofac_sanctions` | US Treasury OFAC SDN | Normalized alias screening (`BLOCK_SANCTION_MATCH` / `CLEAR_NO_MATCH`) + explicit `match_threshold` & `list_version` |
| `verify_eu_vat` | EU VIES VAT API + Rules | Member State regex + statutory checksums (DE ISO 7064, BE/FR mod-97, IT Luhn) + **live EU VIES `vies_check_id` & `vies_verified_at_utc`** (clean offline fallback) |
| `verify_gleif_lei` | Global LEI Foundation (GLEIF) | **ISO 17442 Mod-97-10 checksum** + **live official GLEIF API** (`legal_name`, `entity_status`, `registration_status`, `managing_lou`) |
| `verify_sam_exclusion` | US GSA SAM.gov Exclusions | UEI & entity federal debarment screening (`EXCLUDED_DEBARRED` / `CLEAR_ELIGIBLE`) |
| `verify_usitc_hts_duty` | USITC 2026 HTS Revision 24 | Stacked MFN + Sec 301 CN + Sec 301 FL (Sec 232 exempt) + Sec 232 + clamped MPF + Ocean HMF |

## Quick Start

### Option 1: Hosted Streamable HTTP (Zero Install)

```json
{
  "mcpServers": {
    "verifymcp": {
      "transport": "streamable-http",
      "url": "https://verifymcp-82337603743.us-east1.run.app/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_VERIFYMCP_API_KEY"
      },
      "agenticPaymentFallback": {
        "protocols": ["x402", "stripe-mcp-spt"],
        "maxPricePerCallUsd": 0.05
      }
    }
  }
}
```

Verify any receipt offline using the published RFC 8037 Ed25519 JWKS:
```bash
curl -s https://verifymcp-82337603743.us-east1.run.app/.well-known/jwks.json
```

### Option 2: Local Python CLI / Stdio MCP Server (`pip` / `uvx`)

```bash
# Install directly from GitHub
pip install git+https://github.com/hebadi/verifymcp.git

# Run as local MCP stdio server (Claude Desktop / Cursor / Windsurf)
verifymcp --stdio

# Inspect RFC 8037 Ed25519 public key (JWKS)
verifymcp jwks

# Run standalone deterministic CLI checks with Ed25519 Audit Receipts v1.1
verifymcp check-ofac "Lazarus Group"
verifymcp check-vat BE0403170701
verifymcp check-lei HWUPKR0MPOU8FGXBT394
verifymcp check-sam --name "Apex Shell Logistics LLC"
verifymcp check-hts 8507.60.0020 --origin CN --value 45000 --entries 12 --mode ocean
```

### Option 3: Docker (Local / Glama / Cloud Run)

```bash
docker build -t verifymcp .
docker run -i verifymcp
```

## Pricing (Dual Monetization)
- **Free Sandbox / Local Open-Core:** Free local deterministic engine + browser playground
- **Pay-Per-Call Agentic MCP:** `$0.03 – $0.05 / call` via HTTP `402 Payment Required` (`x402` / Stripe MCP SPT)
- **Builder API + MCP:** `$99 / mo` (10,000 verified checks/mo + Ed25519 signed receipts) — [Subscribe via Stripe](https://buy.stripe.com/4gMaEX6NK41Zb8563R1eEo02)
- **Production Agent Fleet:** `$299 / mo` (100,000 checks/mo + SLA)
- **Enterprise Compliance:** `$499 / mo` (500,000 checks/mo + dedicated key rotation)

Contact / Founding API Key Provisioning: `drebadihamid@gmail.com`

## License
MIT — see [LICENSE](./LICENSE).
