# VerifyMCP — Deterministic Compliance & Trade Verification MCP Server + Paid API

> **Live Browser Playground & Offline Receipt Verifier:** https://hebadi.github.io/verifymcp/
> **Live Streamable HTTP MCP Endpoint:** https://verifymcp-82337603743.us-east1.run.app/mcp
> **Audit Receipt v1.0 & HTTP 402 Spec:** https://hebadi.github.io/verifymcp/deterministic-mcp-audit-receipts.html

**VerifyMCP** gives autonomous AI agents (Claude Desktop, Cursor, Windsurf, LangGraph, OpenAI Agents SDK) and B2B FinOps pipelines **zero-hallucination, deterministic regulatory lookups** wrapped in offline-verifiable **HMAC-SHA256 Signed Audit Receipts** — written in **100% pure Python stdlib** (zero external runtime dependencies).

## Deterministic MCP Tools (`JSON-RPC 2.0`)

| Tool | Authoritative Registry | Deterministic Guarantee |
|---|---|---|
| `verify_ofac_sanctions` | US Treasury OFAC SDN | Exact + normalized alias screening (`BLOCK_SANCTION_MATCH` / `CLEAR_NO_MATCH`) |
| `verify_eu_vat` | EU VIES VAT Rules | Member State regex + statutory checksums (DE ISO 7064, BE/FR mod-97, IT Luhn) |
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

### Option 2: Local Python CLI / Stdio MCP Server (`pip` / `uvx`)

```bash
# Install directly from GitHub (or `pip install verifymcp` once published on PyPI)
pip install git+https://github.com/hebadi/verifymcp.git

# Run as local MCP stdio server (Claude Desktop / Cursor / Windsurf)
verifymcp --stdio

# Or run standalone deterministic CLI checks with HMAC-SHA256 audit receipts
verifymcp check-ofac "Lazarus Group"
verifymcp check-vat BE0403170701
verifymcp check-sam --name "Apex Shell Logistics LLC"
verifymcp check-hts 8507.60.0020 --origin CN --value 45000 --entries 12 --mode ocean
```

Claude Desktop / Cursor local `stdio` config:

```json
{
  "mcpServers": {
    "verifymcp": {
      "command": "verifymcp",
      "args": ["--stdio"]
    }
  }
}
```

### Option 3: Docker (Local / Glama / Smithery)

```bash
docker build -t verifymcp .
docker run -i verifymcp
```

## Pricing (Dual Monetization)
- **Free Sandbox / Local Open-Core:** Free local deterministic engine + browser playground
- **Pay-Per-Call Agentic MCP:** `$0.03 – $0.05 / call` via HTTP `402 Payment Required` (`x402` / Stripe MCP SPT)
- **Builder API + MCP:** `$99 / mo` (10,000 verified checks/mo + signed receipts)
- **Production Agent Fleet:** `$299 / mo` (100,000 checks/mo + SLA)
- **Enterprise Compliance:** `$499 / mo` (500,000 checks/mo)

Contact / Founding API Key Provisioning: `drebadihamid@gmail.com`

## License
MIT — see [LICENSE](./LICENSE).
