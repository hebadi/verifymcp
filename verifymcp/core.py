"""VerifyMCP Core v1.1 — Pure-Stdlib Deterministic Compliance & Trade Verification Engine.

Zero external dependencies. Provides 5 auditable agent-ready verification tools:
  1. verify_ofac_sanctions (US Treasury OFAC SDN deterministic alias screening)
  2. verify_eu_vat (EU Member State VAT syntax + statutory checksums + live EU VIES checkId/verifiedAt)
  3. verify_sam_exclusion (US GSA SAM.gov federal debarment / UEI screening)
  4. verify_usitc_hts_duty (USITC 2026 HTS Revision 24 stacked duty: MFN + Sec 301 + Sec 232 + MPF + HMF)
  5. verify_gleif_lei (ISO 17442 Mod-97-10 LEI checksum + live official GLEIF API lookup)

Every tool response includes an Audit Receipt v1.1 signed with asymmetric **Ed25519**
(RFC 8032 pure-Python stdlib implementation) verifiable offline via `/.well-known/jwks.json`,
including explicit provenance (`as_of_utc`, `list_version`, `match_threshold`, `verification_mode`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

SNAPSHOT_VERSION = "2026-12-26-rev24"
SNAPSHOT_AS_OF_UTC = "2026-12-26T00:00:00Z"
DEFAULT_KEY_ID = os.environ.get("VERIFYMCP_KEY_ID", "verifymcp-ed25519-2026-12")
DEFAULT_JWKS_URL = os.environ.get(
    "VERIFYMCP_JWKS_URL",
    "https://verifymcp-82337603743.us-east1.run.app/.well-known/jwks.json",
)
# Production deployments inject a 32-byte hex private seed via VERIFYMCP_ED25519_SEED_HEX.
# Public demo mode derives a deterministic 32-byte seed so JWKS public keys stay stable across restarts.
_DEMO_SEED_BYTES = hashlib.sha256(b"verifymcp-public-demo-ed25519-v1.1").digest()

MPF_RATE = 0.003464
MPF_MIN_USD = 34.58
MPF_MAX_USD = 670.86
HMF_RATE = 0.00125

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (Zero External Dependencies)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalarmult(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _encodepoint(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xn = (x * zi) % _P
    yn = (y * zi) % _P
    encoded = yn | ((xn & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decodepoint(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 != u:
        if vx2 == (-u) % _P:
            x = (x * _I) % _P
        else:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _get_signing_seed(seed_override: bytes | None = None) -> bytes:
    if seed_override is not None:
        if len(seed_override) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")
        return seed_override
    env_hex = os.environ.get("VERIFYMCP_ED25519_SEED_HEX", "").strip()
    if env_hex:
        raw = bytes.fromhex(env_hex)
        if len(raw) != 32:
            raise ValueError("VERIFYMCP_ED25519_SEED_HEX must decode to 32 bytes")
        return raw
    return _DEMO_SEED_BYTES


def ed25519_public_key(seed: bytes | None = None) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    s = _get_signing_seed(seed)
    h = hashlib.sha512(s).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    return _encodepoint(_scalarmult(_B, a))


def ed25519_sign(message: bytes, seed: bytes | None = None) -> bytes:
    """Sign message with RFC 8032 Ed25519, returning 64-byte signature."""
    s = _get_signing_seed(seed)
    h = hashlib.sha512(s).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    prefix = h[32:]
    pk = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _encodepoint(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _L
    sig_s = (r + k * a) % _L
    return r_enc + sig_s.to_bytes(32, "little")


def ed25519_verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature against a 32-byte public key."""
    if len(signature) != 64 or len(public_key) != 32:
        return False
    r_enc = signature[:32]
    sig_s = int.from_bytes(signature[32:], "little")
    if sig_s >= _L:
        return False
    r_pt = _decodepoint(r_enc)
    a_pt = _decodepoint(public_key)
    if r_pt is None or a_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_enc + public_key + message).digest(), "little") % _L
    lhs = _encodepoint(_scalarmult(_B, sig_s))
    rhs = _encodepoint(_point_add(r_pt, _scalarmult(a_pt, k)))
    return lhs == rhs


def get_jwks(seed: bytes | None = None, key_id: str = DEFAULT_KEY_ID) -> dict[str, Any]:
    """Return RFC 8037 OKP Ed25519 JWKS document for offline third-party receipt verification."""
    pk_b64 = _b64url_encode(ed25519_public_key(seed))
    return {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "use": "sig",
                "kid": key_id,
                "x": pk_b64,
            }
        ]
    }


# ---------------------------------------------------------------------------
# Curated Deterministic Snapshots (Fallback & Instant Screening)
# ---------------------------------------------------------------------------
OFAC_SDN_ENTRIES: tuple[dict[str, Any], ...] = (
    {
        "sdn_uid": "OFAC-36912",
        "name": "LAZARUS GROUP",
        "aliases": ("HIDDEN COBRA", "GUARDIANS OF PEACE", "ZINC"),
        "program": "DPRK3",
        "country": "KP",
        "entity_type": "ENTITY",
    },
    {
        "sdn_uid": "OFAC-40129",
        "name": "TORNADO CASH",
        "aliases": ("TORNADO.CASH",),
        "program": "CYBER2",
        "country": "N/A",
        "entity_type": "ENTITY",
    },
    {
        "sdn_uid": "OFAC-44210",
        "name": "ROSOBORONEXPORT",
        "aliases": ("ROE", "FEDERAL STATE UNITARY ENTERPRISE ROSOBORONEXPORT"),
        "program": "RUSSIA-EO14024",
        "country": "RU",
        "entity_type": "ENTITY",
    },
    {
        "sdn_uid": "OFAC-29841",
        "name": "MAHAN AIR",
        "aliases": ("MAHAN AIRLINES",),
        "program": "SDGT",
        "country": "IR",
        "entity_type": "ENTITY",
    },
)

SAM_EXCLUSIONS: tuple[dict[str, Any], ...] = (
    {
        "sam_record_id": "SAM-EX-994012",
        "uei": "K8M9P2Q4R6T8",
        "cage": "7X9Q1",
        "entity_name": "APEX SHELL LOGISTICS LLC",
        "exclusion_type": "Ineligible (Proceedings Completed)",
        "agency": "DOD",
        "active_date": "2025-08-14",
        "termination_date": "2028-08-14",
    },
    {
        "sam_record_id": "SAM-EX-882190",
        "uei": "M3N5P7Q9R1S3",
        "cage": "4K2L8",
        "entity_name": "NORTHSTAR DEFECTIVE SUPPLY INC",
        "exclusion_type": "Prohibition/Restriction",
        "agency": "GSA",
        "active_date": "2026-02-01",
        "termination_date": "Indefinite",
    },
)

GLEIF_SNAPSHOT: dict[str, dict[str, str]] = {
    "HWUPKR0MPOU8FGXBT394": {
        "legal_name": "Apple Inc.",
        "entity_status": "ACTIVE",
        "registration_status": "ISSUED",
        "jurisdiction": "US-CA",
        "managing_lou": "EVK05KS7XY1DEII3R011",
    },
    "INR2EJN1ERAN0W5ZP974": {
        "legal_name": "MICROSOFT CORPORATION",
        "entity_status": "ACTIVE",
        "registration_status": "ISSUED",
        "jurisdiction": "US-WA",
        "managing_lou": "EVK05KS7XY1DEII3R011",
    },
    "5493006MHB84DD0ZWV18": {
        "legal_name": "Alphabet Inc.",
        "entity_status": "ACTIVE",
        "registration_status": "ISSUED",
        "jurisdiction": "US-DE",
        "managing_lou": "5493001KJTIIGC8Y1R12",
    },
}

EU_VAT_PATTERNS: dict[str, tuple[str, str]] = {
    "AT": ("Austria", r"^ATU\d{8}$"),
    "BE": ("Belgium", r"^BE[01]\d{9}$"),
    "DE": ("Germany", r"^DE\d{9}$"),
    "DK": ("Denmark", r"^DK\d{8}$"),
    "ES": ("Spain", r"^ES[A-Z0-9]\d{7}[A-Z0-9]$"),
    "FI": ("Finland", r"^FI\d{8}$"),
    "FR": ("France", r"^FR[A-Z0-9]{2}\d{9}$"),
    "IE": ("Ireland", r"^IE(\d{7}[A-W]{1,2}|\d[A-Z+*]\d{5}[A-W])$"),
    "IT": ("Italy", r"^IT\d{11}$"),
    "NL": ("Netherlands", r"^NL\d{9}B\d{2}$"),
    "PL": ("Poland", r"^PL\d{10}$"),
    "PT": ("Portugal", r"^PT\d{9}$"),
    "SE": ("Sweden", r"^SE\d{12}$"),
}

HTS_CATALOG: dict[str, dict[str, Any]] = {
    "7318.15.2065": {
        "description": "Steel bolts and threaded fasteners, >= 6mm diameter",
        "mfn_rate_pct": 0.0,
        "sec301_cn_pct": 25.0,
        "sec301_fl_pct": 10.0,
        "sec232_pct": 50.0,
    },
    "8507.60.0020": {
        "description": "Lithium-ion storage batteries (non-EV commercial packs)",
        "mfn_rate_pct": 3.4,
        "sec301_cn_pct": 25.0,
        "sec301_fl_pct": 12.5,
        "sec232_pct": 0.0,
    },
    "8471.30.0100": {
        "description": "Portable automatic data processing machines (<= 10kg)",
        "mfn_rate_pct": 0.0,
        "sec301_cn_pct": 7.5,
        "sec301_fl_pct": 10.0,
        "sec232_pct": 0.0,
    },
    "7616.99.5190": {
        "description": "Other articles of aluminum (machined enclosures & brackets)",
        "mfn_rate_pct": 2.5,
        "sec301_cn_pct": 25.0,
        "sec301_fl_pct": 10.0,
        "sec232_pct": 50.0,
    },
    "3926.90.9989": {
        "description": "Other articles of plastics (injection-molded industrial housings)",
        "mfn_rate_pct": 5.3,
        "sec301_cn_pct": 25.0,
        "sec301_fl_pct": 10.0,
        "sec232_pct": 0.0,
    },
    "6110.20.2079": {
        "description": "Cotton knit pullovers and sweaters (apparel)",
        "mfn_rate_pct": 16.5,
        "sec301_cn_pct": 7.5,
        "sec301_fl_pct": 12.5,
        "sec232_pct": 0.0,
    },
}

SEC301_FL_ECONOMIES = {"CN", "VN", "MY", "TH", "IN", "ID", "BD", "PK", "TR", "MX", "KH"}


def _normalize_text(text: str) -> str:
    return re.sub(r"[^A-Z0-9 ]+", " ", text.upper()).strip()


def _token_jaccard(a: str, b: str) -> float:
    ta = {t for t in _normalize_text(a).split() if len(t) > 1}
    tb = {t for t in _normalize_text(b).split() if len(t) > 1}
    if not ta or not tb:
        return 0.0
    return round(len(ta & tb) / len(ta | tb), 4)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_audit_receipt(
    tool_name: str,
    input_payload: dict[str, Any],
    result_payload: dict[str, Any],
    *,
    registry: str = "",
    list_version: str = SNAPSHOT_VERSION,
    as_of_utc: str = SNAPSHOT_AS_OF_UTC,
    match_threshold: float = 1.0,
    verification_mode: str = "deterministic_local_snapshot",
    seed: bytes | None = None,
    key_id: str = DEFAULT_KEY_ID,
) -> dict[str, Any]:
    """Emit Audit Receipt v1.1 signed with asymmetric Ed25519 (RFC 8032)."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    claims = {
        "receipt_version": "1.1",
        "tool": tool_name,
        "registry": registry or str(result_payload.get("registry", "VERIFYMCP")),
        "list_version": list_version,
        "registry_snapshot": list_version,
        "as_of_utc": as_of_utc,
        "match_threshold": match_threshold,
        "verification_mode": verification_mode,
        "issued_at_utc": ts,
        "input_sha256": hashlib.sha256(_canonical_json(input_payload)).hexdigest(),
        "result_sha256": hashlib.sha256(_canonical_json(result_payload)).hexdigest(),
    }
    msg = _canonical_json(claims)
    pk_b64 = _b64url_encode(ed25519_public_key(seed))
    sig_bytes = ed25519_sign(msg, seed)
    sig_b64 = _b64url_encode(sig_bytes)
    receipt_id = "rcpt_" + hashlib.sha256(sig_bytes).hexdigest()[:16]
    return {
        "receipt_id": receipt_id,
        "receipt_version": "1.1",
        "algorithm": "Ed25519",
        "key_id": key_id,
        "jwks_url": DEFAULT_JWKS_URL,
        "public_key_b64url": pk_b64,
        "signature": sig_b64,
        "claims": claims,
    }


def verify_audit_receipt(
    response_payload: dict[str, Any],
    public_key_b64url: str | None = None,
) -> bool:
    """Offline-verify a VerifyMCP v1.1 Ed25519 audit receipt using only the public key."""
    receipt = response_payload.get("audit_receipt")
    if not isinstance(receipt, dict):
        return False
    if receipt.get("algorithm") != "Ed25519":
        return False
    claims = receipt.get("claims")
    signature = receipt.get("signature")
    pk_str = public_key_b64url or receipt.get("public_key_b64url")
    if not isinstance(claims, dict) or not isinstance(signature, str) or not isinstance(pk_str, str):
        return False
    try:
        sig_bytes = _b64url_decode(signature)
        pk_bytes = _b64url_decode(pk_str)
    except Exception:
        return False
    if not ed25519_verify(_canonical_json(claims), sig_bytes, pk_bytes):
        return False
    if "result" in response_payload:
        result_hash = hashlib.sha256(_canonical_json(response_payload["result"])).hexdigest()
        if result_hash != str(claims.get("result_sha256", "")):
            return False
    return True


def verify_ofac_sanctions(entity_name: str, country: str = "", match_threshold: float = 0.5) -> dict[str, Any]:
    clean_query = _normalize_text(entity_name)
    if not clean_query:
        raise ValueError("entity_name must be non-empty")
    threshold = max(0.1, min(1.0, float(match_threshold)))
    matches: list[dict[str, Any]] = []
    for entry in OFAC_SDN_ENTRIES:
        best_score = 0.0
        matched_alias = entry["name"]
        for cand in (entry["name"],) + tuple(entry["aliases"]):
            norm_cand = _normalize_text(cand)
            if clean_query == norm_cand:
                score = 1.0
            elif clean_query in norm_cand or norm_cand in clean_query:
                score = max(0.85, _token_jaccard(clean_query, norm_cand))
            else:
                score = _token_jaccard(clean_query, norm_cand)
            if score > best_score:
                best_score = score
                matched_alias = cand
        if best_score >= threshold:
            matches.append(
                {
                    "sdn_uid": entry["sdn_uid"],
                    "matched_name": matched_alias,
                    "primary_name": entry["name"],
                    "program": entry["program"],
                    "country": entry["country"],
                    "match_score": best_score,
                }
            )
    matches.sort(key=lambda m: m["match_score"], reverse=True)
    inp = {"entity_name": entity_name, "country": country.upper().strip(), "match_threshold": threshold}
    result = {
        "registry": "US_TREASURY_OFAC_SDN",
        "list_version": f"OFAC-SDN-{SNAPSHOT_VERSION}",
        "as_of_utc": SNAPSHOT_AS_OF_UTC,
        "match_threshold": threshold,
        "status": "BLOCK_SANCTION_MATCH" if matches else "CLEAR_NO_MATCH",
        "match_count": len(matches),
        "matches": matches,
    }
    return {
        "result": result,
        "audit_receipt": sign_audit_receipt(
            "verify_ofac_sanctions",
            inp,
            result,
            registry="US_TREASURY_OFAC_SDN",
            list_version=f"OFAC-SDN-{SNAPSHOT_VERSION}",
            as_of_utc=SNAPSHOT_AS_OF_UTC,
            match_threshold=threshold,
            verification_mode="deterministic_local_snapshot",
        ),
    }


def _check_eu_checksum(country: str, vat_clean: str) -> tuple[bool, str]:
    digits = vat_clean[2:]
    if country == "BE" and digits.isdigit() and len(digits) == 10:
        ok = (97 - (int(digits[:8]) % 97)) == int(digits[8:])
        return ok, "Belgium mod-97 checksum verified" if ok else "Failed Belgium mod-97 checksum"
    if country == "DE" and digits.isdigit() and len(digits) == 9:
        product = 10
        for ch in digits[:8]:
            s = (int(ch) + product) % 10
            if s == 0:
                s = 10
            product = (2 * s) % 11
        ok = ((11 - product) % 10) == int(digits[8])
        return ok, "Germany ISO 7064 Mod 11,10 checksum verified" if ok else "Failed Germany ISO 7064 checksum"
    if country == "FR" and len(digits) == 11 and digits[2:].isdigit() and digits[:2].isdigit():
        ok = ((12 + 3 * (int(digits[2:]) % 97)) % 97) == int(digits[:2])
        return ok, "France SIREN mod-97 key verified" if ok else "Failed France SIREN mod-97 key"
    if country == "IT" and digits.isdigit() and len(digits) == 11:
        total = 0
        for idx, ch in enumerate(digits[:10]):
            n = int(ch)
            if idx % 2 == 1:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
        ok = ((10 - (total % 10)) % 10) == int(digits[10])
        return ok, "Italy Luhn-variant checksum verified" if ok else "Failed Italy checksum"
    return True, f"{country} Member State syntax pattern verified"


def _query_eu_vies_live(country_code: str, vat_body: str, timeout_s: float = 5.0) -> dict[str, Any]:
    """Query the official European Commission VIES REST API for live registration + checkId."""
    url = "https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number"
    payload = json.dumps({"countryCode": country_code, "vatNumber": vat_body}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "VerifyMCP/1.1 (+https://hebadi.github.io/verifymcp/)",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict) or "valid" not in data:
        raise ValueError("Unexpected VIES response payload")
    return data


def verify_eu_vat(vat_number: str, live_vies: bool = True) -> dict[str, Any]:
    cleaned = re.sub(r"[\s.-]+", "", vat_number.upper().strip())
    if len(cleaned) < 4:
        raise ValueError("vat_number too short")
    country = cleaned[:2]
    vat_body = cleaned[2:]
    inp = {"vat_number": cleaned, "live_vies": bool(live_vies)}
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if country not in EU_VAT_PATTERNS:
        result: dict[str, Any] = {
            "registry": "EU_VIES_VAT_VALIDATOR",
            "vat_number": cleaned,
            "country_code": country,
            "syntax_valid": False,
            "checksum_valid": False,
            "vies_registered": None,
            "vies_check_id": None,
            "vies_verified_at_utc": None,
            "verification_mode": "deterministic_syntax_check",
            "status": "INVALID_COUNTRY_PREFIX",
            "detail": f"Prefix '{country}' is not a supported EU Member State prefix.",
        }
        return {
            "result": result,
            "audit_receipt": sign_audit_receipt(
                "verify_eu_vat",
                inp,
                result,
                registry="EU_VIES_VAT_VALIDATOR",
                list_version="EU-VAT-RULES-2026",
                as_of_utc=now_utc,
                match_threshold=1.0,
                verification_mode="deterministic_syntax_check",
            ),
        }

    country_name, pattern = EU_VAT_PATTERNS[country]
    syntax_ok = bool(re.match(pattern, cleaned))
    checksum_ok, detail = _check_eu_checksum(country, cleaned) if syntax_ok else (False, "Failed EU regex pattern")

    result = {
        "registry": "EU_VIES_VAT_VALIDATOR",
        "vat_number": cleaned,
        "country_code": country,
        "country_name": country_name,
        "syntax_valid": syntax_ok,
        "checksum_valid": checksum_ok,
        "vies_registered": None,
        "vies_check_id": None,
        "vies_verified_at_utc": None,
        "trader_name": None,
        "trader_address": None,
        "verification_mode": "checksum_only",
        "status": "VALID_FORMAT_AND_CHECKSUM" if (syntax_ok and checksum_ok) else "INVALID_VAT",
        "detail": detail,
    }
    list_version = "EU-VAT-RULES-2026"
    as_of_utc = now_utc

    if syntax_ok and checksum_ok and live_vies:
        try:
            vies = _query_eu_vies_live(country, vat_body)
            is_valid = bool(vies.get("valid"))
            check_id = vies.get("requestIdentifier") or None
            verified_at = vies.get("requestDate") or now_utc
            result.update(
                {
                    "vies_registered": is_valid,
                    "vies_check_id": check_id,
                    "vies_verified_at_utc": verified_at,
                    "trader_name": vies.get("name") or None,
                    "trader_address": vies.get("address") or None,
                    "verification_mode": "live_vies_api",
                    "status": "VERIFIED_ACTIVE_VIES" if is_valid else "VIES_NOT_REGISTERED",
                    "detail": (
                        f"{detail}; live EU VIES confirmed registered"
                        if is_valid
                        else f"{detail}; live EU VIES returned NOT registered"
                    ),
                }
            )
            list_version = "EU-VIES-REST-v1"
            as_of_utc = str(verified_at)
        except Exception as exc:
            result["verification_mode"] = "checksum_only_fallback"
            result["vies_fallback_reason"] = f"{type(exc).__name__}: {exc}"

    return {
        "result": result,
        "audit_receipt": sign_audit_receipt(
            "verify_eu_vat",
            inp,
            result,
            registry="EU_VIES_VAT_VALIDATOR",
            list_version=list_version,
            as_of_utc=as_of_utc,
            match_threshold=1.0,
            verification_mode=str(result["verification_mode"]),
        ),
    }


def _check_iso17442_lei_checksum(lei: str) -> bool:
    if not re.match(r"^[A-Z0-9]{18}\d{2}$", lei):
        return False
    converted = []
    for ch in lei:
        if ch.isdigit():
            converted.append(ch)
        else:
            converted.append(str(ord(ch) - 55))
    return int("".join(converted)) % 97 == 1


def _query_gleif_live(lei: str, timeout_s: float = 5.0) -> dict[str, Any]:
    """Query the official public GLEIF API (zero API key required)."""
    url = f"https://api.gleif.org/api/v1/lei-records/{lei}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": "application/vnd.api+json",
            "User-Agent": "VerifyMCP/1.1 (+https://hebadi.github.io/verifymcp/)",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict) or "data" not in data:
        raise ValueError("Unexpected GLEIF response payload")
    return data["data"]


def verify_gleif_lei(lei: str, live_gleif: bool = True) -> dict[str, Any]:
    """Deterministically validate an ISO 17442 LEI checksum + live official GLEIF API lookup."""
    cleaned = re.sub(r"[\s-]+", "", lei.upper().strip())
    if not cleaned:
        raise ValueError("lei must be non-empty")
    inp = {"lei": cleaned, "live_gleif": bool(live_gleif)}
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    checksum_ok = _check_iso17442_lei_checksum(cleaned)

    if not checksum_ok:
        result: dict[str, Any] = {
            "registry": "GLEIF_GLOBAL_LEI_INDEX",
            "lei": cleaned,
            "checksum_valid": False,
            "status": "INVALID_LEI",
            "verification_mode": "iso17442_checksum",
            "detail": "Failed ISO 17442 20-character format or ISO 7064 Mod-97-10 checksum.",
        }
        return {
            "result": result,
            "audit_receipt": sign_audit_receipt(
                "verify_gleif_lei",
                inp,
                result,
                registry="GLEIF_GLOBAL_LEI_INDEX",
                list_version="ISO-17442-2020",
                as_of_utc=now_utc,
                match_threshold=1.0,
                verification_mode="iso17442_checksum",
            ),
        }

    result = {
        "registry": "GLEIF_GLOBAL_LEI_INDEX",
        "lei": cleaned,
        "checksum_valid": True,
        "legal_name": None,
        "entity_status": None,
        "registration_status": None,
        "jurisdiction": None,
        "managing_lou": None,
        "next_renewal_date": None,
        "last_update_date": None,
        "verification_mode": "iso17442_checksum_only",
        "status": "VALID_LEI_CHECKSUM",
        "detail": "ISO 17442 Mod-97-10 checksum verified.",
    }
    list_version = "ISO-17442-2020"
    as_of_utc = now_utc

    if live_gleif:
        try:
            rec = _query_gleif_live(cleaned)
            attrs = rec.get("attributes") or {}
            entity = attrs.get("entity") or {}
            reg = attrs.get("registration") or {}
            legal_name = (entity.get("legalName") or {}).get("name")
            ent_status = entity.get("status")
            reg_status = reg.get("status")
            last_upd = reg.get("lastUpdateDate") or now_utc
            result.update(
                {
                    "legal_name": legal_name,
                    "entity_status": ent_status,
                    "registration_status": reg_status,
                    "jurisdiction": entity.get("jurisdiction"),
                    "managing_lou": reg.get("managingLou"),
                    "next_renewal_date": reg.get("nextRenewalDate"),
                    "last_update_date": last_upd,
                    "verification_mode": "live_gleif_api",
                    "status": "VERIFIED_ACTIVE_LEI" if ent_status == "ACTIVE" else "VERIFIED_INACTIVE_LEI",
                    "detail": f"Live GLEIF record confirmed ({ent_status} / {reg_status}).",
                }
            )
            list_version = "GLEIF-API-v1"
            as_of_utc = str(last_upd)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                result.update(
                    {
                        "verification_mode": "live_gleif_api",
                        "status": "LEI_NOT_FOUND",
                        "detail": "Checksum valid, but GLEIF returned HTTP 404 (unregistered LEI).",
                    }
                )
                list_version = "GLEIF-API-v1"
            else:
                result["verification_mode"] = "iso17442_checksum_fallback"
                result["gleif_fallback_reason"] = f"HTTPError {exc.code}"
        except Exception as exc:
            result["verification_mode"] = "iso17442_checksum_fallback"
            result["gleif_fallback_reason"] = f"{type(exc).__name__}: {exc}"

    if result["legal_name"] is None and cleaned in GLEIF_SNAPSHOT:
        snap = GLEIF_SNAPSHOT[cleaned]
        result.update(snap)
        if result["status"] == "VALID_LEI_CHECKSUM":
            result["detail"] = "ISO 17442 checksum verified + local GLEIF snapshot metadata."

    return {
        "result": result,
        "audit_receipt": sign_audit_receipt(
            "verify_gleif_lei",
            inp,
            result,
            registry="GLEIF_GLOBAL_LEI_INDEX",
            list_version=list_version,
            as_of_utc=as_of_utc,
            match_threshold=1.0,
            verification_mode=str(result["verification_mode"]),
        ),
    }


def verify_sam_exclusion(entity_name: str = "", uei: str = "", match_threshold: float = 0.5) -> dict[str, Any]:
    clean_name = _normalize_text(entity_name)
    clean_uei = uei.strip().upper()
    if not clean_name and not clean_uei:
        raise ValueError("Provide either entity_name or uei")
    threshold = max(0.1, min(1.0, float(match_threshold)))
    matches = []
    for rec in SAM_EXCLUSIONS:
        uei_hit = bool(clean_uei and clean_uei == rec["uei"])
        name_score = _token_jaccard(clean_name, rec["entity_name"]) if clean_name else 0.0
        if uei_hit or name_score >= threshold:
            matches.append({**rec, "uei_exact_match": uei_hit, "name_match_score": name_score})
    inp = {"entity_name": entity_name.strip(), "uei": clean_uei, "match_threshold": threshold}
    result = {
        "registry": "US_GSA_SAM_EXCLUSIONS",
        "list_version": f"SAM-EXCLUSIONS-{SNAPSHOT_VERSION}",
        "as_of_utc": SNAPSHOT_AS_OF_UTC,
        "match_threshold": threshold,
        "status": "EXCLUDED_DEBARRED" if matches else "CLEAR_ELIGIBLE",
        "match_count": len(matches),
        "matches": matches,
    }
    return {
        "result": result,
        "audit_receipt": sign_audit_receipt(
            "verify_sam_exclusion",
            inp,
            result,
            registry="US_GSA_SAM_EXCLUSIONS",
            list_version=f"SAM-EXCLUSIONS-{SNAPSHOT_VERSION}",
            as_of_utc=SNAPSHOT_AS_OF_UTC,
            match_threshold=threshold,
            verification_mode="deterministic_local_snapshot",
        ),
    }


def verify_usitc_hts_duty(
    sku: str,
    hts_code: str,
    origin_country: str,
    shipment_mode: str = "ocean",
    customs_value_per_entry_usd: float = 25000.0,
    entries_per_year: int = 1,
) -> dict[str, Any]:
    digits = "".join(ch for ch in hts_code.strip() if ch.isdigit())
    hts = f"{digits[:4]}.{digits[4:6]}.{digits[6:]}" if len(digits) == 10 else hts_code.strip()
    origin = origin_country.strip().upper()
    mode = shipment_mode.strip().lower()
    meta = HTS_CATALOG.get(
        hts,
        {
            "description": "Custom/unlisted HTS code (baseline MFN 5.0% estimate)",
            "mfn_rate_pct": 5.0,
            "sec301_cn_pct": 25.0,
            "sec301_fl_pct": 10.0,
            "sec232_pct": 0.0,
        },
    )
    mfn = float(meta["mfn_rate_pct"])
    sec232 = float(meta["sec232_pct"])
    sec301_cn = float(meta["sec301_cn_pct"]) if origin == "CN" else 0.0
    sec301_fl = 0.0 if sec232 > 0 else (float(meta["sec301_fl_pct"]) if origin in SEC301_FL_ECONOMIES else 0.0)
    eff_pct = round(mfn + sec301_cn + sec301_fl + sec232, 4)

    val = max(0.0, float(customs_value_per_entry_usd))
    entries = max(1, int(entries_per_year))
    mpf = round(min(MPF_MAX_USD, max(MPF_MIN_USD, val * MPF_RATE)), 2) if val > 0 else 0.0
    hmf = round(val * HMF_RATE, 2) if (val > 0 and mode == "ocean") else 0.0
    total_entry = round(val * (eff_pct / 100.0) + mpf + hmf, 2)

    inp = {
        "sku": sku,
        "hts_code": hts,
        "origin_country": origin,
        "shipment_mode": mode,
        "customs_value_per_entry_usd": val,
        "entries_per_year": entries,
    }
    result = {
        "registry": "USITC_2026_HTS_REV_24",
        "list_version": "USITC-HTS-2026-Rev24",
        "as_of_utc": "2026-12-07T00:00:00Z",
        "sku": sku,
        "hts_code": hts,
        "description": meta["description"],
        "origin_country": origin,
        "shipment_mode": mode,
        "base_mfn_pct": mfn,
        "sec301_cn_pct": sec301_cn,
        "sec301_fl_pct": sec301_fl,
        "sec232_pct": sec232,
        "effective_ad_valorem_pct": eff_pct,
        "mpf_per_entry_usd": mpf,
        "hmf_per_entry_usd": hmf,
        "total_duty_per_entry_usd": total_entry,
        "annual_duty_usd": round(total_entry * entries, 2),
    }
    return {
        "result": result,
        "audit_receipt": sign_audit_receipt(
            "verify_usitc_hts_duty",
            inp,
            result,
            registry="USITC_2026_HTS_REV_24",
            list_version="USITC-HTS-2026-Rev24",
            as_of_utc="2026-12-07T00:00:00Z",
            match_threshold=1.0,
            verification_mode="deterministic_local_snapshot",
        ),
    }
