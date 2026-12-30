"""Canonical `FMXSIG1\\0` inline signing envelope & RFC 8032 Ed25519/SHA-256 codec.

Byte-for-byte compatible with `fermix/tools/fermix-pkg/{fermix_pkg_core.fmx,fermix_pkg.fmx,
crypto_registry.py}` using Python standard library only (zero external dependencies):

  - Envelope entry path: `meta/signature.fmxenv` (excluded from unsigned payload digest
    and from manifest `files` / `entries` maps).
  - Envelope header (16 bytes, little-endian, `<HHBBH8s`):
      [0..2)  alg_id   : u16 (0x8001 = Ring 3 local Ed25519; PQ/hybrid & legacy fail closed)
      [2..4)  sig_len  : u16 (64 for Ed25519)
      [4..5)  hash_id  : u8  (0x01 = SHA-256)
      [5..6)  flags    : u8  (0)
      [6..8)  reserved : u16 (0)
      [8..16) key_id   : 8B  (default SHA-256(pubkey)[:8])
      [16..80) sig     : 64B raw RFC 8032 Ed25519 signature over 32B `FMXSIG1\\0` transcript
  - Signing transcript (SHA-256 digest of):
      b"FMXSIG1\\x00"
      + pack("<HBBH8s", alg_id, hash_id, flags=0, reserved=0, key_id)
      + payload_digest (32B SHA-256 of canonical unsigned 40B/40B FMXPKG1 container)
      + fmx1_abi_hash (32B SHA-256 of `abi/public.h`, fallback `fmxpkg.toml` or empty bytes)
      + has_untrusted_asm (1B: 0 or 1)
      + pack("<I", len(sorted_unique_caps))
      + concat(pack("<H", len(cap_utf8)) + cap_utf8)
"""

from __future__ import annotations

import hashlib
import hmac
import re
import struct
from collections.abc import Sequence
from dataclasses import dataclass

from .container import build_fmxpkg_bytes, extract_fmxpkg_entries, parse_fmxpkg_bytes

FMXSIG_MAGIC = b"FMXSIG1\x00"
SIGNATURE_ENVELOPE_ENTRY = "meta/signature.fmxenv"
ENVELOPE_HEADER_STRUCT = struct.Struct("<HHBBH8s")
ENVELOPE_HEADER_SIZE = ENVELOPE_HEADER_STRUCT.size  # 16 bytes
ED25519_PUBKEY_LEN = 32
ED25519_SEED_LEN = 32
ED25519_SIG_LEN = 64
FMXSIG_ENVELOPE_SIZE = ENVELOPE_HEADER_SIZE + ED25519_SIG_LEN  # 80 bytes
KEY_ID_LEN = 8

HASH_ID_SHA256 = 0x01
ALG_ID_RESERVED = 0x0000
ALG_ID_ML_DSA_65 = 0x0002
ALG_ID_ED448_ML_DSA_87 = 0x0009
ALG_ID_ECDSA_P256_RAW = 0x0101
ALG_ID_RSA_PSS_3072 = 0x0102
ALG_ID_SM2_SM3_RAW = 0x0103
ALG_ID_EXT_ED25519_LOCAL = 0x8001

KERNEL_PRIVILEGED_CAPS: frozenset[str] = frozenset({"RING0_EXEC", "BRIDGE_CTL"})
KEY_ID_HEX_RE = re.compile(r"^[0-9a-f]{16}\Z")
PUBKEY_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
SEED_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")

# ---------------------------------------------------------------------------
# Pure-stdlib RFC 8032 Ed25519 (Edwards25519) reference implementation.
# Intended for FMXPKG1 container signing & verification in zero-dep tooling;
# not claimed to be hardened against physical side-channel attacks.
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, -1, _P)) % _P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BASE_X = _recover_x(_BY, 0)
assert _BASE_X is not None
_BASE_POINT: tuple[int, int, int, int] = (_BASE_X, _BY, 1, (_BASE_X * _BY) % _P)
_IDENTITY: tuple[int, int, int, int] = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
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


def _point_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _point_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _t = point
    zi = pow(z, -1, _P)
    ax = (x * zi) % _P
    ay = (y * zi) % _P
    out = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        out[31] |= 0x80
    return bytes(out)


def _point_decode_strict(encoded: bytes) -> tuple[int, int, int, int]:
    if len(encoded) != 32:
        raise ValueError("Ed25519 point encoding must be 32 bytes")
    val = int.from_bytes(encoded, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Ed25519 point encoding is non-canonical (y >= p)")
    x = _recover_x(y, sign)
    if x is None:
        raise ValueError("Ed25519 point is not on Edwards25519 curve or non-canonical")
    pt = (x, y, 1, (x * y) % _P)
    eight_pt = _point_mul(8, pt)
    if _point_encode(eight_pt) == _point_encode(_IDENTITY):
        raise ValueError("Ed25519 low-order (small subgroup) point rejected")
    return pt


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != ED25519_SEED_LEN:
        raise ValueError(f"Ed25519 seed must be {ED25519_SEED_LEN} bytes, got {len(seed)}")
    digest = hashlib.sha512(seed).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    scalar_a, _prefix = _expand_seed(seed)
    return _point_encode(_point_mul(scalar_a, _BASE_POINT))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign `message` with a 32-byte RFC 8032 Ed25519 seed."""
    scalar_a, prefix = _expand_seed(seed)
    pubkey = _point_encode(_point_mul(scalar_a, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _point_encode(_point_mul(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pubkey + message).digest(), "little") % _L
    s = (r + k * scalar_a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pubkey: bytes, message: bytes, signature: bytes) -> None:
    """Strictly verify an RFC 8032 Ed25519 signature (raises ValueError on failure)."""
    if len(pubkey) != ED25519_PUBKEY_LEN:
        raise ValueError(f"Ed25519 public key must be {ED25519_PUBKEY_LEN} bytes")
    if len(signature) != ED25519_SIG_LEN:
        raise ValueError(f"Ed25519 signature must be {ED25519_SIG_LEN} bytes")
    r_bytes = signature[:32]
    s_bytes = signature[32:]
    s = int.from_bytes(s_bytes, "little")
    if s >= _L:
        raise ValueError("Ed25519 signature scalar S is non-canonical (S >= L)")
    a_pt = _point_decode_strict(pubkey)
    r_pt = _point_decode_strict(r_bytes)
    k = int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little") % _L
    lhs = _point_encode(_point_mul(s, _BASE_POINT))
    rhs = _point_encode(_point_add(r_pt, _point_mul(k, a_pt)))
    if not hmac.compare_digest(lhs, rhs):
        raise ValueError("Ed25519 signature verification failed")


# ---------------------------------------------------------------------------
# Fail-closed #209 policy & FMXSIG1\0 inline envelope codec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SignatureEnvelope:
    alg_id: int
    sig_len: int
    hash_id: int
    key_id: bytes
    sig_bytes: bytes

    @property
    def key_id_hex(self) -> str:
        return self.key_id.hex()


@dataclass(frozen=True)
class SignatureMetadata:
    alg_id: int
    hash_id: int
    key_id_hex: str
    pubkey_hex: str
    envelope_size: int
    envelope_sha256: str
    has_untrusted_asm: bool


def derive_key_id(pubkey: bytes) -> bytes:
    """Derive the canonical 8-byte key identifier (`SHA-256(pubkey)[:8]`)."""
    if len(pubkey) != ED25519_PUBKEY_LEN:
        raise ValueError(f"Ed25519 public key must be {ED25519_PUBKEY_LEN} bytes")
    return hashlib.sha256(pubkey).digest()[:KEY_ID_LEN]


def check_signature_policy(
    alg_id: int,
    hash_id: int,
    sig_len: int,
    declared_caps: Sequence[str] = (),
) -> None:
    """Enforce the fail-closed #209 crypto policy matching `fermix_pkg_core.fmx`."""
    if alg_id == ALG_ID_RESERVED:
        raise ValueError("fail-closed: alg_id 0x0000 is reserved and rejected")
    if ALG_ID_ML_DSA_65 <= alg_id <= ALG_ID_ED448_ML_DSA_87:
        raise ValueError(
            f"fail-closed: PQ/hybrid alg_id 0x{alg_id:04x} has no local verifier yet; "
            "refusing to downgrade"
        )
    if alg_id == ALG_ID_ECDSA_P256_RAW:
        raise ValueError("fail-closed: deprecated legacy alg_id 0x0101 is disabled by default")
    if alg_id in (ALG_ID_RSA_PSS_3072, ALG_ID_SM2_SM3_RAW):
        raise ValueError(f"fail-closed: legacy alg_id 0x{alg_id:04x} is not implemented")
    if alg_id != ALG_ID_EXT_ED25519_LOCAL:
        raise ValueError(f"fail-closed: unknown or disallowed alg_id 0x{alg_id:04x}")
    privileged = sorted(set(declared_caps) & KERNEL_PRIVILEGED_CAPS)
    if privileged:
        raise ValueError(
            f"fail-closed: Ceiling(ev) denies alg_id 0x{alg_id:04x} for {privileged!r}"
        )
    if hash_id != HASH_ID_SHA256:
        raise ValueError(f"fail-closed: hash_id 0x{hash_id:02x} is disallowed for 0x8001")
    if sig_len != ED25519_SIG_LEN:
        raise ValueError(
            f"fail-closed: invalid sig_len {sig_len} for alg_id 0x{alg_id:04x} (expected 64)"
        )


def compute_signing_transcript(
    *,
    payload_digest: bytes,
    fmx1_abi_hash: bytes,
    has_untrusted_asm: bool,
    declared_caps: Sequence[str],
    alg_id: int = ALG_ID_EXT_ED25519_LOCAL,
    hash_id: int = HASH_ID_SHA256,
    key_id: bytes,
) -> bytes:
    """Compute canonical 32-byte `FMXSIG1\\0` transcript digest matching `fermix-pkg`."""
    if len(payload_digest) != 32:
        raise ValueError("payload_digest must be 32 raw bytes")
    if len(fmx1_abi_hash) != 32:
        raise ValueError("fmx1_abi_hash must be 32 raw bytes")
    if len(key_id) != KEY_ID_LEN:
        raise ValueError(f"key_id must be {KEY_ID_LEN} raw bytes")
    if not isinstance(has_untrusted_asm, bool):
        raise ValueError("has_untrusted_asm must be a bool")
    if hash_id != HASH_ID_SHA256:
        raise ValueError(f"fail-closed: hash_id 0x{hash_id:02x} is disallowed")

    sorted_caps = sorted({str(c) for c in declared_caps})
    body = bytearray()
    body.extend(FMXSIG_MAGIC)
    body.extend(struct.pack("<HBBH8s", alg_id, hash_id, 0, 0, key_id))
    body.extend(payload_digest)
    body.extend(fmx1_abi_hash)
    body.extend(b"\x01" if has_untrusted_asm else b"\x00")
    body.extend(struct.pack("<I", len(sorted_caps)))
    for cap in sorted_caps:
        if not cap.strip():
            raise ValueError("declared_caps must not contain empty capability names")
        cap_bytes = cap.encode("utf-8")
        body.extend(struct.pack("<H", len(cap_bytes)))
        body.extend(cap_bytes)
    return hashlib.sha256(bytes(body)).digest()


def pack_signature_envelope(
    *,
    alg_id: int,
    hash_id: int,
    key_id: bytes,
    sig_bytes: bytes,
    declared_caps: Sequence[str] = (),
) -> bytes:
    """Pack a validated 80-byte inline signature envelope (`<HHBBH8s` + sig_bytes)."""
    check_signature_policy(alg_id, hash_id, len(sig_bytes), declared_caps)
    if len(key_id) != KEY_ID_LEN:
        raise ValueError(f"key_id must be {KEY_ID_LEN} raw bytes")
    header = ENVELOPE_HEADER_STRUCT.pack(alg_id, len(sig_bytes), hash_id, 0, 0, key_id)
    return header + bytes(sig_bytes)


def parse_signature_envelope(
    data: bytes, *, declared_caps: Sequence[str] = ()
) -> SignatureEnvelope:
    """Parse and fail-closed policy-validate an inline signature envelope."""
    if len(data) < ENVELOPE_HEADER_SIZE:
        raise ValueError(
            f"FMXSIG1 envelope too short: {len(data)} bytes (minimum {ENVELOPE_HEADER_SIZE})"
        )
    alg_id, sig_len, hash_id, flags, reserved, key_id = ENVELOPE_HEADER_STRUCT.unpack_from(
        data, 0
    )
    if flags != 0 or reserved != 0:
        raise ValueError(
            f"FMXSIG1 envelope has non-zero flags/reserved "
            f"(flags=0x{flags:02x}, reserved=0x{reserved:04x})"
        )
    check_signature_policy(alg_id, hash_id, sig_len, declared_caps)
    expected_total = ENVELOPE_HEADER_SIZE + sig_len
    if len(data) != expected_total:
        raise ValueError(
            f"FMXSIG1 envelope length mismatch: expected {expected_total}, got {len(data)}"
        )
    return SignatureEnvelope(
        alg_id=alg_id,
        sig_len=sig_len,
        hash_id=hash_id,
        key_id=key_id,
        sig_bytes=data[ENVELOPE_HEADER_SIZE:],
    )


def default_abi_hash(entries: Sequence[tuple[str, bytes]]) -> bytes:
    """Compute canonical `fmx1_abi_hash` from `abi/public.h`, else `fmxpkg.toml`, else empty."""
    by_path = dict(entries)
    if "abi/public.h" in by_path:
        return hashlib.sha256(by_path["abi/public.h"]).digest()
    if "fmxpkg.toml" in by_path:
        return hashlib.sha256(by_path["fmxpkg.toml"]).digest()
    return hashlib.sha256(b"").digest()


def sign_fmxpkg_entries(
    files: Sequence[tuple[str, bytes]],
    *,
    signing_seed: bytes,
    fmx1_abi_hash: bytes | None = None,
    has_untrusted_asm: bool = False,
    declared_caps: Sequence[str] = (),
    key_id: bytes | None = None,
    alg_id: int = ALG_ID_EXT_ED25519_LOCAL,
    hash_id: int = HASH_ID_SHA256,
) -> tuple[bytes, SignatureMetadata]:
    """Pack canonical unsigned 40B/40B FMXPKG1, sign with FMXSIG1\\0, and append envelope."""
    check_signature_policy(alg_id, hash_id, ED25519_SIG_LEN, declared_caps)
    unsigned_entries = [(p, b) for p, b in files if p != SIGNATURE_ENVELOPE_ENTRY]
    unsigned_bytes = build_fmxpkg_bytes(unsigned_entries)
    payload_digest = hashlib.sha256(unsigned_bytes).digest()
    abi_hash = default_abi_hash(unsigned_entries) if fmx1_abi_hash is None else fmx1_abi_hash

    pubkey = ed25519_public_key(signing_seed)
    eff_key_id = derive_key_id(pubkey) if key_id is None else key_id
    transcript = compute_signing_transcript(
        payload_digest=payload_digest,
        fmx1_abi_hash=abi_hash,
        has_untrusted_asm=has_untrusted_asm,
        declared_caps=declared_caps,
        alg_id=alg_id,
        hash_id=hash_id,
        key_id=eff_key_id,
    )
    sig_bytes = ed25519_sign(signing_seed, transcript)
    envelope = pack_signature_envelope(
        alg_id=alg_id,
        hash_id=hash_id,
        key_id=eff_key_id,
        sig_bytes=sig_bytes,
        declared_caps=declared_caps,
    )
    signed_bytes = build_fmxpkg_bytes([*unsigned_entries, (SIGNATURE_ENVELOPE_ENTRY, envelope)])
    meta = SignatureMetadata(
        alg_id=alg_id,
        hash_id=hash_id,
        key_id_hex=eff_key_id.hex(),
        pubkey_hex=pubkey.hex(),
        envelope_size=len(envelope),
        envelope_sha256=hashlib.sha256(envelope).hexdigest(),
        has_untrusted_asm=has_untrusted_asm,
    )
    return signed_bytes, meta


def verify_fmxpkg_signature(
    archive_bytes: bytes,
    *,
    expected_pubkey: bytes,
    expected_key_id: bytes | None = None,
    fmx1_abi_hash: bytes | None = None,
    has_untrusted_asm: bool = False,
    declared_caps: Sequence[str] = (),
) -> SignatureEnvelope:
    """Strictly verify canonical 40B/40B FMXPKG1 container and embedded FMXSIG1\\0 envelope."""
    parse_fmxpkg_bytes(archive_bytes)
    all_entries = extract_fmxpkg_entries(archive_bytes)
    env_bytes: bytes | None = None
    unsigned_entries: list[tuple[str, bytes]] = []
    for path, content in all_entries:
        if path == SIGNATURE_ENVELOPE_ENTRY:
            env_bytes = content
        else:
            unsigned_entries.append((path, content))
    if env_bytes is None:
        raise ValueError(f"fail-closed: missing required {SIGNATURE_ENVELOPE_ENTRY} (FMXSIG1)")

    env = parse_signature_envelope(env_bytes, declared_caps=declared_caps)
    if expected_key_id is not None and not hmac.compare_digest(env.key_id, expected_key_id):
        raise ValueError(
            f"fail-closed: key_id mismatch: expected {expected_key_id.hex()}, "
            f"got {env.key_id_hex}"
        )

    unsigned_bytes = build_fmxpkg_bytes(unsigned_entries)
    payload_digest = hashlib.sha256(unsigned_bytes).digest()
    abi_hash = default_abi_hash(unsigned_entries) if fmx1_abi_hash is None else fmx1_abi_hash
    transcript = compute_signing_transcript(
        payload_digest=payload_digest,
        fmx1_abi_hash=abi_hash,
        has_untrusted_asm=has_untrusted_asm,
        declared_caps=declared_caps,
        alg_id=env.alg_id,
        hash_id=env.hash_id,
        key_id=env.key_id,
    )
    ed25519_verify(expected_pubkey, transcript, env.sig_bytes)
    return env


def parse_seed_hex(seed_hex: str) -> bytes:
    """Validate and decode a 64-char lowercase/uppercase hex Ed25519 seed."""
    norm = seed_hex.strip().lower()
    if not SEED_HEX_RE.match(norm):
        raise ValueError("signing seed must be exactly 64 hex characters (32 bytes)")
    return bytes.fromhex(norm)


def parse_pubkey_hex(pubkey_hex: str) -> bytes:
    """Validate and decode a 64-char lowercase hex Ed25519 public key."""
    norm = pubkey_hex.strip().lower()
    if not PUBKEY_HEX_RE.match(norm):
        raise ValueError("public key must be exactly 64 hex characters (32 bytes)")
    return bytes.fromhex(norm)


__all__ = [
    "ALG_ID_ECDSA_P256_RAW",
    "ALG_ID_ED448_ML_DSA_87",
    "ALG_ID_EXT_ED25519_LOCAL",
    "ALG_ID_ML_DSA_65",
    "ALG_ID_RESERVED",
    "ALG_ID_RSA_PSS_3072",
    "ALG_ID_SM2_SM3_RAW",
    "ED25519_PUBKEY_LEN",
    "ED25519_SEED_LEN",
    "ED25519_SIG_LEN",
    "ENVELOPE_HEADER_SIZE",
    "ENVELOPE_HEADER_STRUCT",
    "FMXSIG_ENVELOPE_SIZE",
    "FMXSIG_MAGIC",
    "HASH_ID_SHA256",
    "KERNEL_PRIVILEGED_CAPS",
    "KEY_ID_HEX_RE",
    "KEY_ID_LEN",
    "PUBKEY_HEX_RE",
    "SEED_HEX_RE",
    "SIGNATURE_ENVELOPE_ENTRY",
    "SignatureEnvelope",
    "SignatureMetadata",
    "check_signature_policy",
    "compute_signing_transcript",
    "default_abi_hash",
    "derive_key_id",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "pack_signature_envelope",
    "parse_pubkey_hex",
    "parse_seed_hex",
    "parse_signature_envelope",
    "sign_fmxpkg_entries",
    "verify_fmxpkg_signature",
]
