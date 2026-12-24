#!/usr/bin/env python3
"""
MURAQIB EVIDENCE-CHAIN VERIFIER — independent, offline, standard-library only.

WHAT THIS IS
    A single file that checks whether a MURAQIB evidence bundle is intact. It reads
    one JSON file and nothing else: no network, no database, no configuration, and
    no code from the system that produced the bundle.

WHY IT IS WRITTEN THIS WAY
    A verifier that shares code with the system it verifies proves nothing — a bug
    or a deliberate change in the shared code would be invisible to both sides at
    once. So the hashing rules here are re-implemented from the written
    specification carried inside the bundle, not imported. If this file and the
    producing system ever disagree, that disagreement is the finding.

    For the same reason it uses no third-party libraries. Ed25519 signature
    verification is implemented below in plain Python integer arithmetic (RFC 8032
    reference formulas) so that a reader can audit every step and a stranger can
    run it on a laptop with nothing installed. It is slower than a C library and
    that does not matter for a few dozen signatures.

WHAT A PASS PROVES
    That the records in the bundle form one unbroken hash chain from a published
    starting value, and that the end of that chain was signed by the holder of a
    specific private key. Nothing can be inserted, removed, re-ordered or edited
    without changing the end of the chain and so breaking the signature.

WHAT A PASS DOES NOT PROVE
    That the records are true. A signature proves the record has not changed since
    it was signed; it says nothing about whether what was written was accurate.
    Nor does it prove anything about records whose content was withheld — see the
    disclosure section of the output.

USAGE
    python3 muraqib_verify.py BUNDLE.json
    python3 muraqib_verify.py BUNDLE.json --verbose
    python3 muraqib_verify.py BUNDLE.json --json
    python3 muraqib_verify.py BUNDLE.json --pubkey RWSiofWE...   # key from elsewhere

EXIT CODES
    0  PASS
    2  INTEGRITY FAILURE   a content hash or a chain link did not match
    3  SIGNATURE FAILURE   a signature did not verify, or the tip is not anchored
    4  MALFORMED BUNDLE    unreadable, wrong format, or the verifier's self-test failed

Requires Python 3.8 or later. No installation.
"""

import sys
import json
import base64
import hashlib
import argparse
import textwrap
from decimal import Decimal

VERIFIER_NAME    = "muraqib_verify"
VERIFIER_VERSION = "1.1.0"
SUPPORTED_FORMAT = "muraqib-evidence-bundle/1"

# ── RESULT AND EXIT CONTRACT (CHANGED IN 1.1.0 — see README) ──────────────────────────────
# 1.1.0 replaces 1.0.0's four codes. A consumer scripted against 1.0.0 MUST be updated:
#
#   result        exit   1.0.0 equivalent          meaning
#   VERIFIED       0     0 (pass)        same       cryptographically verified; no unresolved
#                                                   question this tool can see
#   INVALID        1     2 or 3          CHANGED    a cryptographic check FAILED -- the chain
#                                                   does not reconstruct, or a signature does
#                                                   not verify. 1.0.0 split these into 2 and 3;
#                                                   1.1.0 merges them, because to a caller
#                                                   deciding whether to rely on a record they
#                                                   mean the same thing: do not.
#   INCONCLUSIVE   2     (did not exist) NEW        verification could not be completed with
#                                                   confidence. Every cryptographic check that
#                                                   ran, passed -- but the file contradicts
#                                                   itself, so the tool declines to call it
#                                                   verified. In 1.0.0 this exited 0.
#   MALFORMED      3     4               CHANGED    unusable input or a tool fault.
#
# THE SHARPEST MIGRATION HAZARD: code 2 meant "the record has been altered" in 1.0.0 and means
# "inconclusive" in 1.1.0, and code 3 meant "signature failed" and now means "malformed". A
# script that branches on the specific number will misread both. A script that treats any
# non-zero as "do not rely on this" remains correct under both versions.
RESULT_VERIFIED     = "VERIFIED"
RESULT_INVALID      = "INVALID"
RESULT_INCONCLUSIVE = "INCONCLUSIVE"
RESULT_MALFORMED    = "MALFORMED"

EXIT_VERIFIED     = 0
EXIT_INVALID      = 1
EXIT_INCONCLUSIVE = 2
EXIT_MALFORMED    = 3

# 1.0.0 names kept so nothing inside this file silently changes meaning mid-refactor.
EXIT_OK        = EXIT_VERIFIED
EXIT_INTEGRITY = EXIT_INVALID
EXIT_SIGNATURE = EXIT_INVALID


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — Ed25519 signature verification, in pure Python.
#
# These are the RFC 8032 reference formulas for edwards25519. They are here rather
# than imported because requiring a stranger to install a crypto library would put
# a dependency between them and the answer, and because a reader who wants to check
# our arithmetic can read it here in full.
#
# A skeptic's first question about any verifier is "does it actually check
# anything, or does it return True?". _selftest() below answers that with RFC 8032
# test vectors AND with signatures that MUST be rejected. It runs before any real
# work and aborts the program if it fails.
# ══════════════════════════════════════════════════════════════════════════════

_P = 2 ** 255 - 19                                              # field prime
_L = 2 ** 252 + 27742317777372353535851937790883648493          # group order


def _inv(x):
    # Fermat inversion. p is prime, so x^(p-2) == x^-1 (mod p).
    return pow(x, _P - 2, _P)


_D = -121665 * _inv(121666) % _P            # curve constant d
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)        # a square root of -1, used in decompression


def _point_add(p1, p2):
    # Extended homogeneous coordinates (X, Y, Z, T) with X*Y == Z*T.
    # This is the unified addition formula: it is correct for doubling too, which
    # is why the ladder below can use it for both without a special case.
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % _P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % _P
    c = 2 * p1[3] * p2[3] * _D % _P
    d = 2 * p1[2] * p2[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_mul(s, p1):
    # Double-and-add. Not constant time — irrelevant here: we only ever handle
    # public values, never a secret key. This program cannot sign anything.
    q = (0, 1, 1, 0)                       # neutral element
    while s > 0:
        if s & 1:
            q = _point_add(q, p1)
        p1 = _point_add(p1, p1)
        s >>= 1
    return q


def _point_equal(p1, p2):
    # Projective coordinates are not unique, so compare cross-multiplied.
    if (p1[0] * p2[2] - p2[0] * p1[2]) % _P != 0:
        return False
    if (p1[1] * p2[2] - p2[1] * p1[2]) % _P != 0:
        return False
    return True


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None                        # y is not on the curve
    if (x & 1) != sign:
        x = _P - x
    return x


_G_Y = 4 * _inv(5) % _P
_G_X = _recover_x(_G_Y, 0)
_G = (_G_X, _G_Y, 1, _G_X * _G_Y % _P)     # standard base point


def _point_decompress(b32):
    if len(b32) != 32:
        return None
    y = int.from_bytes(b32, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def ed25519_verify(public_key32, message, signature64):
    """True iff signature64 is a valid Ed25519 signature over message by public_key32.

    Returns False on any malformed input rather than raising: a bundle is untrusted
    input, and a crash is not a verdict.
    """
    if len(public_key32) != 32 or len(signature64) != 64:
        return False
    a_point = _point_decompress(public_key32)
    if a_point is None:
        return False
    r_bytes = signature64[:32]
    r_point = _point_decompress(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(signature64[32:], "little")
    if s >= _L:
        # Reject non-canonical scalars. Without this check a signature can be
        # mauled into a different byte string that still verifies.
        return False
    h = int.from_bytes(hashlib.sha512(r_bytes + public_key32 + message).digest(),
                       "little") % _L
    return _point_equal(_point_mul(s, _G), _point_add(r_point, _point_mul(h, a_point)))


def _selftest():
    """Prove this verifier rejects as well as accepts. Returns (ok, detail)."""
    # RFC 8032 section 7.1, test vectors 1 and 2.
    vectors = [
        ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
         "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8"
         "821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
         "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085a"
         "c1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ]
    for pk, msg, sig in vectors:
        if not ed25519_verify(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)):
            return False, "known-good RFC 8032 vector was REJECTED (pk %s...)" % pk[:16]

    # Negative tests. Each of these MUST fail; if any passes, the implementation is
    # not checking what it claims and no result from this program can be trusted.
    pk, msg, sig = vectors[1]
    pk_b, msg_b, sig_b = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
    bad_sig = bytearray(sig_b); bad_sig[0] ^= 0x01
    if ed25519_verify(pk_b, msg_b, bytes(bad_sig)):
        return False, "a signature with a flipped bit was ACCEPTED"
    if ed25519_verify(pk_b, b"\x73", sig_b):
        return False, "a signature over a different message was ACCEPTED"
    bad_pk = bytearray(pk_b); bad_pk[0] ^= 0x01
    if ed25519_verify(bytes(bad_pk), msg_b, sig_b):
        return False, "a signature under a different public key was ACCEPTED"
    if ed25519_verify(pk_b, msg_b, sig_b[:63]):
        return False, "a truncated signature was ACCEPTED"
    return True, "4 rejection cases refused, 2 RFC 8032 vectors accepted"


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — minisign envelope.
#
# A minisign public key line and signature line are base64 blobs with a small
# header. The 'ED' variant means the thing actually signed is BLAKE2b-512 of the
# file's bytes rather than the bytes themselves; 'Ed' means the bytes directly.
# Getting this distinction wrong would make every signature appear invalid, so it
# is handled explicitly rather than assumed.
# ══════════════════════════════════════════════════════════════════════════════

def keyid_display(raw8):
    """minisign stores the key id little-endian but PRINTS it big-endian, so a key
    whose id bytes are 00 11 22 33 44 55 66 77 is labelled 7766554433221100 — the
    same key written in opposite byte order.
    Everything user-facing goes through here so the two can never be confused."""
    return raw8[::-1].hex().upper()


def decode_minisign_pubkey(b64):
    raw = base64.b64decode(b64)
    if len(raw) != 42:                      # 2 algo + 8 key id + 32 key
        raise ValueError("public key is %d bytes, expected 42" % len(raw))
    return raw[:2], raw[2:10], raw[10:]


def decode_minisign_sig(b64):
    raw = base64.b64decode(b64)
    if len(raw) != 74:                      # 2 algo + 8 key id + 64 signature
        raise ValueError("signature is %d bytes, expected 74" % len(raw))
    return raw[:2], raw[2:10], raw[10:]


def verify_minisign(digest_hex, signature_b64, pubkey_b64):
    """Verify one anchor signature. Returns (ok, reason)."""
    try:
        _, pub_keyid, pub32 = decode_minisign_pubkey(pubkey_b64)
    except Exception as e:
        return False, "public key unreadable: %s" % e
    try:
        algo, sig_keyid, sig64 = decode_minisign_sig(signature_b64)
    except Exception as e:
        return False, "signature unreadable: %s" % e
    if sig_keyid != pub_keyid:
        # Signed by some other key. Reported separately from a bad signature
        # because it means something different: wrong signer, not forgery.
        return False, ("signed by key id %s but the key in use is %s"
                       % (keyid_display(sig_keyid), keyid_display(pub_keyid)))
    message = digest_hex.encode("ascii")
    if algo == b"ED":
        message = hashlib.blake2b(message, digest_size=64).digest()
    elif algo != b"Ed":
        return False, "unknown signature algorithm %r" % algo
    if ed25519_verify(pub32, message, sig64):
        return True, "valid"
    return False, "signature does not verify against this key"


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — the hashing rules, re-implemented from the published specification.
#
# Deliberately NOT imported from the producing system. If these two ever diverge,
# every hash below stops matching and the tool says so — which is the point.
# ══════════════════════════════════════════════════════════════════════════════

def _canon_number(x):
    # Exponent-free decimal with trailing zeros stripped, so 7, 7.0 and 7.00 all
    # hash identically and no database's idea of a number can change the result.
    d = Decimal(str(x)).normalize()
    s = format(d, "f")
    return "0" if s in ("-0", "-0.0") else s


def _canon_scalar(v):
    if v is None:
        return None
    if isinstance(v, bool):
        # Checked before int on purpose: in Python, bool is a subclass of int, so
        # the obvious ordering would turn True into "1".
        return "true" if v else "false"
    if isinstance(v, (int, float, Decimal)):
        return _canon_number(v)
    return v


def _canon(o):
    if isinstance(o, dict):
        return {k: _canon(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_canon(v) for v in o]
    return _canon_scalar(o)


def canonical_bytes(payload):
    # sort_keys so key order in the file cannot change the hash.
    # separators with no spaces so formatting cannot change the hash.
    # ensure_ascii=False so Arabic text is hashed as itself, not as \u escapes.
    return json.dumps(_canon(payload), sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def compute_content_hash(payload):
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def compute_seal_hash(prev_hex, content_hex):
    # The two hex strings are concatenated as TEXT and then hashed. They are not
    # decoded to bytes first. This is easy to get wrong and produces a completely
    # different chain if you do.
    return hashlib.sha256((prev_hex + content_hex).encode("utf-8")).hexdigest()


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — bundle loading and the checks themselves.
# ══════════════════════════════════════════════════════════════════════════════

class Malformed(Exception):
    pass


def load_bundle(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            b = json.load(f)
    except FileNotFoundError:
        raise Malformed("file not found: %s" % path)
    except json.JSONDecodeError as e:
        raise Malformed("not valid JSON (%s at line %d column %d)" % (e.msg, e.lineno, e.colno))
    if not isinstance(b, dict):
        raise Malformed("top level of the bundle is not an object")
    fmt = b.get("format_version")
    if fmt != SUPPORTED_FORMAT:
        raise Malformed("unsupported format_version %r (this verifier reads %r)"
                        % (fmt, SUPPORTED_FORMAT))
    for key in ("genesis_seed", "events", "checkpoints", "anchor_keys"):
        if key not in b:
            raise Malformed("bundle is missing required key %r" % key)
    if not isinstance(b["events"], list) or not b["events"]:
        raise Malformed("bundle contains no events")
    for i, e in enumerate(b["events"]):
        for key in ("seq", "content_hash", "seal_hash", "disclosure"):
            if key not in e:
                raise Malformed("event at index %d is missing %r" % (i, key))
        if e["disclosure"] not in ("FULL", "COMMITTED"):
            raise Malformed("event seq %s has unknown disclosure %r"
                            % (e.get("seq"), e["disclosure"]))
        if e["disclosure"] == "FULL" and "payload" not in e:
            raise Malformed("event seq %s says FULL but carries no payload" % e.get("seq"))
    return b


def verify_bundle(bundle, override_pubkey=None):
    """Run every check. Returns a result dict; never raises on a verification
    failure, because a failure is an answer, not an error."""
    r = {
        "verifier": {"name": VERIFIER_NAME, "version": VERIFIER_VERSION},
        "format_version": bundle.get("format_version"),
        "chain_id": bundle.get("chain_id"),
        "generated_at": bundle.get("generated_at"),
        "errors": [],
        "warnings": [],
    }
    events = sorted(bundle["events"], key=lambda e: e["seq"])
    ckpts = bundle.get("checkpoints") or []
    seed = bundle["genesis_seed"]

    # ── where the public key came from ────────────────────────────────────────
    if override_pubkey:
        pubkey_b64 = override_pubkey
        r["key_source"] = "supplied on the command line (out of band)"
    else:
        pubkey_b64 = (bundle.get("anchor_keys") or {}).get("minisign_public_key_b64")
        r["key_source"] = "taken from the bundle itself"
    # The bundle NAMES a key id. Never display that name against a key the user
    # supplied — derive the id from the key bytes actually in use, so a substituted
    # key can never inherit the bundle's identity in the output.
    r["pubkey_id_claimed_by_bundle"] = (bundle.get("anchor_keys") or {}).get("pubkey_id")
    r["pubkey_b64"] = pubkey_b64
    r["pubkey_key_id_actual"] = None
    if pubkey_b64:
        try:
            _, _kid, _ = decode_minisign_pubkey(pubkey_b64)
            r["pubkey_key_id_actual"] = keyid_display(_kid)
        except Exception as e:
            r["errors"].append("the public key in use is unreadable: %s" % e)
    else:
        r["errors"].append("no public key: the bundle carries none and none was supplied")

    # ── check 1: content hashes of disclosed records ──────────────────────────
    full = [e for e in events if e["disclosure"] == "FULL"]
    committed = [e for e in events if e["disclosure"] == "COMMITTED"]
    content_failures = []
    for e in full:
        got = compute_content_hash(e["payload"])
        if got != e["content_hash"]:
            content_failures.append({"seq": e["seq"], "expected": e["content_hash"],
                                     "recomputed": got})
    r["content"] = {"checked": len(full), "failures": content_failures}

    # ── check 2: the chain itself ─────────────────────────────────────────────
    # COMMITTED records take part exactly as FULL ones do: their content_hash is
    # accepted as given, but it still has to fit the links on both sides.
    prev = seed
    link_failures = []
    # The seal THIS verifier computed after each record. Needed because the
    # signature covers the record only up to some point, not necessarily to the end:
    # a live record is signed in batches and normally has newer entries after the
    # last signature. Comparing the very end against the signature would therefore
    # accuse a healthy record of being tampered with.
    seal_after = {}
    for e in events:
        expected = compute_seal_hash(prev, e["content_hash"])
        if expected != e["seal_hash"]:
            link_failures.append({"seq": e["seq"], "expected_seal": expected,
                                  "found_seal": e["seal_hash"], "prev_used": prev})
            # Keep walking from the value the bundle claims, so that one break does
            # not cascade into hundreds of meaningless follow-on errors.
            prev = e["seal_hash"]
        else:
            prev = expected              # advance on OUR value, never the stored one
        seal_after[e["seq"]] = prev
    r["chain"] = {"records": len(events), "failures": link_failures, "recomputed_tip": prev}

    # Plain-language reasons, so a failure is never reported without saying why.
    for f in link_failures[:5]:
        r["errors"].append(
            "entry %s does not follow on from the entry before it: from the preceding "
            "entries this link should be %s, but the bundle states %s"
            % (f["seq"], f["expected_seal"], f["found_seal"]))
    if len(link_failures) > 5:
        r["errors"].append("...and %d further entries whose link to the previous entry is "
                           "broken" % (len(link_failures) - 5))
    for f in content_failures[:5]:
        r["errors"].append(
            "entry %s: the contents supplied do not match the fingerprint recorded for "
            "them — fingerprint recorded %s, fingerprint of the contents supplied %s"
            % (f["seq"], f["expected"], f["recomputed"]))
    if len(content_failures) > 5:
        r["errors"].append("...and %d further entries whose contents do not match their "
                           "fingerprint" % (len(content_failures) - 5))

    # ── seq gaps: expected, and not a break ───────────────────────────────────
    seqs = [e["seq"] for e in events]
    dupes = sorted({s for s in seqs if seqs.count(s) > 1})
    absent = (seqs[-1] - seqs[0] + 1) - len(seqs)
    r["sequence"] = {"min": seqs[0], "max": seqs[-1], "present": len(seqs),
                     "absent_numbers": absent, "duplicates": dupes}
    if dupes:
        r["errors"].append("duplicate seq numbers present: %s" % dupes)

    # ── check 3: every signature ──────────────────────────────────────────────
    sig_results, sig_failures = [], []
    for c in ckpts:
        if pubkey_b64:
            ok, why = verify_minisign(c.get("digest", ""), c.get("signature", ""), pubkey_b64)
        else:
            ok, why = False, "no public key available"
        sig_results.append({"id": c.get("id"), "type": c.get("checkpoint_type"),
                            "covers_through_seq": c.get("covers_through_seq"),
                            "valid": ok, "reason": why})
        if not ok:
            sig_failures.append({"id": c.get("id"), "type": c.get("checkpoint_type"),
                                 "reason": why})
    r["signatures"] = {"checked": len(ckpts), "valid": sum(1 for s in sig_results if s["valid"]),
                       "failures": sig_failures, "detail": sig_results}

    # ── check 4: is the end of the chain actually anchored? ───────────────────
    tips = [c for c in ckpts if c.get("checkpoint_type") == "PERIODIC_TIP"
            and c.get("covers_through_seq") is not None]
    if not tips:
        r["anchor"] = None
        r["errors"].append("no anchor: the bundle contains no PERIODIC_TIP checkpoint, "
                           "so nothing binds this chain to a signature")
    else:
        top = max(tips, key=lambda c: c["covers_through_seq"])
        covers = top["covers_through_seq"]
        top_ok = next((s["valid"] for s in sig_results if s["id"] == top.get("id")), False)

        # The signature covers entries UP TO `covers`, so that is the point at which
        # the comparison must be made. Entries after it are still fully chain-checked;
        # they simply have not been countersigned yet, which is the normal state of a
        # record that is still being written to.
        signed_seqs = [s for s in seqs if s <= covers]
        tail_seqs = [s for s in seqs if s > covers]
        seal_at_cover, tip_matches = None, False

        if not signed_seqs:
            r["errors"].append(
                "the signature covers entries up to %d, but this bundle contains no entry "
                "at or below that point — the signed portion is absent entirely" % covers)
        elif covers > seqs[-1]:
            # The signature vouches for entries this file does not contain. Silence here
            # would let someone drop the end of a signed record and still look clean.
            seal_at_cover = seal_after[signed_seqs[-1]]
            r["errors"].append(
                "the signature covers entries up to %d, but this bundle ends at entry %d — "
                "entries the signature vouches for are missing from this file"
                % (covers, seqs[-1]))
        else:
            seal_at_cover = seal_after[signed_seqs[-1]]
            tip_matches = (top.get("digest") == seal_at_cover)
            if not tip_matches:
                r["errors"].append(
                    "the signed portion of the record does not match its signature: the "
                    "entries up to entry %d compute to %s, but the signature covers %s "
                    "(checkpoint id %s)"
                    % (covers, seal_at_cover, top.get("digest"), top.get("id")))

        if not top_ok:
            r["errors"].append("the signature on the highest checkpoint (id %s) is not valid"
                               % top.get("id"))

        r["anchor"] = {
            "checkpoint_id": top.get("id"),
            "covers_through_seq": covers,
            "signed_digest": top.get("digest"),
            "seal_at_covers": seal_at_cover,
            "full_chain_tip": r["chain"]["recomputed_tip"],
            "tip_matches_signed_digest": tip_matches,
            "signature_valid": top_ok,
            "highest_seq_present": seqs[-1],
            "signed_records": len(signed_seqs),
            "records_beyond_last_anchor": len(tail_seqs),
            "tail_first_seq": tail_seqs[0] if tail_seqs else None,
            "tail_last_seq": tail_seqs[-1] if tail_seqs else None,
            "created_at": top.get("created_at"),
        }
        # An uncovered tail is reported prominently in its own right, not as a warning:
        # it is a normal condition, and calling it a warning would train readers to
        # ignore the warning line.
        r["unanchored_tail"] = len(tail_seqs)

    # ── self-consistency: the bundle's own summary against the bundle's own contents ──
    # THE TRUST RULE IS UNCHANGED. chain_summary is not signed, and nothing below is an
    # input to any cryptographic decision: it cannot turn a failure into a pass or a pass
    # into a failure, and the verdict and exit code are computed without it. It is compared
    # for one reason only -- a bundle that CONTRADICTS ITSELF should say so. SPEC.md's rule
    # is "do not TRUST chain_summary"; reading it as "ignore chain_summary" threw away
    # evidence the reader was entitled to. Disagreement is reported, never diagnosed: this
    # tool cannot know which side is wrong or why.
    _sc = {"present": False, "rows": [], "mismatch": False}
    _cs = bundle.get("chain_summary")
    if isinstance(_cs, dict):
        _sc["present"] = True
        _a = r.get("anchor") or {}
        for _label, _claimed, _actual in (
                ("entries in the record",  _cs.get("event_count"),          len(events)),
                ("highest entry number",   _cs.get("max_seq"),              seqs[-1] if seqs else None),
                ("anchored through entry", _cs.get("anchored_through_seq"), _a.get("covers_through_seq")),
                ("computed tip",           _cs.get("recomputed_tip"),       r["chain"].get("recomputed_tip"))):
            if _claimed is None:
                continue
            _agrees = (str(_claimed) == str(_actual))
            _sc["rows"].append({"field": _label, "summary_says": _claimed,
                                "file_contains": _actual, "agrees": _agrees})
            if not _agrees:
                _sc["mismatch"] = True
    r["self_consistency"] = _sc

    # ── disclosure ────────────────────────────────────────────────────────────
    r["disclosure"] = {
        "full": len(full), "committed": len(committed), "total": len(events),
        "committed_pct": round(100.0 * len(committed) / len(events), 1),
    }

    # ── verdict ───────────────────────────────────────────────────────────────
    # `status` is the CRYPTOGRAPHIC outcome and keeps its 1.0.0 values verbatim, so a consumer
    # reading that field is unaffected. `result` is the OVERALL answer, which also accounts for
    # whether the file left a question this tool cannot resolve.
    if content_failures or link_failures or dupes:
        r["status"] = "INTEGRITY_FAILURE"
        r["result"] = RESULT_INVALID
    elif sig_failures or r["anchor"] is None or not r["anchor"]["tip_matches_signed_digest"]:
        r["status"] = "SIGNATURE_FAILURE"
        r["result"] = RESULT_INVALID
    elif r.get("self_consistency", {}).get("mismatch"):
        # Every cryptographic check that ran, PASSED. But the bundle's own summary describes a
        # different record than the bundle contains, and the summary is unsigned, so the tool
        # cannot say which side is right. Calling that VERIFIED would repeat the 1.0.0 defect.
        #
        # WHY ONLY THIS CONDITION. INCONCLUSIVE has to be rare and specific or it means nothing.
        # An uncovered tail is the NORMAL state of a chain still being written to -- the sandbox
        # lineage carries tens of thousands of unanchored events by design -- and an old
        # signature is normal for a bundle exported from an archive. Neither is a contradiction;
        # both are reported prominently in prose and neither changes the result. A
        # self-contradicting file is different in kind: it is anomalous, it is specific to that
        # file, and it is the shape a careless truncation leaves behind.
        r["status"] = "PASS"
        r["result"] = RESULT_INCONCLUSIVE
    else:
        r["status"] = "PASS"
        r["result"] = RESULT_VERIFIED
    r["exit_code"] = {RESULT_VERIFIED: EXIT_VERIFIED, RESULT_INVALID: EXIT_INVALID,
                      RESULT_INCONCLUSIVE: EXIT_INCONCLUSIVE}[r["result"]]
    return r


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — reporting. Plain language first; cryptography underneath.
# ══════════════════════════════════════════════════════════════════════════════

def print_report(r, bundle, verbose):
    d, out = r["disclosure"], []
    w = out.append

    # The first three lines are the whole answer for a reader who stops there.
    if r["status"] == "PASS":
        # 1.1.0 CORRECTION. The claim is now exactly what the arithmetic establishes, and no
        # more. Two earlier wordings overclaimed: "Nothing has been added, removed, altered or
        # re-ordered" (printed over a bundle with 114 entries removed), and calling the records
        # "genuine" -- which they are not shown to be. A chain proves CONSISTENCY WITH A
        # COMMITMENT. If the holder of the signing key rewrote history and re-signed it, every
        # check here still passes. What that commitment is worth depends entirely on where the
        # public key came from, so the verdict now says different things in the two cases.
        anch = r["anchor"]
        _sig_date = (anch["created_at"][:10] if anch and anch.get("created_at")
                     else "an unstated date")
        _covers = anch["covers_through_seq"] if anch else None
        _oob = not r["key_source"].startswith("taken from the bundle")
        _inc = (r.get("result") == RESULT_INCONCLUSIVE)
        w("RESULT: %s%s" % (r.get("result", RESULT_VERIFIED),
                            "" if _inc else " — AS FAR AS THIS FILE GOES."))
        if _inc:
            for line in textwrap.wrap(
                    "Every cryptographic check that ran, passed — but this file contradicts "
                    "itself, so this tool will not call it verified. See below.", 72):
                w(line)
            w("")
        if _oob:
            for line in textwrap.wrap(
                    "The %d entries form an unbroken cryptographic chain, and the portion the "
                    "signature covers matches a commitment made under the public key you "
                    "supplied independently. Those entries — up to entry %s — have not been "
                    "altered since that signature was made on %s."
                    % (d["total"], _covers, _sig_date), 72):
                w(line)
        else:
            for line in textwrap.wrap(
                    "The %d entries form an unbroken cryptographic chain and match the "
                    "checkpoint signature carried inside this same file, made on %s and "
                    "covering entries up to %s. That shows the file is SELF-CONSISTENT and "
                    "that whoever assembled it held the matching private key. It does not "
                    "establish who that was, and it cannot detect records rewritten and "
                    "re-signed by the holder of that key. Obtain the public key from an "
                    "independent source and re-run — see below."
                    % (d["total"], _sig_date, _covers), 72):
                w(line)
        w("")
        w("THIS TOOL CANNOT TELL YOU WHETHER THE RECORD CONTINUES BEYOND ENTRY %s."
          % _covers)
        for line in textwrap.wrap(
                "A file that stops at an older, validly signed checkpoint is "
                "indistinguishable, from the inside, from a complete one — every check in "
                "this report would still pass. Ask the issuer for the date and coverage of "
                "the LATEST signature, through the same independent channel you used to "
                "obtain the public key, before relying on this as a complete record.", 72):
            w(line)
    elif r["status"] == "INTEGRITY_FAILURE":
        w("RESULT: INVALID — THE RECORD HAS BEEN ALTERED.")
        w("The entries do not form the unbroken sequence they claim to. Details of the")
        w("exact entries that failed are listed below and should be treated as serious.")
    else:
        w("RESULT: INVALID — THE RECORD CANNOT BE TRUSTED AS SIGNED.")
        w("The entries may be internally consistent, but the signature that should prove")
        w("they have not been tampered with did not check out. Details are below.")
    w("")

    # DEFECT 1 FIX: a failure must never be reported without saying why. These come
    # before any counter, because a reader who sees a red verdict above a page of
    # green ticks learns nothing.
    if r["errors"]:
        w("-" * 72)
        w("WHY THIS FAILED")
        w("-" * 72)
        for e in r["errors"]:
            for i, line in enumerate(textwrap.wrap(e, 68)):
                w(("  * " if i == 0 else "    ") + line)
        a = r.get("anchor")
        bad_seqs = ([f["seq"] for f in r["content"]["failures"]] +
                    [f["seq"] for f in r["chain"]["failures"]])
        if (a and a["tip_matches_signed_digest"] and bad_seqs
                and min(bad_seqs) > a["covers_through_seq"]):
            w("")
            for line in textwrap.wrap(
                    "Every fault above is in the part of the record that no signature "
                    "covers yet (entries after %d). The signed portion, entries up to %d, "
                    "matches its signature and is unaffected."
                    % (a["covers_through_seq"], a["covers_through_seq"]), 68):
                w("  " + line)
        w("")

    # DEFECT 2 FIX: an uncovered tail is normal, not a fault — but it must be
    # impossible to miss, because those entries carry less protection than the rest.
    a = r.get("anchor")
    if a and a["records_beyond_last_anchor"]:
        n = a["records_beyond_last_anchor"]
        pct = 100.0 * n / d["total"]
        w("=" * 72)
        w("NOT YET COUNTERSIGNED: %d of %d entries (%.0f%%)" % (n, d["total"], pct))
        w("=" * 72)
        w("  Entries %s to %s are present and correctly linked to the rest of the"
          % (a["tail_first_seq"], a["tail_last_seq"]))
        w("  record, but no signature covers them yet. Entries are countersigned in")
        w("  batches, so a small uncovered tail is the normal state of a record that")
        w("  is still being added to — it is not a fault.")
        w("  The other %d entries, up to entry %s, ARE covered by a signature."
          % (a["signed_records"], a["covers_through_seq"]))
        if pct >= 10.0:
            # A large uncovered portion is not proof of anything wrong, but it is the
            # shape left behind by removing the most recent signature — after which
            # that portion could be rewritten freely. Say so rather than let the
            # reassuring word "normal" cover it.
            w("")
            for line in textwrap.wrap(
                    "THIS IS A LARGE UNCOVERED PORTION (%.0f%%). Entries in it are linked "
                    "to each other but carry no signature protection, so nothing here "
                    "would detect them being rewritten as a set. That is also what you "
                    "would see if the most recent signature had been removed from this "
                    "file. Before relying on those %d entries, confirm from an "
                    "independent source that the signature dated %s is in fact the "
                    "most recent one issued."
                    % (pct, n, (a.get("created_at") or "?")[:10]), 68):
                w("  " + line)
        w("")

    # The caveat a non-technical reader most needs, stated before any detail.
    if d["committed"]:
        w("PLEASE NOTE: the contents of %d of the %d entries (%.0f%%) were withheld from"
          % (d["committed"], d["total"], d["committed_pct"]))
        w("this bundle. For those entries this check proves their POSITION in the record")
        w("and that they have not been swapped or edited — but NOT what they say. Their")
        w("content was not supplied and cannot be examined.")
        w("")
    if r["warnings"]:
        for x in r["warnings"]:
            w("WARNING: %s" % x)
        w("")

    # A bundle whose own summary describes a different record than it contains is
    # reporting a fact about itself. Stated as a discrepancy for the reader to resolve,
    # never as a finding of tampering -- this tool has no way to know which side is right.
    _sc = r.get("self_consistency") or {}
    if _sc.get("mismatch"):
        w("=" * 72)
        w("THIS FILE CONTRADICTS ITSELF")
        w("=" * 72)
        w("  The summary written inside this bundle does not match what the bundle")
        w("  actually contains:")
        w("")
        w("      %-24s %-34s %s" % ("", "its summary says", "the file contains"))
        for row in _sc["rows"]:
            if row["agrees"]:
                continue
            _s, _f = str(row["summary_says"]), str(row["file_contains"])
            if len(_s) > 32:
                _s = _s[:29] + "..."
            if len(_f) > 32:
                _f = _f[:29] + "..."
            w("      %-24s %-34s %s" % (row["field"], _s, _f))
        w("")
        for line in textwrap.wrap(
                "The summary is not signed, so it proves nothing on its own and this tool "
                "does not treat it as evidence of wrongdoing. But the two halves of this "
                "file disagree, and only the sender can say why. Ask them before relying "
                "on it.", 68):
            w("  " + line)
        w("")

    w("-" * 72)
    w("WHAT WAS CHECKED")
    w("-" * 72)
    w("  Entries in the record            : %d  (seq %d to %d)"
      % (r["sequence"]["present"], r["sequence"]["min"], r["sequence"]["max"]))
    if r["sequence"]["absent_numbers"]:
        w("  Missing numbers in the sequence  : %d — EXPECTED, not a fault. Numbers are"
          % r["sequence"]["absent_numbers"])
        w("                                     issued before an entry is confirmed; if the")
        w("                                     entry is abandoned the number is never used.")
        w("                                     The record is linked by fingerprint, not by")
        w("                                     number, so a missing number breaks nothing.")
    w("  Contents re-checked              : %d of %d entries%s"
      % (r["content"]["checked"], d["total"],
         "" if r["content"]["checked"] == d["total"] else "  (the rest were withheld)"))
    w("  Failed content checks            : %d" % len(r["content"]["failures"]))
    w("  Links re-computed                : %d" % r["chain"]["records"])
    w("  Broken links                     : %d" % len(r["chain"]["failures"]))
    w("  Signatures checked               : %d   valid: %d"
      % (r["signatures"]["checked"], r["signatures"]["valid"]))
    if r["anchor"]:
        a = r["anchor"]
        w("  Entries covered by a signature   : %d  (up to entry %s)"
          % (a["signed_records"], a["covers_through_seq"]))
        w("  Entries NOT yet countersigned    : %d%s"
          % (a["records_beyond_last_anchor"],
             "" if not a["records_beyond_last_anchor"]
             else "  (entries %s to %s)" % (a["tail_first_seq"], a["tail_last_seq"])))
        w("  Signed portion matches signature : %s"
          % ("YES" if a["tip_matches_signed_digest"] else "NO"))
        w("  Most recent signature in this file: %s  (covers up to entry %s)"
          % ((a.get("created_at") or "date not stated")[:10], a["covers_through_seq"]))
        w("  Completeness beyond that point   : CANNOT BE DETERMINED FROM THIS FILE")
    _sc2 = r.get("self_consistency") or {}
    if not _sc2.get("present"):
        w("  Bundle's own summary             : not present — nothing to cross-check")
    elif _sc2.get("mismatch"):
        w("  Bundle's own summary             : DISAGREES with the contents (see above)")
    else:
        w("  Bundle's own summary             : agrees with the contents (%d of %d fields)"
          % (len(_sc2.get("rows") or []), len(_sc2.get("rows") or [])))
    w("")

    if r["content"]["failures"] or r["chain"]["failures"]:
        w("-" * 72)
        w("FAILURES IN DETAIL")
        w("-" * 72)
        for f in r["content"]["failures"][:20]:
            w("  entry %s: contents do not match their fingerprint" % f["seq"])
            w("      fingerprint stated in bundle : %s" % f["expected"])
            w("      fingerprint of the contents  : %s" % f["recomputed"])
        if len(r["content"]["failures"]) > 20:
            w("  ... and %d more" % (len(r["content"]["failures"]) - 20))
        for f in r["chain"]["failures"][:20]:
            w("  entry %s: link to the previous entry is broken" % f["seq"])
            w("      link expected from the chain : %s" % f["expected_seal"])
            w("      link stated in the bundle    : %s" % f["found_seal"])
        if len(r["chain"]["failures"]) > 20:
            w("  ... and %d more" % (len(r["chain"]["failures"]) - 20))
        w("")

    if r["signatures"]["failures"]:
        w("-" * 72)
        w("SIGNATURES THAT DID NOT VERIFY")
        w("-" * 72)
        for f in r["signatures"]["failures"]:
            w("  checkpoint id %s (%s): %s" % (f["id"], f["type"], f["reason"]))
        w("")

    w("-" * 72)
    w("HOW MUCH TO TRUST THIS RESULT")
    w("-" * 72)
    w("  The public key used to check the signatures was")
    w("  %s." % r["key_source"].upper())
    if r["key_source"].startswith("taken from the bundle"):
        w("")
        w("  THIS MATTERS. A bundle that carries its own key proves only that whoever")
        w("  built it also held the matching private key. It does not prove WHO that was.")
        w("  To rely on this result, obtain the public key from a source independent of")
        w("  this file — a published key page, a regulator's records, a printed")
        w("  certificate — and re-run with:")
        w("      python3 %s.py BUNDLE.json --pubkey <key>" % VERIFIER_NAME)
    else:
        w("")
        w("  You supplied the key yourself, so this result binds the record to a key you")
        w("  obtained independently of the bundle. This is the stronger form of the check.")
    w("")
    w("  key actually used        : %s" % r["pubkey_b64"])
    w("  its key id               : %s" % r["pubkey_key_id_actual"])
    w("  key id the bundle names  : %s" % r["pubkey_id_claimed_by_bundle"])
    claimed = (r["pubkey_id_claimed_by_bundle"] or "").upper().replace("MINISIGN-", "")
    if r["pubkey_key_id_actual"] and claimed and r["pubkey_key_id_actual"] != claimed:
        w("  NOTE: these DIFFER. The key in use is not the one this bundle names,")
        w("        so any signature below was checked against a different signer.")
    w("")
    w("  This check proves the record has not CHANGED since it was signed.")
    w("  It does not prove that what was recorded was TRUE.")

    if verbose:
        w("")
        w("-" * 72)
        w("TECHNICAL DETAIL")
        w("-" * 72)
        w("  verifier            : %s %s (standard library only)" % (VERIFIER_NAME, VERIFIER_VERSION))
        w("  bundle format       : %s" % r["format_version"])
        w("  chain id            : %s" % r["chain_id"])
        w("  bundle generated    : %s" % r["generated_at"])
        w("  genesis seed        : %r" % bundle["genesis_seed"])
        w("  full-chain tip      : %s" % r["chain"]["recomputed_tip"])
        if r["anchor"]:
            w("  covers_through_seq  : %s" % r["anchor"]["covers_through_seq"])
            w("  seal at that point  : %s" % r["anchor"]["seal_at_covers"])
            w("  signed digest       : %s" % r["anchor"]["signed_digest"])
            w("  signed portion match: %s" % r["anchor"]["tip_matches_signed_digest"])
            w("  entries beyond it   : %s" % r["anchor"]["records_beyond_last_anchor"])
        w("")
        w("  checkpoints:")
        for s in r["signatures"]["detail"]:
            w("    id=%-3s %-15s covers=%-6s %s"
              % (s["id"], s["type"], s["covers_through_seq"],
                 "VALID" if s["valid"] else "INVALID — " + s["reason"]))
        w("")
        w("  canonicalisation used (re-implemented here, not imported):")
        w("    content_hash = SHA-256(canonical JSON of payload, UTF-8)")
        w("      scalars coerced recursively: null stays null; booleans become the")
        w("      strings \"true\"/\"false\"; numbers become exponent-free decimal strings")
        w("      with trailing zeros stripped; strings unchanged")
        w("      keys sorted, separators ',' and ':', non-ASCII emitted literally")
        w("    seal_hash = SHA-256(utf8(previous_seal_hex + content_hash_hex))")
        w("      the first 'previous_seal' is the genesis seed used verbatim")
        w("      each step advances on the RECOMPUTED seal, never the stored one")

    print("\n".join(out))


def main():
    ap = argparse.ArgumentParser(
        prog=VERIFIER_NAME,
        description="Independently verify a MURAQIB evidence bundle. Offline, no "
                    "installation, no dependencies.")
    ap.add_argument("bundle", help="path to the bundle JSON file")
    ap.add_argument("--pubkey", default=None, metavar="B64",
                    help="minisign public key obtained OUT OF BAND (strongly recommended)")
    ap.add_argument("--verbose", action="store_true", help="show cryptographic detail")
    ap.add_argument("--json", action="store_true", dest="as_json",
                    help="machine-readable output")
    ap.add_argument("--version", action="version",
                    version="%s %s" % (VERIFIER_NAME, VERIFIER_VERSION))
    args = ap.parse_args()

    ok, detail = _selftest()
    if not ok:
        print("VERIFIER SELF-TEST FAILED: %s" % detail, file=sys.stderr)
        print("Do not trust any result from this program. It is not checking correctly.",
              file=sys.stderr)
        return EXIT_MALFORMED

    try:
        bundle = load_bundle(args.bundle)
    except Malformed as e:
        if args.as_json:
            print(json.dumps({"status": "MALFORMED_BUNDLE", "result": RESULT_MALFORMED,
                              "error": str(e), "exit_code": EXIT_MALFORMED}, indent=2))
        else:
            print("RESULT: MALFORMED — THIS FILE COULD NOT BE READ AS AN EVIDENCE BUNDLE.")
            print("Nothing was verified.")
            print("Reason: %s" % e)
        return EXIT_MALFORMED

    r = verify_bundle(bundle, override_pubkey=args.pubkey)
    if args.as_json:
        r["selftest"] = detail
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        if args.verbose:
            print("verifier self-test: %s\n" % detail)
        print_report(r, bundle, args.verbose)
    return r["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
