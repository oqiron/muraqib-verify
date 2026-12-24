# MURAQIB evidence bundle — format and hashing specification

`format_version: muraqib-evidence-bundle/1`

This document is written so that a third party can implement a verifier without
reading our code. Every value in the worked example is taken from the
`sample-bundle.json` shipped alongside it, so an implementation can be checked
against known-good numbers before being pointed at real data.

---

## 1. The idea in one paragraph

Each entry has a **fingerprint** (`content_hash`) computed from its contents, and a
**link** (`seal_hash`) computed from the previous link and this entry's fingerprint.
The links form a chain from a published starting value. Changing any entry changes
its fingerprint, which changes its link, which changes every link after it, which
changes the end of the chain. Periodically the end of the chain is signed offline.
Verification is therefore: recompute every fingerprint, recompute every link, and
check that the chain as it stood at the point the signature covers matches what was
signed.

## 2. Top-level structure

| Field | Type | Meaning |
|---|---|---|
| `format_version` | string | must be `muraqib-evidence-bundle/1` |
| `chain_id` | string | identifies the lineage |
| `genesis_seed` | string | the published starting value (see §5) |
| `canonicalisation_spec` | object | machine-readable restatement of §4 |
| `canonicalisation_prose` | string | the same rules in prose |
| `anchor_keys` | object | `pubkey_id`, `minisign_public_key_b64` |
| `events` | array | the records, see §3 |
| `checkpoints` | array | the signatures, see §6 |
| `chain_summary` | object | counts, informational only |
| `disclosure_summary` | object | how many records were withheld |
| `tenant_attribution_note` | object | coverage caveat, informational |
| `sample` | bool | present and `true` only in demonstration bundles |

A verifier **must not** trust `chain_summary` — every number in it is recomputable
and should be recomputed.

## 3. A record

| Field | Type | Notes |
|---|---|---|
| `seq` | integer | ordering key. **May contain gaps** — see §7 |
| `event_id` | string (uuid) | informational |
| `evidence_id` | string | informational |
| `event_type` | string | informational |
| `created_at` | string (ISO 8601) | informational |
| `content_hash` | string (64 hex) | fingerprint of the contents |
| `prev_seal_hash` | string | cross-check only — **do not rely on it**, see §5 |
| `seal_hash` | string (64 hex) | the link |
| `disclosure` | string | `FULL` or `COMMITTED` |
| `payload` | object | present **only** when `disclosure` is `FULL` |

`payload` is a flat object: one level deep, every value a string or `null`. There are
no nested objects, no arrays, no JSON numbers and no JSON booleans — numeric and
boolean values are carried as strings. A verifier should still implement the full
coercion in §4, because it is what makes the encoding stable.

When `disclosure` is `COMMITTED` the contents are withheld and `content_hash` must be
taken as given. The record still takes part in the chain exactly as any other.

## 4. Computing `content_hash`

Given a `payload` object:

**Step 1 — coerce every scalar, recursively.**

| Input | Output |
|---|---|
| `null` | `null` (unchanged) |
| `true` / `false` | the **strings** `"true"` / `"false"` |
| any number | an exponent-free decimal **string**, trailing zeros stripped: `7`, `7.0`, `7.00` → `"7"`; `7.3000` → `"7.3"`; `-0` → `"0"` |
| string | unchanged |

Booleans must be tested **before** integers. In languages where a boolean is a
subclass of integer, the obvious ordering turns `true` into `"1"` and every hash is
wrong.

**Step 2 — serialise to JSON** with:
- keys sorted lexicographically at every level
- separators exactly `,` and `:` — no spaces anywhere
- non-ASCII characters emitted **literally**, not `\u`-escaped

That last point is not cosmetic. Arabic text appears in real bundles; escaping it
produces different bytes and every hash fails.

**Step 3 — encode UTF-8, take SHA-256, render as lowercase hex.**

## 5. Computing `seal_hash`

```
seal_hash(n) = SHA-256( utf8( prev_hex || content_hash_hex ) )
```

where `||` is **string** concatenation of the two lowercase hex strings. The hex is
**not** decoded to bytes first. Decoding it first is the single most likely way to
get a chain that never verifies.

For the first record, `prev_hex` is the `genesis_seed` **string used verbatim** — it
is not hashed first, and it is not hex.

For every record after the first, `prev_hex` is **the `seal_hash` your own
implementation just computed for the previous record** — never the `prev_seal_hash`
field in the file. That field is a convenience cross-check. A verifier that advances
on it will happily validate a chain that has been re-linked around an edit.

Records must be processed in ascending `seq` order.

## 6. Checkpoints

| Field | Meaning |
|---|---|
| `id` | ordering |
| `checkpoint_type` | `PERIODIC_TIP` or `GENESIS_FREEZE` |
| `covers_through_seq` | the record number this signature covers up to |
| `digest` | the value that was signed — should equal the chain at that point |
| `signature` | base64, minisign line 2 |
| `pubkey_id` | label; must equal the key's own id (see below) |

**Signature format.** Base64-decode the signature to 74 bytes:

```
bytes  0..1   algorithm: "ED" (prehashed) or "Ed" (raw)
bytes  2..9   key id, little-endian
bytes 10..73  Ed25519 signature
```

Base64-decode the public key to 42 bytes: `"Ed"` (2) + key id (8) + Ed25519 public
key (32). The key id in the signature must equal the key id in the public key.

**Note on key ids:** they are stored little-endian and displayed big-endian. A key
whose id bytes are `00 11 22 33 44 55 66 77` is labelled `7766554433221100`. The two
are the same key written in opposite byte order. Compare in one convention or the
other, consistently — the shipped sample's key id `BDE4235894E65543` is the displayed
form, and can be checked against `anchor_keys.minisign_public_key_b64` by decoding it
and reversing bytes 2..9.

**The signed message.** For algorithm `ED`, the message passed to Ed25519 verification
is `BLAKE2b-512(ASCII bytes of the digest hex string)`. For `Ed`, it is the ASCII
bytes of the digest hex string directly. Getting this wrong makes every signature
appear invalid.

## 7. Verification procedure

1. Recompute `content_hash` for every `FULL` record (§4). Any mismatch is a failure —
   name the record.
2. Set `prev` to `genesis_seed`. In ascending `seq` order, compute `seal_hash` (§5)
   for every record, `FULL` and `COMMITTED` alike, and compare. Advance `prev` on
   your computed value. Any mismatch is a failure — name the record.
3. Verify every checkpoint signature (§6).
4. Take the checkpoint with the greatest `covers_through_seq`. Find the highest record
   whose `seq` is ≤ that value, and compare **the link you computed at that record**
   against the checkpoint's `digest`. This is the point of comparison — **not** the
   end of the chain.
5. Records with `seq` greater than `covers_through_seq` are chained but not signed.
   This is normal for a live record and is not a failure. Report the count.
6. If `covers_through_seq` is greater than the highest `seq` present, the file is
   missing records the signature vouches for. That **is** a failure.

**Sequence gaps.** `seq` may skip values. Numbers are issued before a record is
confirmed; if the write is abandoned the number is never used. The chain links by
fingerprint, not by number. **A verifier must not require contiguous `seq`.** The
shipped sample deliberately omits 7 and 19 so that an implementation is tested
against this on its first run.

## 8. Worked example — from `sample-bundle.json`

```
genesis_seed = "GENESIS-DEMO-SAMPLE-ONLY-NOT-A-REAL-CHAIN-V1"
```

**First record, `seq = 1`.** Its canonical form is 1421 bytes and begins:

```
{"action_summary":"Sample record 1 — invented content for demonstration only","action_type":"EXTERNAL_CORRESPONDENCE","actor_id":"demo-actor-01","ac…
```

Note the literal `—` and the absence of any whitespace.

```
content_hash = 351ba1efb2443e87a1b2531b2564c100bd09a439a77aa30a7186bcbf72e5f017

seal_hash    = SHA-256( utf8( "GENESIS-DEMO-SAMPLE-ONLY-NOT-A-REAL-CHAIN-V1"
                            + "351ba1efb2443e87a1b2531b2564c100bd09a439a77aa30a7186bcbf72e5f017" ) )
             = 0e6d6b059f61e6ccbf27d14109c4fb01bcc8ff176f442d64c59559c9cc34f54d
```

**Second record, `seq = 2`.**

```
content_hash = b4dd751b7204a9bb343e7e14d1b313101234ce81838d7c75bd493b4c15b961d0

seal_hash    = SHA-256( utf8( "0e6d6b059f61e6ccbf27d14109c4fb01bcc8ff176f442d64c59559c9cc34f54d"
                            + "b4dd751b7204a9bb343e7e14d1b313101234ce81838d7c75bd493b4c15b961d0" ) )
             = a52ce25526202f60df2b75844ab274d9cc01bd1c7a894688b3bacf93eea1e808
```

**The signature.** The highest checkpoint is `id = 3`, `covers_through_seq = 25`:

```
digest    = 23a5fb39008f22bf6f428314e9c3998ecf2424323355b193adf67ba7ae8bc5d4
pubkey    = RWRDVeaUWCPkvaNGJhQ+BXvmwjXfTRjzg3/Qq4BL/uB8v7L5vLojdOJJ
key id    = BDE4235894E65543
```

Walking the sample to record `seq = 25` must reproduce that digest exactly. The
sample contains 25 records numbered 1–27; the last two (26 and 27) lie beyond the
signature and are the chained-but-unsigned tail described in step 5.

The full chain tip, after all 27 numbered records, is
`cfb1dc328ae2f8f5a2b4ba41e82e3a72a65fee142d4e9f374da212a460671258`. It is **not** what
the signature covers, and comparing it to the digest is the mistake step 4 exists to
prevent.

## 9. Fields carrying personal data

In production bundles these payload fields routinely carry personal or business-
sensitive content and are the reason records are withheld: `actor_name`,
`action_summary`, `assertion_body` (which embeds an authoriser's identity and email
address), and `authorized_by`. `request_ref`, `financial_amount`, `actor_id` and
`agent_name` are treated as sensitive by default. None of these affect verification —
they are hashed like any other field — but an implementer handling real bundles should
know they are there.

The shipped sample contains no email addresses and no real names.
