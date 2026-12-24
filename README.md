# MURAQIB evidence-chain verifier

This tool answers one question: **has this record been altered since it was signed?**
You give it a bundle file exported from a MURAQIB governance system. It recomputes
every fingerprint and every link in that file from scratch, checks the cryptographic
signature that was placed over the record, and tells you in plain language whether
the entries are all present, in their original order, and unchanged. It reads a
single file. It does not connect to the internet, does not contact any OQIRON
system, and does not need anything installed. You can read the whole program — it is
one file, and the arithmetic behind the signature check is written out in it rather
than hidden in a library.

## Running it

You need Python 3.8 or later. Nothing else. No `pip install`, no network.

```
python3 muraqib_verify.py sample-bundle.json
```

```
python3 muraqib_verify.py sample-bundle.json --pubkey <PUBLIC KEY FROM AN INDEPENDENT SOURCE>
```

The second form is the one that matters — see **Where to get the public key** below.

Other options: `--verbose` adds the cryptographic detail, `--json` prints a
machine-readable result, `--version` prints the tool version.

## Result and exit codes

| result | exit | meaning |
|---|---|---|
| `VERIFIED` | 0 | Cryptographically verified, with no unresolved question this tool can see. |
| `INVALID` | 1 | A cryptographic check failed. The chain does not reconstruct, or a signature does not verify. Do not rely on the record. |
| `INCONCLUSIVE` | 2 | Every check that ran, passed — but the file contradicts itself, so the tool declines to call it verified. Resolve the discrepancy with the sender. |
| `MALFORMED` | 3 | The file could not be read as a bundle, or the tool refused to run. |

`--json` output carries the result as `"result"`. The older `"status"` field keeps its 1.0.0
values and now means specifically *the cryptographic outcome*, so a consumer reading that field
is unaffected.

> **THE EXIT CODES CHANGED IN 1.1.0. A consumer scripted against 1.0.0 must be updated.**
> In 1.0.0: `0` pass, `2` altered, `3` signature failed, `4` malformed. In 1.1.0 the two failure
> codes merge into `1`, malformed moves from `4` to `3`, and `2` is reused for the new
> `INCONCLUSIVE` state. **Code `2` therefore means something different in the two versions**, and
> so does `3`. A script that branches on the specific number will misread both. A script that
> treats any non-zero exit as "do not rely on this" is correct under both versions.

## Checking your copy of this tool

The published `muraqib_verify.py` has SHA-256:

```
22295dc53c3dd58b67cda21aca569e438591342fd5018177875fb7fd4e6c7761
```

```
shasum -a 256 muraqib_verify.py
```

If your copy differs, you are not running the published tool. This is a weak check on
its own — anyone who could substitute the file could also edit this line — so treat it
as a guard against accidental corruption, not against a determined adversary. The
stronger protection is that the file is short enough to read.

## How to read the verdict

The first three lines are the answer. Everything below them is supporting detail.

**`THE RECORD IS INTACT` means:** every entry in the file is present, in its original
order, and none has been added, removed, edited or re-ordered since the signature was
applied. If anyone had changed so much as one character of one entry, the chain of
fingerprints would not have reproduced and this tool would have said so, naming the
entry.

**It does not mean the record is complete, and it does not mean the record is true.**
Specifically:

- It does not mean every entry was disclosed to you. Entries can be included with
  their contents withheld. The tool reports how many, prominently. Read that number.
- It does not mean the whole record is signed. Entries written since the last
  signature are covered by the chain but not by a signature. The tool reports how
  many, prominently. Read that number too.
- It does not mean the contents are accurate. A signature proves nothing was changed
  after the fact. It says nothing about whether what was written down was correct in
  the first place.

If the verdict is not `INTACT`, the tool prints a `WHY THIS FAILED` section directly
underneath naming the entry, what was expected and what was found. A failure is never
reported without a reason.

## Where to get the public key

By default the tool checks the signature using a public key **carried inside the
bundle**. That is convenient and it is weak: it proves whoever built the file also
held the matching private key, but it does not prove **who** that was. Someone who
fabricated a bundle from scratch would sign it with their own key, include their own
public key, and this tool would report `INTACT`.

To close that gap, obtain the public key from a channel that has nothing to do with
the file you were given, and pass it with `--pubkey`. The tool then states in its
output that the key came from you rather than from the bundle.

For MURAQIB production records, the OQIRON anchor key is published at:

**https://oqiron.ai/verify**

That page is served from a domain OQIRON controls and is deliberately separate from
any bundle. It states the key, its identifier, the algorithm, the date of publication,
and how the private half is held.

    Public key : RWSiofWEp7c6W3rnHzNw6KdRPsp1GYIlXavSaRhTfaj7IDlXrnLflnE5
    Key id     : 5B3AB7A784F5A1A2

Do not take the values above on trust either — this README travels with the tool.
Confirm them at the published page before relying on a result. The same channel is
where you should confirm the date and coverage of the latest signature, which this
tool cannot establish from the bundle alone (see Known Limits, 3).

Whatever the channel, check the key fingerprint the tool prints (`its key id`) against
the fingerprint from that channel. If they differ, the tool says so explicitly.

## What a pass actually proves

A chain of fingerprints proves **consistency with a commitment**, not authenticity. If the holder
of the signing key rewrote history and re-signed it, every check in this tool still passes. So the
strength of the result depends entirely on where the public key came from:

- **Key supplied with `--pubkey`, obtained independently.** The entries covered by the signature
  have not been altered since that signature was made under the key *you* obtained. This is the
  result worth relying on.
- **Key taken from the bundle** (the default when you omit `--pubkey`). The file is
  self-consistent and whoever assembled it held the matching private key. That is all. It does not
  establish who that was.

The tool does not describe records as authentic or trustworthy, because it does not
establish either. It reports consistency with a commitment, and names the key that
commitment was made under.

## Known limits

These are the ways this tool can be satisfied while you are still misled. They are
not hypothetical and they are not hedged.

**1. Concealment by withholding.** Every entry appears in a bundle, but the party who
built it may mark any entry `COMMITTED` and omit its contents. This tool cannot tell
a record withheld for legitimate privacy reasons from one withheld because it is
unfavourable, and cannot tell you that the selection was made to flatter the author.
A bundle in which every awkward entry is withheld and every harmless one disclosed
will report `INTACT`.

What this **does not** permit is falsification. The fingerprint of a withheld entry
stays in the bundle and remains binding: the author cannot later produce different
contents that match it. If the true contents surface from any other source, they will
either match that fingerprint or expose the substitution.

**Treat a `COMMITTED` entry as UNEXAMINED, not as verified.** Decide for yourself
which entries must be disclosed in full, and ask for them.

**2. A removed signature.** Signatures are applied periodically over the record so
far. Removing the most recent signature turns every entry written after the previous
one into an unsigned tail — still linked, but no longer protected by any signature,
and therefore rewritable as a block by anyone who re-links them. The tool reports the
size of that tail always, and prints an explicit warning when it exceeds 10% of the
record. **Confirm the date of the most recent signature from an independent source.**
If the record claims a large unsigned tail, ask why.

**3. A stale record presented as current.** A chain of fingerprints proves the record
has not been altered *relative to a signature*. It cannot prove that the signature is the
most recent one issued. Remove the newest signature **and** the entries it covers, and what
is left is a file in which every remaining entry and every remaining signature is authentic.
It verifies clean, because nothing in it has been forged or edited — it is simply an older
record presented as the current one. This permits a true-but-stale account to stand in for a
complete one.

The tool no longer claims more than it can prove: its verdict states the date and coverage
of the most recent signature *in the file* and says plainly that it cannot see past it. It
also cross-checks the summary the bundle writes about itself against the bundle's contents
and reports any disagreement — a bundle truncated carelessly contradicts itself, and that is
worth knowing. Neither is proof of anything, and a carefully truncated bundle will show no
discrepancy at all. A file that does contradict itself returns `INCONCLUSIVE` rather than
passing. **Confirm the date and coverage of the latest signature through the same independent
channel you use to obtain the public key.**

See [`ADVISORY-2026-001.md`](ADVISORY-2026-001.md) for the disclosure covering this defect in
version 1.0.0.

**4. Unchanged is not true.** This tool proves the record has not been altered since
signing. It cannot prove that what was recorded reflects what actually happened. A
system that faithfully records an inaccurate decision produces a perfectly verifiable
record of an inaccurate decision.

**5. Sequence gaps are normal.** Entry numbers are issued before an entry is
confirmed; abandoned entries leave their number unused. The record is linked by
fingerprint, not by number, so gaps break nothing. The tool reports them as expected
rather than as faults.

## What the tool checks

- Recomputes the fingerprint of every disclosed entry from its contents and compares
  it to the fingerprint stated in the bundle.
- Walks the whole record from the published starting value, recomputing each link,
  and advancing on its own computed value rather than the one written in the file.
- Verifies every signature in the bundle, reporting each individually.
- Compares the record as it stood at the point the signature covers against the
  signed value.
- Reports how many entries lie beyond the last signature, and how many were withheld.
- States the date and coverage of the most recent signature in the file, and states that it
  cannot determine whether the record continues past it.
- Cross-checks the bundle's own summary against the bundle's contents and reports any
  disagreement. The summary is not signed and is never trusted as evidence; it is compared
  only so that a file which contradicts itself says so.
- Refuses to run at all if its own signature arithmetic fails a built-in self-test.

## Sample

`sample-bundle.json` is included so you can exercise the tool before pointing it at
anything real. **It is entirely synthetic** — invented names, invented identifiers,
invented content, its own demonstration genesis value, and a throwaway signing key
generated for it alone. It contains no real governance evidence and no OQIRON
production key. It is marked `"sample": true` and its chain identifier contains
`demo`. Do not cite it as evidence of anything.

## Format

`SPEC.md` documents the bundle format and the exact hashing rules, with a worked
example. It is complete enough to write an independent verifier against without
reading this one — which is the point. If your implementation and this one ever
disagree about a bundle, that disagreement is a finding worth raising.

## Licence

MIT — see `LICENSE`.

## Contact

Verification queries: **certification@oqiron.ai**

Defects in this tool, including any case where it reports a pass it should not:
open an issue on this repository, or write to **support@oqiron.ai**. A verifier
that accepts a bundle it should reject is the most serious class of defect here,
and reports of it are welcome from anyone.
