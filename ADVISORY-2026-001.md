# ADVISORY-2026-001 — the verifier reported a truncated record as intact

**Issued:** 2026-08-09
**Affects:** `muraqib_verify.py` version 1.0.0
**Fixed in:** version 1.1.0
**Severity:** the tool could confirm a record that was true but incomplete. No cryptographic
check was ever wrong.

---

## What the defect was

The verifier answers one question: has this record been altered since it was signed? Version
1.0.0 answered that question correctly — and then said something broader than it had shown.

A MURAQIB record is a chain of entries, with signatures applied periodically over the record so
far. Each signature covers everything up to a point. If you take a complete record, delete the
most recent signature, and delete every entry that signature covered, what remains is a shorter
record in which **every remaining entry and every remaining signature is authentic**. Nothing has
been forged. Nothing has been edited. Entries have simply been left out, and the file now ends at
an older, validly signed point.

Version 1.0.0 verified such a file and printed:

> THE RECORD IS INTACT. All N entries are present in their original order. Nothing has been
> added, removed, altered or re-ordered since it was signed.

Every clause of that was wrong about the file in front of it, except the ones about the entries
that remained. Entries **had** been removed. The tool could not tell, because a chain of
fingerprints proves consistency *relative to a signature* — it cannot establish that the
signature is the most recent one issued.

The report also stated `Entries NOT yet countersigned: 0`, which reads as maximal completeness,
when in fact it meant only that the file ended exactly where its last signature ended.

A second, smaller point: 1.0.0 described verified entries as *genuine*. The arithmetic does not
establish that. It establishes that the entries are consistent with a signature made under a
particular key. If the holder of that key rewrote history and re-signed it, every check still
passes. Version 1.1.0 no longer uses the word.

## What was NOT affected

- **No cryptographic check was wrong.** Every hash, every chain link and every signature check in
  1.0.0 was correct, and all of them are unchanged in 1.1.0. This advisory concerns what the tool
  *said*, not what it *computed*.
- **No complete bundle was ever misreported.** If you verified a full record, 1.0.0's answer was
  correct and remains correct under 1.1.0.
- **A forged or edited record was always caught.** Altering an entry, inserting one, deleting one
  from the middle, re-chaining the whole record, tampering with a signature, or changing the
  starting value were all detected by 1.0.0 and are all still detected by 1.1.0. The defect
  applies only to *removal from the end, together with the signature covering it*.

## What an affected user would have been told, and what was true

| 1.0.0 said | What was actually true |
|---|---|
| THE RECORD IS INTACT | The entries **present in the file** were intact |
| All N entries are present | N entries were present. The tool had no way to know how many there should have been |
| Nothing has been added, removed, altered or re-ordered | Nothing had been *altered*. Entries may have been *removed from the end* |
| Entries NOT yet countersigned: 0 | The file ended exactly at its last signature — which is also what deliberate truncation looks like |

## What version 1.1.0 does instead

- The verdict states the date and coverage of the most recent signature **in the file**, and says
  plainly that the tool cannot see past it.
- It cross-checks the summary the bundle writes about itself against the bundle's actual contents.
  A carelessly truncated file contradicts itself, and that contradiction is now reported.
- A self-contradicting file returns the new result **INCONCLUSIVE** (exit code 2) rather than
  passing. See the README for the full result and exit-code contract, **which changed in 1.1.0**.
- The claim is narrowed to what the cryptography establishes, and differs according to whether you
  supplied the public key independently or let the tool take it from the bundle.

**1.1.0 does not detect truncation.** A carefully truncated bundle, with its summary adjusted to
match, shows no contradiction and returns VERIFIED. This is not a limitation that can be fixed
inside the tool: the file simply does not contain the information. The remedy is external, and
it is the same one already required for the public key — confirm the date and coverage of the
latest signature through an independent channel.

## What you should do now

1. **Upgrade to 1.1.0** and check the SHA-256 published in the README against your copy.
2. **Re-verify any bundle you relied on**, particularly one used to support a conclusion about
   completeness — that a set of decisions is the *whole* set for a period, that nothing is
   missing, or that a record is current.
3. **Look at two lines in the new report:**
   - `Most recent signature in this file` — its date and the entry it covers.
   - `Bundle's own summary` — whether it agrees with the contents.
4. **Ask the issuer**, through a channel independent of the bundle, for the date and coverage of
   the latest signature they have issued. If it is more recent than the one in your file, your
   file is not the complete record.

**How to tell whether a past result was affected.** A 1.0.0 result was affected only if the bundle
was truncated at a signature boundary. You cannot determine this from the 1.0.0 output, and you
cannot determine it from the file alone under 1.1.0 either. You determine it by comparing the
signature coverage in your file against what the issuer says they have signed. If they match, your
result was not affected.

## How it was found

By adversarial review of the section of the MURAQIB whitepaper that describes this tool. The
review asked what an attacker who controlled the export could do without forging anything. The
answer was: stop early at a real signature. That case was then constructed against real data — 114
entries and one checkpoint removed from a 435-entry record, nothing forged — and 1.0.0 reported it
as intact. The fix was written against that reproduction.

## Distribution status

Version 1.0.0 was published publicly at `github.com/oqiron/muraqib-verify` on **5 August 2026**.
The freshness correction described here was published on **9 August 2026**. Both commits belong to
the earlier repository; its history restarted at commit `2f9532ad`, tag `v1.1.0`, which holds the
corrected version 1.1.0. The window during which the defect was present in a public release was
therefore four days.

OQIRON is aware of no external party who obtained or ran version 1.0.0 during that window, and no
MURAQIB evidence bundle was distributed to any external party in that period. **That is a
statement about what OQIRON knows, not a claim that nobody used it** — the repository was public
and unauthenticated, and downloads are not tracked. Anyone who did obtain 1.0.0 should read the
section above on determining whether a past result was affected.

This advisory is published rather than circulated because there is no list of recipients to
circulate it to.

## Contact

Verification queries: **certification@oqiron.ai**

Defects in this tool — including any case where it reports a pass it should not — may be raised as
an issue on this repository or sent to **support@oqiron.ai**. A verifier that accepts a bundle it
should reject is the most serious class of defect here, and reports are welcome from anyone.
