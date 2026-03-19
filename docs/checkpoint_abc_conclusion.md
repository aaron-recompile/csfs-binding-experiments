# Checkpoint A/B/C Conclusion (One-page Memo)

## Research question

Can Script execution (especially CAT + CSFS style constructions) exhibit adaptor-like
`reveal -> extract` behavior, and if yes, what kind of binding is it?

## Method snapshot

- **Checkpoint A (success path):** build one concrete structured construction and verify
  `reveal s -> extract r -> check r*G == R`.
- **Checkpoint B (mutation sensitivity):** mutate `s`, `R`, and message construction.
- **Checkpoint C (boundary mapping):** test message-source dependence, layout dependence,
  and alternative satisfying assignments.

---

## A. What was demonstrated

- Baseline path passes:
  - CSFS-like explicit-message signature verification succeeds.
  - Extraction relation succeeds (`R_recovered == R`).
- Interpretation:
  - The construction exhibits adaptor-like reveal/extract behavior on the success path.

## B. Why this is not accidental

- Mutation results:
  - mutate `s` -> failure
  - mutate `R` -> failure
  - mutate message construction (CAT order) -> failure
- Interpretation:
  - Binding is structure-sensitive.
  - The observed effect depends on execution constraints, not arbitrary data coincidence.

## C. Boundary conditions (critical)

- Message-source boundary:
  - old signature fails on new message; new signature passes on new message.
- Layout boundary:
  - expected stack/layout works; swapped layout fails.
- Alternative-assignment boundary:
  - multiple satisfying tuples may exist if commitment target is not uniquely fixed.

Interpretation:

- Binding is conditional and execution-dependent.
- Guarantee strength depends on:
  1) message source discipline,
  2) layout discipline,
  3) unique commitment structure.

---

## Consolidated conclusion

Bitcoin Script can approximate adaptor-signature-like reveal/extract behavior via
execution structure, but the resulting binding is execution-constructed and conditional,
not cryptographically intrinsic in the same sense as a full adaptor-signature protocol.

## What this does NOT claim

- Not full adaptor-signature equivalence.
- Not full mempool/consensus-level interpreter proof in this stage.
- Not a complete economic/security quantification for multi-solution cases.

## Suggested citation sentence

"Our A/B/C staged tests show that adaptor-like reveal/extract behavior can be constructed
in Script, while binding strength remains conditional on message-source control, stack/layout
semantics, and unique commitment design."
