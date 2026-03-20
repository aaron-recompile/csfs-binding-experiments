# Checkpoint A/B/C - Observations

## Research question

These experiments explore whether CSFS-based script constructions can exhibit
adaptor-like `reveal -> extract` behavior, and under what conditions that behavior holds.

---

## A. Success path

- A structured construction is built where:
  - signature verification succeeds under an explicit message
  - extraction relation holds (`r = s - e`, `r*G == R`)

Observation:

- The construction exhibits adaptor-like reveal/extract behavior on the success path.

---

## B. Mutation sensitivity

- Mutating key components leads to failure:
  - mutate `s` -> failure
  - mutate `R` -> failure
  - mutate message construction -> failure

Observation:

- The behavior is structure-sensitive.
- Validity depends on consistent message construction and data relationships.

---

## C. Boundary conditions

- Message-source:
  - signatures are tied to the message used in verification
- Layout (modeled):
  - expected stack/layout succeeds
  - reordered layout fails under the modeled expectation
- Alternative assignments:
  - multiple satisfying tuples may exist without a uniquely fixed commitment target

Observation:

- Validity depends on:
  1) message-source control
  2) layout discipline (modeled)
  3) unique commitment structure

---

## Conclusion

Adaptor-like reveal/extract behavior can be constructed in CSFS-based script designs.

However, the resulting binding is conditional on execution structure
(message construction, layout discipline, and commitment design),
rather than being cryptographically intrinsic.

---

## Scope notes

- This is an execution-level harness, not a full script interpreter.
- Layout dependence is modeled, not enforced by a VM.
- This does not claim full adaptor-signature equivalence.
- The adaptor-style scalar relation and Schnorr signature are modeled in separate paths in this version.
