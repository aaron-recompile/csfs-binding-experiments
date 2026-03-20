# CSFS Binding Experiments

Minimal A/B/C checkpoints for execution-level binding behavior in CSFS-based script constructions.

## Research question

This repository contains minimal experiments exploring whether CSFS-based script constructions can exhibit adaptor-like reveal -> extract behavior, and under what conditions that behavior holds.

## Structure

This bundle contains three staged checkpoints:

- **A** minimal success path
- **B** mutation sensitivity
- **C** boundary mapping

## What this demonstrates

- A concrete execution-structured construction can exhibit adaptor-like reveal/extract behavior.
- Mutations (`s`, `R`, message construction) fail in expected ways.
- Boundary conditions are explicit: message source, layout order, and unique commitment structure matter.

## What this does NOT claim

- Not full adaptor-signature equivalence.
- Not full mempool/consensus-level interpreter proof.
- Not complete economic/security quantification.
- Layout sensitivity in Checkpoint C is modeled as an execution-structure expectation, not as full script-interpreter enforcement.

## Layout

- `code/` - runnable checkpoint scripts
- `docs/` - one-page conclusion and conceptual diagram
- `outputs/` - generated artifacts

## Reproducibility notes

- Python 3.10+ recommended.
- Install dependencies from `requirements.txt`.
- Requires a Python secp256k1 binding pinned in this repo (`secp256k1==0.14.0`).
- Scripts use deterministic seeds so repeated runs should produce the same values.
- CAT appears here mainly as a message-construction lens; the primary test focus is CSFS-based binding behavior.

## Setup

```bash
git clone https://github.com/aaron-recompile/csfs-binding-experiments.git
cd csfs-binding-experiments

python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
PYTHONPATH=. python code/checkpoint_a_min_success.py
PYTHONPATH=. python code/checkpoint_b_mutations.py
PYTHONPATH=. python code/checkpoint_c_boundaries.py
```

Optional artifact write:

```bash
PYTHONPATH=. python code/checkpoint_a_min_success.py --write-outputs
PYTHONPATH=. python code/checkpoint_b_mutations.py --write-outputs
PYTHONPATH=. python code/checkpoint_c_boundaries.py --write-outputs
```

## Current takeaway

These experiments suggest that adaptor-like reveal/extract behavior can be constructed in CSFS-based script designs, but the resulting binding is conditional on message-source control, stack/layout semantics, and unique commitment structure.

## Modeling caveats

- Boundary 1 in Checkpoint C is a real cryptographic verify check.
- Boundary 2 in Checkpoint C is a modeled structural/layout expectation.
- Boundary 3 in Checkpoint C is a constructed existence result.

## Known modeling gap

In this harness, the adaptor-style scalar relation (`s = r + e`) and the CSFS Schnorr signature are computed in separate paths.
This demonstrates execution-structure behavior, not full cryptographic entanglement between revealed scalar and signature internals.

A stronger demonstration would require tying the revealed value to the signature's internal scalar flow.
