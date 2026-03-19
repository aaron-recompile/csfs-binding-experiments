# CSFS+CAT Checkpoints (A/B/C)

Reproducible checkpoint bundle for a bounded research question:

Can Script execution exhibit adaptor-like `reveal -> extract` behavior, and where are the boundaries?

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

## Layout

- `code/` - runnable checkpoint scripts
- `docs/` - one-page conclusion and conceptual diagram
- `outputs/` - generated artifacts (currently includes Checkpoint B matrix)

## Environment

- Python 3.10+ (tested with conda env `bitcoin_course`)
- `secp256k1` Python package available

## Run (manual debug-first)

```bash
cd /Volumes/MAC_Programs/code102/inquisition-experiments
source /Users/aaronzhang/anaconda3/bin/activate bitcoin_course

PYTHONPATH=. python publish/csfs-ctv-devling-checkpoints-v1/code/checkpoint_a_min_success.py
PYTHONPATH=. python publish/csfs-ctv-devling-checkpoints-v1/code/checkpoint_b_mutations.py
PYTHONPATH=. python publish/csfs-ctv-devling-checkpoints-v1/code/checkpoint_c_boundaries.py
```

Optional artifact write:

```bash
PYTHONPATH=. python publish/csfs-ctv-devling-checkpoints-v1/code/checkpoint_a_min_success.py --write-outputs
PYTHONPATH=. python publish/csfs-ctv-devling-checkpoints-v1/code/checkpoint_b_mutations.py --write-outputs
PYTHONPATH=. python publish/csfs-ctv-devling-checkpoints-v1/code/checkpoint_c_boundaries.py --write-outputs
```

## Suggested citation sentence

"Our A/B/C staged tests show that adaptor-like reveal/extract behavior can be constructed
in Script, while binding strength remains conditional on message-source control, stack/layout
semantics, and unique commitment design."
