# Formal Analysis of the iMessage PQ3 Protocol

This repository contains the formal models for the Tamarin prover, associated proofs, and a pseudocode specification of iMessage PQ3, a state-of-the-art messaging protocol providing strong security guarantees even against adversaries with quantum-computing capabilities.

This work is part of a scientific paper available as a pre-print here: https://eprint.iacr.org/2024/1395

The paper has been accepted for publication at USENIX Security 2025.

## Proving the model

Install [Tamarin and Maude](https://tamarin-prover.com/manual/master/book/002_installation.html).
With `tamarin-prover` on your path, run

```sh
./prove.sh
```

The script checks well-formedness and attempts all 91 lemmas in
[`model.spthy`](model.spthy) in one run. It exits successfully only if the
prover succeeds and the final summary reports `verified` for every lemma,
including the two executability witnesses.

The model uses 15 tactics to prioritise proof goals and 59 reusable helper
lemmas to establish the 32 claims from the paper. The prover checks the
helpers as part of the same run. The `Auto_` and `Expensive_Auto_` prefixes
are retained so the claims can be matched to the paper.

To select another prover executable, set `TAMARIN`. The script forwards
additional arguments to the selected prover. For
[`tamarin-rs`](https://github.com/kmilner/tamarin-rs), build from the latest
`main` branch. To run with 16 workers, use

```sh
TAMARIN=tamarin-rs ./prove.sh --processors=16
```

The script uses `--derivcheck-timeout=-1` to run message-derivation checks
without a time limit. Setting it to `0` skips those checks.

## Contents

- [`model.spthy`](model.spthy) contains the PQ3 model, tactics and lemmas.
- [`case-study/`](case-study/) contains the examples from the proof methodology.
- [`spec/`](spec/) contains the pseudocode specification of PQ3.
