# PQ payment test frames

Public test vectors for the post-quantum (experimental, testnet only) payment verifier.
They contain synthetic notes only: no real key, address or value.

| File | Origin | Network tag |
|---|---|---|
| `pilot.a8`, `two.a8`, `padded.a8`, `capacity.a8` | VEY Lab 06 R5 `evidence/`, unchanged | `SYNTH001` (regtest) |
| `standalone.a9` | VEY Lab 06 R5 `evidence/`, unchanged; experimental profile | `SYNTH001` |
| `chain.a8`, `chain-respend.a8`, `chain-dupout.a8`, `chain.json` | `tools/pq-fixtures/generate.py --duplicate-output` | `SYNTH001` |
| `testnet.a8`, `testnet-respend.a8`, `testnet.json` | `tools/pq-fixtures/generate.py --name testnet --network VEYTEST1` | `VEYTEST1` (test network) |

The `.json` files list the deposits that fund a generated payment and the values a chain
should end up with. `SHA256SUMS` covers every frame; the five lab frames have the same
digests as in the lab's own `SHA256SUMS`.

Proofs are randomised, so regenerating a scenario gives different bytes. The tests refer to
the values in the `.json` files, which must be updated together with the frames.
