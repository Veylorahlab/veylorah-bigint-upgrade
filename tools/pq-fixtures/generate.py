#!/usr/bin/env python3
# Copyright (c) 2026, The Veylorah Project
"""Generate a funded post-quantum (experimental, testnet only) payment scenario.

Uses the VEY Lab 06 R5 prover as it is: its Python model builds two synthetic notes and the
witness, and its pinned Rust binary proves. Nothing here touches a wallet or a real key.

The scenario is what a test network needs to accept a payment from an empty pool:

  1. two public deposits (opening, amount) whose leaves are the two input notes, so the
     note tree the chain builds from the deposits has exactly the root the proof uses;
  2. a payment frame spending both notes;
  3. a second, independently valid frame spending the same two notes into different
     outputs, which the chain must refuse as a double spend;
  4. with --duplicate-output, a third valid frame that spends two other notes into the
     same two output commitments as the first, which the chain must refuse because the
     commitments already exist. Its root belongs to a separate synthetic tree, so it is
     usable on regtest only, where a test can declare that root an anchor.

Usage:
    generate.py LAB_DIR OUT_DIR [--name chain] [--network SYNTH001]
                [--amounts 61 47 85 16] [--fee 7] [--duplicate-output]

--network is the eight-character network tag of the frame: SYNTH001 for regtest (the lab's
own tag), VEYTEST1 for the test network. A frame is only valid on the network it names.

LAB_DIR is an unpacked VEY-Lab-06-R5 with target/release/vey06 built
(cargo build --release --locked) and the lab's requirements.txt installed.
Run it with the Python interpreter that has those requirements.
"""
import argparse
import json
import os
import sys
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("lab", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--name", default="chain")
    ap.add_argument("--amounts", type=int, nargs=4, default=[61, 47, 85, 16],
                    metavar=("IN1", "IN2", "PAY", "CHANGE"))
    ap.add_argument("--fee", type=int, default=7)
    ap.add_argument("--network", default="SYNTH001")
    ap.add_argument("--duplicate-output", action="store_true")
    a = ap.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    targets = [out / f"{a.name}.a8", out / f"{a.name}-respend.a8", out / f"{a.name}.json"]
    if a.duplicate_output:
        targets.append(out / f"{a.name}-dupout.a8")
    if any(p.exists() for p in targets):
        ap.error("refusing to overwrite an existing scenario; choose another --name")

    # The lab modules use paths relative to the lab directory.
    os.chdir(a.lab)
    sys.path.insert(0, str(a.lab.resolve()))
    import model
    import wire

    tag = a.network.encode("ascii")
    if len(tag) != 8:
        ap.error("the network tag must be exactly eight ASCII characters")
    model.MAGIC = b"VEY06/A8" + tag

    vals = tuple(a.amounts)
    if not (vals[0] > 0 and vals[1] > 0):
        ap.error("both inputs must be funded: each one is a deposit in this scenario")
    header, witness, _, tree = model.create(vals, a.fee)
    # Witness layout: 32 public words, 4 amounts, then 13-word hash blocks. For input s the
    # block at s*37+3 hashes (opening, limbs(amount)) into the leaf.
    blocks = witness[36:]
    deposits = []
    for s in range(2):
        block = blocks[(s * 37 + 3) * 13:(s * 37 + 4) * 13]
        opening = tuple(block[:4])
        leaf = model.H(opening, model.words(vals[s]), 4)
        model.need(tree.nodes[0, s] == leaf)
        deposits.append({"opening": model.raw(opening).hex(), "amount": vals[s], "leaf": model.raw(leaf).hex()})

    _, proof = wire.prove_once(witness)
    first = wire.encode(header, proof)
    wire.verify(first)

    # Same inputs, fresh outputs and packets (the lab's replay experiment).
    h2, w2, _, _ = model.create(vals, a.fee)
    h2 = model.MAGIC + h2[16:40] + header[40:136] + h2[136:]
    w2 = model.public(h2) + witness[32:36 + 74 * 13] + w2[36 + 74 * 13:]
    model.need(header[72:136] == h2[72:136] and header[136:200] != h2[136:200])
    _, proof2 = wire.prove_once(w2)
    second = wire.encode(h2, proof2)
    wire.verify(second)

    third = None
    if a.duplicate_output:
        # Other inputs, the first frame's outputs and packets.
        h3, w3, _, _ = model.create(vals, a.fee)
        h3 = h3[:136] + header[136:]
        w3 = model.public(h3) + w3[32:36 + 74 * 13] + witness[36 + 74 * 13:]
        model.need(header[72:136] != h3[72:136] and header[136:200] == h3[136:200])
        _, proof3 = wire.prove_once(w3)
        third = wire.encode(h3, proof3)
        wire.verify(third)
        targets[3].write_bytes(third)

    targets[0].write_bytes(first)
    targets[1].write_bytes(second)
    targets[2].write_text(json.dumps({
        "profile": 8,
        "network": header[8:16].decode(),
        "deposits": deposits,
        "root_after_deposits": header[40:72].hex(),
        "tags": [header[72:104].hex(), header[104:136].hex()],
        "outputs": [header[136:168].hex(), header[168:200].hex()],
        "respend_outputs": [h2[136:168].hex(), h2[168:200].hex()],
        "fee": a.fee,
        "pool_balance_after_deposits": vals[0] + vals[1],
        "pool_balance_after_payment": vals[0] + vals[1] - a.fee,
        "frames": [p.name for p in targets if p.suffix == ".a8"],
    }, indent=2) + "\n")
    print("wrote", *[p.name for p in targets])


if __name__ == "__main__":
    main()
