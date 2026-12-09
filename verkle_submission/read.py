#!/usr/bin/env python3

import argparse
import bisect
import copy
import csv
import hashlib
import json
import random
import socket
import time

from collections import Counter
from pathlib import Path
from importlib.metadata import version

import verkle_core as vk

clock = time.perf_counter_ns


# ============================================================
# RANDOM KEY SAMPLING
# ============================================================

def sample_key(keys, query_type, rng, selected):

    while True:

        if query_type == "membership":

            key = keys[rng.randrange(len(keys))]

        else:

            key = rng.randint(1, vk.KEY_MAX)

            rank = bisect.bisect_left(keys, key)

            if rank < len(keys) and keys[rank] == key:
                continue

        if key in selected:
            continue

        selected.add(key)

        return key


# ============================================================
# MEMBERSHIP PROOF
# ============================================================

def build_membership(source, index, ctx):

    # Original stored commitments and coefficients.
    # No interpolation or commitment reconstruction.

    return vk.build_path(
        source["layout"],
        source["states"],
        source["levels"],
        index,
        ctx
    )


def verify_membership(proof, query, root, ctx):

    assert proof["type"] == "member"
    assert proof["key"] == query

    return vk.verify_path(proof, root, ctx)


# ============================================================
# ORDERING PROOF
# ============================================================

def build_ordering(source, query, rank, ctx):
    occupied = source["occupied"]
    index = occupied[rank][0]
    assert occupied[rank][1]["key"] == query
    pred = occupied[rank - 1][0] if rank else None
    left = pred + 1 if pred is not None else 0
    return {
        "kind": "read_predecessor_ordering", "query_key": query, "query_index": index,
        "predecessor_proof": build_membership(source, pred, ctx) if pred is not None else None,
        "empty_slots": [vk.build_path(source["layout"], source["states"], source["levels"], i, ctx, empty=True)
                        for i in range(left, index)]
    }


def verify_ordering(proof, member, query, root, ctx):
    assert proof["kind"] == "read_predecessor_ordering"
    assert proof["query_key"] == query and proof["query_index"] == member["index"]
    return vk.verify_predecessor(member, proof["predecessor_proof"], proof["empty_slots"], query, member["index"], root, ctx)


# ============================================================
# TIMING HELPERS
# ============================================================

def measure(function, *args):

    start = clock()

    result = function(*args)

    elapsed = clock() - start

    return result, elapsed


# ============================================================
# PROOF SIZE HELPERS
# ============================================================

def g1_bytes(paths):

    return sum(

        len(bytes.fromhex(step["commitment"]))
        + len(bytes.fromhex(step["witness"]))

        for path in paths
        if path is not None

        for step in path["steps"]
    )


# ============================================================
# CSV METRICS
# ============================================================

PROOF_TYPES = [
    "membership",
    "ordering",
    "nonmembership"
]

TIMING_FIELDS = [
    "key_sampling_ns",
    "binary_search_ns",
    "membership_compute_ns",
    "membership_verify_ns",
    "ordering_compute_ns",
    "ordering_verify_ns",
    "nonmembership_compute_ns",
    "nonmembership_verify_ns"
]


def record_proof(
    row,
    prefix,
    proof,
    paths,
    checks,
    compute_ns,
    verify_ns
):

    paths = [p for p in paths if p is not None]

    expected_checks = sum(
        len(p["steps"]) for p in paths
    )

    assert checks == expected_checks

    row[f"{prefix}_compute_ns"] = compute_ns

    row[f"{prefix}_verify_ns"] = verify_ns

    row[f"{prefix}_proof_bytes"] = (
        vk.benchmark_json_bytes(proof)
    )

    row[f"{prefix}_g1_bytes"] = g1_bytes(paths)

    row[f"{prefix}_paths"] = len(paths)

    row[f"{prefix}_kzg_checks"] = checks

    row[f"{prefix}_pairing_evaluations"] = 2 * checks

    row[f"{prefix}_verified"] = 1


# ============================================================
# SINGLE READ TRIAL
# ============================================================

def run_read(
    iteration,
    query_type,
    source,
    root,
    ctx,
    rng,
    selected,
    replay_key=None,
    measure_file=False
):

    keys = source["keys"]

    occupied = source["occupied"]

    row = {

        "iteration": iteration,

        "configuration": f"{vk.FANOUT}_{root['depth']}",

        "host": socket.gethostname(),

        "query_type": query_type,

        "query_key": None,

        "present": None,

        "physical_index": None,

        "predecessor_index": None,

        "successor_index": None,

        "nonmembership_case": None,

        "binary_search_comparisons": None
    }

    for field in TIMING_FIELDS:

        row[field] = None

    for prefix in PROOF_TYPES:

        for suffix in [

            "proof_bytes",
            "g1_bytes",
            "paths",
            "kzg_checks",
            "pairing_evaluations",
            "verified"

        ]:

            row[f"{prefix}_{suffix}"] = None

    # --------------------------------------------------------
    # 1. RANDOM KEY SAMPLING
    # --------------------------------------------------------

    if replay_key is None:
        key, row["key_sampling_ns"] = measure(sample_key, keys, query_type, rng, selected)
    else:
        key = replay_key
        assert key not in selected
        selected.add(key)
        row["key_sampling_ns"] = 0  # exact replay, no fresh random sampling

    row["query_key"] = key

    # --------------------------------------------------------
    # 2. BINARY SEARCH
    # --------------------------------------------------------

    start = clock()

    rank, comparisons = vk.binary_search_trace(keys, key)

    present = (
        rank < len(keys)
        and keys[rank] == key
    )

    row["binary_search_ns"] = clock() - start

    row["present"] = int(present)

    row["binary_search_comparisons"] = len(comparisons)

    assert present == (query_type == "membership")

    # ========================================================
    # CASE A: PRESENT KEY
    # ========================================================

    if present:

        index, slot = occupied[rank]

        assert slot["key"] == key

        row["physical_index"] = index

        row["predecessor_index"] = (
            occupied[rank - 1][0]
            if rank > 0 else None
        )

        row["successor_index"] = (
            occupied[rank + 1][0]
            if rank + 1 < len(keys)
            else None
        )

        # Membership proof computation.

        member, compute_ns = measure(
            build_membership,
            source,
            index,
            ctx
        )

        # Membership proof verification.

        checks, verify_ns = measure(
            verify_membership,
            member,
            key,
            root,
            ctx
        )

        record_proof(
            row,
            "membership",
            member,
            [member],
            checks,
            compute_ns,
            verify_ns
        )

        # Ordering proof computation.

        ordering, compute_ns = measure(
            build_ordering,
            source,
            key,
            rank,
            ctx
        )

        # Ordering proof verification.

        checks, verify_ns = measure(
            verify_ordering,
            ordering,
            member,
            key,
            root,
            ctx
        )

        paths = [

            ordering["predecessor_proof"]

        ] + ordering["empty_slots"]

        record_proof(
            row,
            "ordering",
            ordering,
            paths,
            checks,
            compute_ns,
            verify_ns
        )

    # ========================================================
    # CASE B: ABSENT KEY
    # ========================================================

    else:

        row["predecessor_index"] = (
            occupied[rank - 1][0]
            if rank > 0 else None
        )

        row["successor_index"] = (
            occupied[rank][0]
            if rank < len(keys)
            else None
        )

        # Existing case-specific nonmembership algorithm.
        # Includes case identification and path retrieval.

        absence, compute_ns = measure(
            vk.build_nonmembership,
            source,
            key,
            {"rank": rank},
            ctx
        )

        row["nonmembership_case"] = absence["case"]

        assert absence["query_key"] == key

        # Nonmembership proof verification.

        counts, verify_ns = measure(
            vk.verify_nonmembership,
            absence,
            root,
            ctx
        )

        paths = [

            absence["predecessor"],
            absence["successor"]

        ] + absence["empty_slots"]

        record_proof(
            row,
            "nonmembership",
            absence,
            paths,
            counts["pairing_checks"],
            compute_ns,
            verify_ns
        )

        assert counts["paths"] == row["nonmembership_paths"]

    # ========================================================
    # AGGREGATE METRICS
    # ========================================================

    row["total_proof_compute_ns"] = sum(

        row[f"{p}_compute_ns"] or 0

        for p in PROOF_TYPES
    )

    row["total_proof_verify_ns"] = sum(

        row[f"{p}_verify_ns"] or 0

        for p in PROOF_TYPES
    )

    row["total_read_ns"] = sum(

        row[field] or 0

        for field in TIMING_FIELDS
    )

    row["total_proof_bytes"] = sum(

        row[f"{p}_proof_bytes"] or 0

        for p in PROOF_TYPES
    )

    row["total_g1_bytes"] = sum(

        row[f"{p}_g1_bytes"] or 0

        for p in PROOF_TYPES
    )

    row["total_kzg_checks"] = sum(

        row[f"{p}_kzg_checks"] or 0

        for p in PROOF_TYPES
    )

    row["commitments_recomputed"] = 0

    row["polynomials_interpolated"] = 0

    row["all_proofs_verified"] = 1

    # Optional independent JSONL retrieval, never part of proof timing.
    row["file_retrieval_ns"] = 0
    if measure_file and present:
        from itertools import islice
        path = Path(source["source"]) / f"leaf_values_{row['configuration']}.jsonl"
        def retrieve():
            with path.open(encoding="utf-8") as f:
                return json.loads(next(islice(f, rank, rank+1)))
        value, row["file_retrieval_ns"] = measure(retrieve)
        assert value == member["state"]
    row["file_work_measured"] = int(measure_file)
    row["total_without_file_ns"] = row["total_read_ns"]
    row["total_with_file_ns"] = row["total_read_ns"] + row["file_retrieval_ns"] if measure_file else None
    row["total_witness_bytes"] = 48 * row["total_kzg_checks"]

    # Store raw nanoseconds and milliseconds.

    for field, value in list(row.items()):

        if field.endswith("_ns"):

            row[field[:-3] + "_ms"] = (

                None if value is None

                else value / 1_000_000
            )

    return row


# ============================================================
# PREVENT COMMITMENT RECOMPUTATION DURING READ
# ============================================================

def forbidden_operation(*args, **kwargs):

    raise RuntimeError(

        "READ attempted interpolation, commitment "
        "recomputation, or tree modification"
    )


# ============================================================
# MAIN BENCHMARK
# ============================================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--source", type=Path, required=True
    )

    parser.add_argument(
        "--csv", type=Path, required=True
    )

    parser.add_argument(
        "--seed", type=int, required=True
    )

    parser.add_argument(
        "--pilot", action="store_true"
    )

    parser.add_argument("--per-type", type=int, default=500)
    parser.add_argument("--queries-from", type=Path, help="Replay query_key/query_type/iteration from a CSV")
    parser.add_argument("--measure-file", action="store_true", help="Separately time JSONL retrieval for present records")
    parser.add_argument("--snapshot-manifest", type=Path, help="Archived source_sha256 JSON for exact snapshot verification")
    parser.add_argument("--skip-full-audit", action="store_true", help="Only for previously fully audited trusted disk snapshots")
    args = parser.parse_args()
    import sys
    assert sys.flags.optimize == 0, "Do not use -O"

    per_type = 5 if args.pilot else args.per_type
    assert per_type > 0

    assert version("py_arkworks_bls12381") == "0.5.0"

    source_path = args.source.resolve()

    output = args.csv.resolve()

    summary_path = output.with_suffix(".summary.json")

    assert not output.exists()

    assert not summary_path.exists()

    assert not output.is_relative_to(source_path)

    # Load original immutable baseline.
    # Existing loader performs a startup integrity audit.
    # This is NOT included in READ measurements.

    start = clock()

    source = vk.load_source(source_path, full_audit=not args.skip_full_audit)

    startup_ns = clock() - start
    vk.check_snapshot_manifest(source, args.snapshot_manifest)

    original_root = copy.deepcopy(source["root"])

    original_hashes = source["source_hashes"].copy()

    capacity = source["layout"]["capacity"]

    count = len(source["keys"])

    assert count == 4 * capacity // 5

    assert vk.KEY_MAX == 1 << capacity.bit_length()

    if not args.queries_from:
        assert count >= per_type
        assert vk.KEY_MAX - count >= per_type

    ctx = vk.pairing_context(

        source["srs_g1"],
        source["srs_g2"]
    )

    rng = random.Random(args.seed)

    workload = (

        ["membership"] * per_type
        + ["nonmembership"] * per_type
    )

    rng.shuffle(workload)
    replay = None
    if args.queries_from:
        replay = vk.read_query_csv(args.queries_from, "query_key", "iteration")
        assert all(r["configuration"] == f"{vk.FANOUT}_{original_root['depth']}" for r in replay)
        workload = [r["query_type"] for r in replay]
        assert Counter(workload) == {"membership": workload.count("membership"), "nonmembership": workload.count("nonmembership")}
        assert workload.count("membership") == workload.count("nonmembership") > 0
        per_type = workload.count("membership")

    selected = set()

    counts = Counter()

    cases = Counter()

    # Block these functions only during READ trials.
    # Do not change the original INSERT source file.

    prohibited = [

        "interpolate",
        "commit",
        "make_node",
        "update_tree",
        "apply_insert"
    ]

    originals = {

        name: getattr(vk, name)

        for name in prohibited
    }

    output.parent.mkdir(parents=True, exist_ok=True)

    print("Host:", socket.gethostname())
    print("Source:", source_path)
    print("Capacity:", capacity)
    print("Occupied:", count)
    print("Key universe:", vk.KEY_MAX)
    print("Membership trials:", per_type)
    print("Nonmembership trials:", per_type)
    print("Startup audit ms:", startup_ns / 1e6)

    for name in prohibited:

        setattr(vk, name, forbidden_operation)

    try:

        with output.open("x", newline="") as f:

            writer = None

            for iteration, query_type in enumerate(

                workload, 1

            ):

                row = run_read(

                    iteration,
                    query_type,
                    source,
                    original_root,
                    ctx,
                    rng,
                    selected,
                    int(replay[iteration-1]["query_key"]) if replay else None,
                    args.measure_file
                )
                ref = replay[iteration-1] if replay else None
                if ref:
                    row["iteration"] = int(ref["iteration"])
                    vk.check_replay_fields(ref, row, ("query_type", "present", "physical_index", "predecessor_index", "successor_index", "nonmembership_case", "membership_kzg_checks", "nonmembership_kzg_checks"))
                ref_sample = vk.reference_sampling_ms(ref)
                row["reference_key_sampling_ms"] = ref_sample
                row["derived_without_file_ms"] = row["total_without_file_ms"] + (ref_sample or 0.0)

                if writer is None:

                    writer = csv.DictWriter(

                        f, fieldnames=list(row)
                    )

                    writer.writeheader()

                writer.writerow(row)

                f.flush()

                counts[query_type] += 1

                if query_type == "nonmembership":

                    cases[row["nonmembership_case"]] += 1

                if (

                    args.pilot
                    or iteration <= 3
                    or iteration % 25 == 0

                ):

                    print(

                        f"{iteration}/{len(workload)} | "
                        f"{query_type} | "
                        f"Key {row['query_key']} | "
                        f"Case {row['nonmembership_case']} | "
                        f"Proof {row['total_proof_bytes']} B | "
                        f"Total {row['total_read_ms']:.6f} ms | "
                        f"PASS",

                        flush=True
                    )

    finally:

        for name, function in originals.items():

            setattr(vk, name, function)

    # ========================================================
    # FINAL VALIDATION
    # ========================================================

    assert len(selected) == 2 * per_type

    assert counts["membership"] == per_type

    assert counts["nonmembership"] == per_type

    assert source["root"] == original_root

    final_hashes = {

        p.name: vk.digest(p)

        for p in sorted(source_path.iterdir())

        if p.is_file()
    }

    assert final_hashes == original_hashes

    summary = {

        "configuration": f"{vk.FANOUT}_{original_root['depth']}",

        "host": socket.gethostname(),

        "seed": args.seed,
        "replay_source": str(args.queries_from) if args.queries_from else None,
        "repeat_full_crypto_audit": not args.skip_full_audit,

        "membership_count": counts["membership"],

        "nonmembership_count": counts["nonmembership"],

        "unique_keys": len(selected),

        "nonmembership_cases": dict(cases),

        "startup_audit_ns": startup_ns,

        "commitments_recomputed_during_read": 0,

        "polynomials_interpolated_during_read": 0,

        "all_proofs_verified": True,

        "snapshot_unchanged": True,

        "root_unchanged": True,
        "source_sha256": source["source_hashes"],
        "file_work_measured": args.measure_file
    }

    summary["timings"] = vk.summarize_csv(output, ("total_without_file_ms", "derived_without_file_ms", "total_with_file_ms", "file_retrieval_ms"))
    with summary_path.open("x") as f:

        json.dump(summary, f, indent=2)

    print()

    print(json.dumps(summary, indent=2))

    print()

    print("ALL READ TRIALS: PASS")

    print("NO COMMITMENT RECOMPUTATION DURING READ: PASS")

    print("NO INTERPOLATION DURING READ: PASS")

    print("ORIGINAL SNAPSHOT UNCHANGED: PASS")

    print("CSV:", output)


if __name__ == "__main__":

    main()

