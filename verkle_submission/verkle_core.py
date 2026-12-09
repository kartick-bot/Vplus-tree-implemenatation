"""Shared Verkle tree and KZG functions."""

from pathlib import Path

import argparse

import bisect

import copy

import csv

import hashlib

import json

import os

import pickle

import random

import secrets

import struct

import numpy as np

import shutil

import tempfile

import time

from py_arkworks_bls12381 import G1Point, G2Point, GT, Scalar

R = int("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)

KEY_MAX = 2 ** 100

KEY_BYTES = 13

FANOUT = 5

BASE = Path(__file__).resolve().parent

DEFAULT_SOURCE = BASE / "5_6" / "snapshot_5_6_001"

def configure_tree(fanout):
    global FANOUT
    if not (2 <= fanout <= 32):
        raise ValueError("Unsupported branching factor; expected 2..32")
    FANOUT = fanout

def configure_key_universe(capacity):
    """Use the capacity-dependent universe of the production snapshots."""
    global KEY_MAX

    if capacity < 1:
        raise ValueError("Invalid tree capacity")

    KEY_MAX = 1 << capacity.bit_length()

def record_to_field(key, state):
    # Identical occupied-record encoding to the validated leaf script.
    if not 1 <= key <= KEY_MAX:
        raise ValueError("Key outside configured universe")
    payload = key.to_bytes(KEY_BYTES, "big") + state.encode("utf-8")
    return int.from_bytes(hashlib.sha256(b"\x01" + payload).digest(), "big") % R

def commitment_to_field(compressed):
    if not isinstance(compressed, bytes) or len(compressed) != 48:
        raise ValueError("Malformed G1 commitment")
    point = G1Point.from_compressed_bytes(compressed)
    if not point.is_in_subgroup():
        raise ValueError("G1 commitment outside the prime-order subgroup")
    return int.from_bytes(
        hashlib.sha256(b"\x04" + compressed).digest(), "big"
    ) % R

def evaluate(coeffs, x):
    acc = 0
    for coefficient in reversed(coeffs):
        acc = (acc * x + coefficient) % R
    return acc

def multiply_linear(poly, x):
    result = [0] * (len(poly) + 1)
    for i, c in enumerate(poly):
        result[i] = (result[i] - x * c) % R
        result[i + 1] = (result[i + 1] + c) % R
    return result

def interpolate(xs, ys):
    if len(xs) != FANOUT or len(ys) != FANOUT or len(set(xs)) != FANOUT:
        raise ValueError("Expected FANOUT distinct evaluation points and values")
    coefficients = [0] * FANOUT
    for i in range(FANOUT):
        basis = [1]
        denominator = 1
        for j in range(FANOUT):
            if i == j:
                continue
            basis = multiply_linear(basis, xs[j])
            denominator = (denominator * (xs[i] - xs[j])) % R
        factor = (ys[i] * pow(denominator, -1, R)) % R
        for k, coefficient in enumerate(basis):
            coefficients[k] = (coefficients[k] + factor * coefficient) % R
    if any(evaluate(coefficients, x) != y for x, y in zip(xs, ys)):
        raise AssertionError("Polynomial interpolation failed")
    return coefficients

def digest(path):
    """Streaming SHA-256, preserving digest values without loading entire files."""
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def state_line(key, index):
    return f"this is line for key {key} at index {index}"

def loads_json(path):
    return json.loads(path.read_text(encoding="utf-8"))

def loads_pickle(path):
    with path.open("rb") as f:
        return pickle.load(f)

def load_states(path):
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f]

def public_srs(serialized):
    if len(serialized) != FANOUT:
        raise ValueError(f"SRS must contain exactly {FANOUT} G1 powers")
    points = [G1Point.from_compressed_bytes(x) for x in serialized]
    if not all(p.is_in_subgroup() for p in points):
        raise ValueError("Invalid public SRS G1 points")
    if points[0] != G1Point():
        raise ValueError("First SRS G1 point is not the generator")
    return points

def commit(coeffs, srs):
    if len(coeffs) != FANOUT or len(srs) != FANOUT:
        raise ValueError("Incorrect polynomial/SRS size for snapshot fanout")
    point = G1Point.multiexp_unchecked(srs, [Scalar(int(c) % R) for c in coeffs])
    compressed = point.to_compressed_bytes()
    if len(compressed) != 48:
        raise AssertionError("Incorrect commitment serialization length")
    if not G1Point.from_compressed_bytes(compressed).is_in_subgroup():
        raise AssertionError("Commitment failed subgroup check")
    return compressed

def validate_layout(layout, states):
    capacity = int(layout["capacity"])
    depth = int(layout["depth"])
    if layout["branching_factor"] != FANOUT or capacity != FANOUT ** depth:
        raise ValueError("Incorrect fanout/depth/capacity")
    slots = layout["slots"]
    if len(slots) != capacity:
        raise ValueError("Physical slot count mismatch")
    occupied = [(i, s) for i, s in enumerate(slots) if s != 0]
    empty = [i for i, s in enumerate(slots) if s == 0]
    keys = [s["key"] for _, s in occupied]
    if not all(a < b for a, b in zip(keys, keys[1:])):
        raise ValueError("Key ordering is not strictly ascending")
    if len(keys) != len(states) or len(keys) != len(layout["key_to_index"]):
        raise ValueError("JSONL/key counts do not match")
    lines = set()
    for i, slot in occupied:
        key, line = slot["key"], slot["jsonl_line"]
        if not (1 <= key <= KEY_MAX) or not (0 <= line < len(states)):
            raise ValueError(f"Out-of-range key or JSONL line at index {i}")
        if line in lines or states[line] != state_line(key, i):
            raise ValueError(f"State/key/index mismatch at physical index {i}")
        if layout["key_to_index"].get(str(key)) != i:
            raise ValueError(f"Incorrect key index mapping for {key}")
        lines.add(line)
    if lines != set(range(len(states))):
        raise ValueError("Unused or duplicated JSONL records")
    if layout["occupied_count"] != len(occupied) or layout["empty_count"] != len(empty):
        raise ValueError("Incorrect occupancy metadata")
    return occupied, empty, keys

def values_from_layout(layout, states):
    return [
        0 if slot == 0 else record_to_field(slot["key"], states[slot["jsonl_line"]])
        for slot in layout["slots"]
    ]

def validate_levels(layout, states, levels, srs, root):
    """Check every polynomial, every child link, and ordered non-polynomial root."""
    capacity, depth = layout["capacity"], layout["depth"]
    assert len(levels) == depth - 1
    expected_values = values_from_layout(layout, states)
    current_values = expected_values
    for level_number, nodes in enumerate(levels):
        expected_count = capacity // (FANOUT ** (level_number + 1))
        if len(nodes) != expected_count:
            raise AssertionError(f"Wrong number of nodes at level {level_number}")
        expected_commits = []
        for group, node in enumerate(nodes):
            start = group * FANOUT
            xs = list(range(start, start + FANOUT))
            ys = current_values[start:start + FANOUT]
            if (node["level"], node["group"], node["xs"]) != (level_number, group, xs):
                raise AssertionError("Incorrect node indices/level")
            if len(node["coeffs"]) != FANOUT:
                raise AssertionError("Incorrect polynomial degree")
            if any(evaluate(node["coeffs"], x) != y for x, y in zip(xs, ys)):
                raise AssertionError(f"Incorrect polynomial evaluations at L{level_number}/{group}")
            if level_number > 0:
                expected_children = [p["commitment"] for p in levels[level_number - 1][start:start + FANOUT]]
                if node["children"] != expected_children or node["ys"] != ys:
                    raise AssertionError("Parent does not contain actual child commitments")
            if node["commitment"] != commit(node["coeffs"], srs):
                raise AssertionError(f"Invalid KZG commitment at level {level_number} group {group}")
            expected_commits.append(node["commitment"])
        current_values = [commitment_to_field(c) for c in expected_commits]
    if len(levels[-1]) != FANOUT or root.get("root_type") != "ordered_child_commitments":
        raise AssertionError("Root must contain exactly FANOUT ordered child commitments")
    if root["children"] != [node["commitment"].hex() for node in levels[-1]]:
        raise AssertionError("Root/children mismatch")
    if root["depth"] != depth or root["fanout"] != FANOUT:
        raise AssertionError("Incorrect root tree parameters")
    return True

def load_dense_source(path):
    path = path.resolve()
    # Infer fanout/depth from the snapshot's own metadata, not from its name.
    candidates = list(path.glob("leaf_layout_*_*.json"))
    if len(candidates) != 1:
        raise ValueError(f"Expected exactly one leaf_layout_<fanout>_<depth>.json in {path}; found {len(candidates)}")
    layout_file = candidates[0]
    layout = loads_json(layout_file)
    configure_key_universe(int(layout["capacity"]))
    if layout.get("key_universe_max") != KEY_MAX or layout.get("key_encoding_bytes") != KEY_BYTES:
        raise ValueError("Expected snapshot with production key universe and encoding metadata")
    configure_tree(int(layout["branching_factor"]))
    depth = int(layout["depth"])
    suffix = f"{FANOUT}_{depth}"
    if layout_file.name != f"leaf_layout_{suffix}.json":
        raise ValueError("Snapshot filename disagrees with tree metadata")
    states_file = path / f"leaf_values_{suffix}.jsonl"
    leaf_file = path / f"leaf_nodes_{suffix}.pkl"
    internal_file = path / f"internal_nodes_{suffix}.pkl"
    root_file = path / f"root_record_{suffix}.json"
    tree_file = path / f"verkle_tree_{suffix}.pkl"

    states = load_states(states_file)
    leaf_record = loads_pickle(leaf_file)
    internal_record = loads_pickle(internal_file)
    root = loads_json(root_file)
    tree = loads_pickle(tree_file)

    if depth < 2 or int(layout["capacity"]) != FANOUT ** depth:
        raise ValueError("Invalid input depth or capacity")
    # Preserve 80%-occupied initial snapshots, allowing integer rounding.
    occupancy = int(layout["occupied_count"])
    capacity = int(layout["capacity"])
    if abs(occupancy - capacity * 0.8) > 1.0:
        raise ValueError("Expected an approximately 80%-occupied source snapshot")
    if leaf_record["layout_sha256"] != digest(layout_file):
        raise AssertionError("Input layout hash mismatch")
    if leaf_record["jsonl_sha256"] != digest(states_file):
        raise AssertionError("Input state hash mismatch")
    if internal_record["leaf_nodes_sha256"] != digest(leaf_file):
        raise AssertionError("Input leaf-node hash mismatch")
    if leaf_record["srs_g1"] != internal_record["srs_g1"] or leaf_record["srs_g1"] != tree["srs_g1"]:
        raise AssertionError("Inconsistent SRS across source files")
    if leaf_record["leaf_nodes"] != tree["leaf_nodes"]:
        raise AssertionError("Leaf nodes differ between source files")
    if internal_record["internal_nodes"] != tree["internal_nodes"]:
        raise AssertionError("Internal nodes differ between source files")
    if root != tree["root"]:
        raise AssertionError("Root differs between source files")
    if len(leaf_record["srs_g2"]) != 2:
        raise AssertionError("G2 SRS missing")
    if not all(G2Point.from_compressed_bytes(p).is_in_subgroup() for p in leaf_record["srs_g2"]):
        raise AssertionError("Invalid SRS G2 subgroup")

    occupied, empty, keys = validate_layout(layout, states)
    srs = public_srs(leaf_record["srs_g1"])
    internals = internal_record.get("internal_levels")
    if internals is None:
        if depth != 3:
            raise ValueError("Depth>3 snapshots must include internal_levels")
        internals = [internal_record["internal_nodes"]]
    levels = [leaf_record["leaf_nodes"]] + internals
    if len(levels) != depth - 1 or levels[-1] != internal_record["internal_nodes"]:
        raise AssertionError("Internal levels disagree with top internal node set")
    if "internal_levels" in tree and tree["internal_levels"] != internals:
        raise AssertionError("Tree and internal-node level records disagree")
    validate_levels(layout, states, levels, srs, root)
    return {
        "source": path, "layout": layout, "states": states, "levels": levels,
        "root": root, "occupied": occupied, "empty": empty, "keys": keys,
        "srs": srs, "srs_g1": leaf_record["srs_g1"], "srs_g2": leaf_record["srs_g2"],
        "source_hashes": {p.name: digest(p) for p in sorted(path.iterdir()) if p.is_file()},
    }

DISK_FORMAT = "verkle-disk-v2-key100"

DISK_KEY_DTYPE = np.dtype([("hi", "<u8"), ("lo", "<u8")])

def load_disk_source(path, *, full_audit=True):
    path = Path(path).resolve()
    meta = loads_json(path / "checkpoint.json")
    if meta.get("format") != DISK_FORMAT or meta.get("validated") is not True:
        raise ValueError("Expected a finalized, validated disk-v2-key100 snapshot")
    fanout, depth = int(meta["fanout"]), int(meta["depth"])
    configure_tree(fanout)
    capacity = fanout ** depth
    configure_key_universe(capacity)
    count = (4 * capacity) // 5
    if (meta["capacity"], meta["occupied_count"], meta["empty_count"]) != (capacity, count, capacity-count):
        raise AssertionError("Invalid checkpoint occupancy")
    if meta["key_universe_max"] != KEY_MAX or meta["key_encoding_bytes"] != KEY_BYTES:
        raise AssertionError("Incorrect key universe or encoding")
    if sorted(meta["completed_levels"]) != list(range(depth-1)):
        raise AssertionError("Incomplete checkpoint levels")
    suffix = f"{fanout}_{depth}"
    tree = loads_json(path / f"verkle_tree_{suffix}.json")
    for field in ("format", "fanout", "depth", "capacity", "occupied_count",
                  "key_universe_max", "key_encoding_bytes", "srs_g1_hex", "srs_g2_hex"):
        if tree[field] != meta[field]:
            raise AssertionError(f"Tree/checkpoint mismatch: {field}")
    if len(tree["levels"]) != depth-1:
        raise AssertionError("Incorrect number of persisted levels")
    print(f"LOADING DISK BASELINE: {path}; {capacity:,} slots", flush=True)
    # Fingerprint every regular file before loading; original benchmark checks
    # these exact fingerprints again after the last trial. No source writes.
    hashes = {p.name: digest(p) for p in sorted(path.iterdir()) if p.is_file()}
    layout = loads_json(path / f"leaf_layout_{suffix}.json")
    states = load_states(path / f"leaf_values_{suffix}.jsonl")
    root = loads_json(path / f"root_record_{suffix}.json")
    if root != tree["root"]:
        raise AssertionError("Persisted root mismatch")
    if (layout["branching_factor"], layout["depth"], layout["capacity"], layout["occupied_count"],
        layout["empty_count"], layout["key_universe_max"], layout["key_encoding_bytes"]) != (
        fanout, depth, capacity, count, capacity-count, KEY_MAX, KEY_BYTES):
        raise AssertionError("Layout metadata mismatch")
    occupied, empty, keys = validate_layout(layout, states)
    if len(keys) != count:
        raise AssertionError("Incorrect occupied count")
    position_path, key_path = path / "occupied_positions.u4", path / "occupied_keys.u16"
    if position_path.stat().st_size != count*4 or key_path.stat().st_size != count*16:
        raise AssertionError("Incorrect binary occupancy file lengths")
    pos = np.memmap(position_path, dtype="<u4", mode="r", shape=(count,))
    key_data = np.memmap(key_path, dtype=DISK_KEY_DTYPE, mode="r", shape=(count,))
    for i, (index, slot) in enumerate(occupied):
        k = (int(key_data[i]["hi"]) << 64) | int(key_data[i]["lo"])
        if int(pos[i]) != index or k != slot["key"]:
            raise AssertionError(f"Binary and JSON layout disagree at rank {i}")
    del pos, key_data
    g1 = [bytes.fromhex(x) for x in meta["srs_g1_hex"]]
    g2 = [bytes.fromhex(x) for x in meta["srs_g2_hex"]]
    srs = public_srs(g1)
    levels = []
    for level, record in enumerate(tree["levels"]):
        expected = capacity // fanout**(level+1)
        stem = f"level_{level:02d}"
        if record["level"] != level or record["node_count"] != expected:
            raise AssertionError(f"Wrong level metadata: {level}")
        names = {"nodes": stem+".nodes.bin", "offsets": stem+".offsets.u8",
                 "commitments": stem+".commitments.g1"}
        for kind, name in names.items():
            if record[kind+"_file"] != name or hashes[name] != record[kind+"_sha256"]:
                raise AssertionError(f"Persisted file digest mismatch: {name}")
        if (path/names["offsets"]).stat().st_size != expected*8 or (path/names["commitments"]).stat().st_size != expected*48:
            raise AssertionError(f"Wrong level {level} file length")
        progress = loads_json(path / (stem+".progress.json"))
        if progress["count"] != expected or progress["node_bytes"] != (path/names["nodes"]).stat().st_size:
            raise AssertionError("Incomplete node checkpoint")
        nodes = []
        with (path/names["nodes"]).open("rb", buffering=1<<20) as nf, \
             (path/names["offsets"]).open("rb", buffering=1<<20) as of, \
             (path/names["commitments"]).open("rb", buffering=1<<20) as cf:
            for group in range(expected):
                offset, = struct.unpack("<Q", of.read(8))
                if nf.tell() != offset:
                    raise AssertionError("Invalid node offset")
                size, = struct.unpack("<I", nf.read(4))
                if not 0 < size <= 1<<20:
                    raise AssertionError("Invalid node record size")
                raw = nf.read(size)
                if len(raw) != size:
                    raise AssertionError("Truncated node record")
                node = pickle.loads(raw)  # trusted local snapshots only
                if node["commitment"] != cf.read(48):
                    raise AssertionError("Node/commitment file mismatch")
                nodes.append(node)
            if nf.read(1) or of.read(1) or cf.read(1):
                raise AssertionError("Unexpected trailing level data")
        levels.append(nodes)
        print(f"  Loaded level {level}: {expected:,} persisted nodes", flush=True)
    if full_audit:
        print("FULL BASELINE AUDIT (outside trial timers)...", flush=True)
        validate_levels(layout, states, levels, srs, root)
        print("FULL BASELINE AUDIT: PASS", flush=True)
    else:
        print("Trusted local snapshot: repeat full commitment audit skipped; file digests checked", flush=True)
    return {"source": path, "layout": layout, "states": states, "levels": levels,
            "root": root, "occupied": occupied, "empty": empty, "keys": keys,
            "srs": srs, "srs_g1": g1, "srs_g2": g2, "source_hashes": hashes}

def load_source(path, *, full_audit=True):
    if (Path(path) / "checkpoint.json").is_file():
        return load_disk_source(path, full_audit=full_audit)
    return load_dense_source(Path(path))

def binary_search_trace(keys, new_key):
    lo, hi, comparisons = 0, len(keys), []
    while lo < hi:
        mid = (lo + hi) // 2
        pivot = keys[mid]
        comparisons.append((mid, pivot, "LEFT" if pivot >= new_key else "RIGHT"))
        if pivot < new_key:
            lo = mid + 1
        else:
            hi = mid
    if lo != bisect.bisect_left(keys, new_key):
        raise AssertionError("Binary search result disagrees with bisect")
    return lo, comparisons

def plan_insert(source, new_key, *, timing=None):
    """Determine physical insertion and shifts BEFORE mutating any slots."""
    slots = source["layout"]["slots"]
    occupied = source["occupied"]
    keys = source["keys"]
    if timing is not None:
        t_search = time.perf_counter_ns()
    rank, comparisons = binary_search_trace(keys, new_key)
    if timing is not None:
        timing["binary_search_ns"] = time.perf_counter_ns() - t_search
    prev_index = occupied[rank - 1][0] if rank else -1
    succ_index = occupied[rank][0] if rank < len(occupied) else len(slots)

    # If a hole is already between the strict predecessor and successor,
    # insertion into that hole is valid, with no shifts.
    gap = next((i for i in range(prev_index + 1, succ_index) if slots[i] == 0), None)
    if gap is not None:
        return {"rank": rank, "comparisons": comparisons, "prev": prev_index,
                "succ": succ_index, "target": gap, "target_empty": True,
                "hole": gap, "shifts": [], "expand": False,
                "cause": "empty position exists between predecessor and successor"}

    # If there is no gap, insert at successor and shift records to the right.
    target = succ_index
    hole = next((i for i in range(target, len(slots)) if slots[i] == 0), None)
    if hole is None:
        return {"rank": rank, "comparisons": comparisons, "prev": prev_index,
                "succ": succ_index, "target": target, "target_empty": False,
                "hole": None, "shifts": [], "expand": True,
                "cause": "no empty position at or to right of sorted insertion index"}
    shifts = [
        (i - 1, i, slots[i - 1]["key"])
        for i in range(hole, target, -1)
    ]
    return {"rank": rank, "comparisons": comparisons, "prev": prev_index,
            "succ": succ_index, "target": target, "target_empty": False,
            "hole": hole, "shifts": shifts, "expand": False,
            "cause": "right shift to the nearest later empty position"}

def slots_to_layout_and_states(slots, depth, seed, source_name):
    states = []
    key_to_index = {}
    layout_slots = []
    for index, key in enumerate(slots):
        if key is None:
            layout_slots.append(0)
            continue
        if str(key) in key_to_index:
            raise AssertionError("Duplicate key on rebuilding layout")
        line_number = len(states)
        states.append(state_line(key, index))
        layout_slots.append({"key": key, "jsonl_line": line_number})
        key_to_index[str(key)] = index
    suffix = f"{FANOUT}_{depth}"
    layout = {
        "branching_factor": FANOUT, "depth": depth, "capacity": len(slots),
        "occupied_count": len(states), "empty_count": len(slots) - len(states),
        "seed": seed, "key_universe_max": KEY_MAX, "key_encoding_bytes": KEY_BYTES, "slots": layout_slots,
        "key_to_index": key_to_index, "jsonl_file": f"leaf_values_{suffix}.jsonl",
        "source_snapshot": source_name,
    }
    validate_layout(layout, states)
    return layout, states

def apply_insert(source, new_key, plan):
    """Return updated data and impacted physical indices (no mutation of input)."""
    original_keys = [s["key"] if s != 0 else None for s in source["layout"]["slots"]]
    changes = set()
    old_depth = source["layout"]["depth"]
    if not plan["expand"]:
        result = original_keys[:]
        for old, new, key in plan["shifts"]:
            assert result[old] == key
            assert result[new] is None or new > old
            result[new] = key
            changes.update((old, new))
        target = plan["target"]
        assert target < len(result)
        result[target] = new_key
        changes.add(target)
        layout, states = slots_to_layout_and_states(result, old_depth, source["layout"].get("seed"), source["source"].name)
        assert [s["key"] for s in layout["slots"] if s != 0] == sorted(source["keys"] + [new_key])
        # State strings embed physical indices: every shifted record changes its state/hash.
        return layout, states, changes, False

    # Overflow under right-shift-only policy: build a tree of depth + 1 without data loss.
    new_depth = old_depth + 1
    new_capacity = FANOUT ** new_depth
    ordered_keys = sorted(source["keys"] + [new_key])
    assert len(ordered_keys) == len(source["keys"]) + 1
    if new_capacity < len(ordered_keys):
        raise RuntimeError("Next-power capacity still insufficient")
    result = [None] * new_capacity
    positions = [i * new_capacity // len(ordered_keys) for i in range(len(ordered_keys))]
    assert len(set(positions)) == len(ordered_keys)
    for index, key in zip(positions, ordered_keys):
        result[index] = key
    layout, states = slots_to_layout_and_states(result, new_depth, source["layout"].get("seed"), source["source"].name)
    assert [s["key"] for s in layout["slots"] if s != 0] == ordered_keys
    return layout, states, set(range(new_capacity)), True

def make_node(level, group, ys, srs, child_nodes=None):
    start = group * FANOUT
    xs = list(range(start, start + FANOUT))
    if len(ys) != FANOUT:
        raise AssertionError("Every polynomial node needs FANOUT evaluations")
    coeffs = interpolate(xs, ys)
    if any(evaluate(coeffs, x) != y for x, y in zip(xs, ys)):
        raise AssertionError("Incorrect polynomial interpolation")
    node = {"level": level, "group": group, "xs": xs,
            "coeffs": coeffs, "commitment": commit(coeffs, srs)}
    if child_nodes is not None:
        node["children"] = [n["commitment"] for n in child_nodes]
        node["ys"] = ys
    return node

def update_tree(source, layout, states, touched_indices, expanded, *, audit=True, expansion_profile=None):
    if not expanded:
        raise ValueError("Use localized INSERT or in-place UPDATE for non-expanding trials")
    depth, capacity = layout["depth"], layout["capacity"]
    srs = source["srs"]
    field_values = values_from_layout(layout, states)
    if expanded:
        levels = []
        values = field_values
        if expansion_profile is not None:
            expansion_profile.update(leaf_ns=0, internal_ns=0,
                                     leaf_count=0, internal_count=0)
        for level in range(depth - 1):
            count = capacity // (FANOUT ** (level + 1))
            next_level = []
            for group in range(count):
                start = group * FANOUT
                children = None if level == 0 else levels[-1][start:start + FANOUT]
                if expansion_profile is not None:
                    node_start = time.perf_counter_ns()
                new_node = make_node(level, group, values[start:start + FANOUT], srs, children)
                if expansion_profile is not None:
                    elapsed = time.perf_counter_ns() - node_start
                    kind = "leaf" if level == 0 else "internal"
                    expansion_profile[kind + "_ns"] += elapsed
                    expansion_profile[kind + "_count"] += 1
                next_level.append(new_node)
            levels.append(next_level)
            values = [commitment_to_field(node["commitment"]) for node in next_level]
        touched_by_level = [list(range(len(level))) for level in levels]
    else:
        levels = copy.deepcopy(source["levels"])
        touched_groups = set(i // FANOUT for i in touched_indices)
        touched_by_level = []
        for level, nodes in enumerate(levels):
            changed = sorted(touched_groups)
            touched_by_level.append(changed)
            for group in changed:
                start = group * FANOUT
                if level == 0:
                    ys = field_values[start:start + FANOUT]
                    children = None
                else:
                    children = levels[level - 1][start:start + FANOUT]
                    ys = [commitment_to_field(n["commitment"]) for n in children]
                nodes[group] = make_node(level, group, ys, srs, children)
            touched_groups = {group // FANOUT for group in touched_groups}
    if expanded and expansion_profile is not None:
        root_start = time.perf_counter_ns()
    root = {"fanout": FANOUT, "depth": depth,
            "root_type": "ordered_child_commitments",
            "children": [node["commitment"].hex() for node in levels[-1]]}
    if expanded and expansion_profile is not None:
        expansion_profile["root_ns"] = time.perf_counter_ns() - root_start
    if audit:
        validate_levels(layout, states, levels, srs, root)
    if not expanded:
        for level, original_level in enumerate(source["levels"]):
            touched = set(touched_by_level[level])
            for group, node in enumerate(original_level):
                if group not in touched and node != levels[level][group]:
                    raise AssertionError("Unaffected KZG node changed!")
    return levels, root, touched_by_level

BENCHMARK_COLUMNS = [
    "run", "time_key_sampling_ms", "time_binary_search_ms",
    "time_physical_slot_planning_ms",
    "time_nonmembership_proof_ms", "time_nonmembership_verification_ms",
    "time_insert_and_json_update_ms",
    "time_membership_ordering_proof_ms",
    "time_membership_ordering_verification_ms",
    "nonmembership_proof_size_bytes", "membership_ordering_proof_size_bytes",
    "time_commitment_update_ms", "time_full_tree_audit_ms",
    "time_expansion_reconstruction_ms",
    "time_expansion_leaf_commitments_ms",
    "time_expansion_internal_commitments_ms",
    "time_expansion_root_construction_ms",
    "time_expansion_serialization_ms",
    "expansion_recomputed_commitments",
    "time_expansion_total_ms",
    "measured_phases_total_ms", "end_to_end_ms",
    "sampled_key", "nonmembership_case", "binary_search_rank",
    "binary_search_comparisons", "candidate_physical_index",
    "new_physical_index", "right_shifts", "tree_expansion",
    "old_depth", "new_depth", "old_capacity", "new_capacity",
    "before_occupied", "before_empty", "after_occupied", "after_empty",
    "nonmembership_authenticated_paths", "nonmembership_kzg_checks",
    "nonmembership_pairing_terms", "membership_authenticated_paths",
    "membership_kzg_checks", "membership_pairing_terms",
    "nonmembership_compressed_g1_bytes",
    "membership_ordering_compressed_g1_bytes", "verification_status",
]

def scalar(n):
    return Scalar(int(n) % R)

def quotient_for_opening(coeffs, z, expected_y):
    """Synthetic division: f(X)-f(z) = (X-z)q(X)."""
    if len(coeffs) != FANOUT:
        raise ValueError("Incorrect polynomial coefficient count for configured fanout")
    z = int(z) % R
    q = [0] * (len(coeffs) - 1)
    q[-1] = int(coeffs[-1]) % R
    for j in range(len(coeffs) - 2, 0, -1):
        q[j - 1] = (int(coeffs[j]) + z * q[j]) % R
    remainder = (int(coeffs[0]) + z * q[0]) % R
    if remainder != expected_y % R or evaluate(coeffs, z) != remainder:
        raise AssertionError("Invalid synthetic division remainder")
    # Independently check polynomial identity coefficient by coefficient.
    result = [0] * len(coeffs)
    for j, qj in enumerate(q):
        result[j] = (result[j] - z * qj) % R
        result[j + 1] = (result[j + 1] + qj) % R
    result[0] = (result[0] + expected_y) % R
    if any(result[j] != coeffs[j] % R for j in range(len(coeffs))):
        raise AssertionError("Quotient identity is incorrect")
    return q

def pairing_context(srs_g1_bytes, srs_g2_bytes):
    if len(srs_g1_bytes) != FANOUT or len(srs_g2_bytes) != 2:
        raise ValueError("Incomplete KZG SRS")
    g1s = [G1Point.from_compressed_bytes(x) for x in srs_g1_bytes]
    g2s = [G2Point.from_compressed_bytes(x) for x in srs_g2_bytes]
    if not all(p.is_in_subgroup() for p in g1s + g2s):
        raise ValueError("Non-subgroup SRS element")
    if g1s[0] != G1Point() or g2s[0] != G2Point():
        raise ValueError("Unexpected SRS generators")
    # Public verification that the powers in G1 and G2 correspond to one tau.
    for j in range(FANOUT - 1):
        if not GT.pairing_check([g1s[j + 1], -g1s[j]], [g2s[0], g2s[1]]):
            raise AssertionError(f"SRS power {j+1} is inconsistent with G2 tau")
    return {"g1s": g1s, "g2": g2s[0], "tau_g2": g2s[1],
            "verified_srs_relations": FANOUT - 1}

def make_opening(node, x, y, ctx):
    if x not in node["xs"]:
        raise ValueError("Evaluation point outside node")
    if evaluate(node["coeffs"], x) != y:
        raise AssertionError("Node polynomial does not contain claimed value")
    q = quotient_for_opening(node["coeffs"], x, y)
    # Quotient has degree < FANOUT-1 and uses the SAME public SRS.
    witness = G1Point.multiexp_unchecked(
        ctx["g1s"][:len(q)], [scalar(c) for c in q]
    ).to_compressed_bytes()
    return {"x": int(x), "y": int(y),
            "commitment": node["commitment"].hex(),
            "witness": witness.hex()}

def verify_opening(step, x, y, ctx):
    if step["x"] != x or step["y"] != y:
        raise AssertionError("KZG opening is for the wrong index/value")
    c_raw = bytes.fromhex(step["commitment"])
    w_raw = bytes.fromhex(step["witness"])
    if len(c_raw) != 48 or len(w_raw) != 48:
        raise AssertionError("Malformed G1 point encoding")
    commitment = G1Point.from_compressed_bytes(c_raw)
    witness = G1Point.from_compressed_bytes(w_raw)
    if not commitment.is_in_subgroup() or not witness.is_in_subgroup():
        raise AssertionError("Opening contains an invalid G1 subgroup point")
    # e(C - y*G1, G2) == e(W, [tau]G2 - [x]G2)
    # as a product-of-pairings identity (two pairings, one final exponentiation).
    left = commitment - G1Point() * scalar(y)
    right_g2 = ctx["tau_g2"] - ctx["g2"] * scalar(x)
    if not GT.pairing_check([left, -witness], [ctx["g2"], right_g2]):
        raise AssertionError(f"Bilinear pairing verification FAILED at index {x}")
    return c_raw

def build_path(layout, states, levels, index, ctx, *, empty=False):
    capacity = layout["capacity"]
    if not 0 <= index < capacity:
        raise ValueError("Invalid physical index")
    slot = layout["slots"][index]
    if empty:
        if slot != 0:
            raise ValueError(f"Index {index} is not empty")
        first_y = 0
        proof = {"type": "zero", "index": index}
    else:
        if slot == 0:
            raise ValueError(f"Index {index} is empty")
        key = slot["key"]
        state = states[slot["jsonl_line"]]
        first_y = record_to_field(key, state)
        proof = {"type": "member", "index": index, "key": key, "state": state}
    position = index
    value = first_y
    steps = []
    for level, nodes in enumerate(levels):
        node = nodes[position // FANOUT]
        assert node["level"] == level and node["group"] == position // FANOUT
        step = make_opening(node, position, value, ctx)
        steps.append(step)
        value = commitment_to_field(node["commitment"])
        position //= FANOUT
    proof["steps"] = steps
    return proof

def verify_path(proof, public_root, ctx):
    """Verify a complete authenticated path; uses ONLY proof and trusted root."""
    capacity = FANOUT ** int(public_root["depth"])
    index = proof["index"]
    if not isinstance(index, int) or not 0 <= index < capacity:
        raise AssertionError("Proof index out of range")
    if len(proof["steps"]) != int(public_root["depth"]) - 1:
        raise AssertionError("Invalid path length")
    if proof["type"] == "zero":
        expected = 0
    elif proof["type"] == "member":
        key = proof["key"]
        state = proof["state"]
        if not (1 <= key <= KEY_MAX):
            raise AssertionError("Key outside allowed range")
        if state != state_line(key, index):
            raise AssertionError("Wrong key/index/state binding")
        expected = record_to_field(key, state)
    else:
        raise AssertionError("Unknown proof type")
    position = index
    for step in proof["steps"]:
        node_commitment = verify_opening(step, position, expected, ctx)
        expected = commitment_to_field(node_commitment)
        position //= FANOUT
    if public_root.get("root_type") != "ordered_child_commitments":
        raise AssertionError("Root must be the ordered vector (no polynomial)")
    if len(public_root["children"]) != FANOUT:
        raise AssertionError("Wrong number of root children")
    top_commitment = proof["steps"][-1]["commitment"]
    if top_commitment != public_root["children"][position]:
        raise AssertionError("Opening path not bound to the trusted root")
    return len(proof["steps"])

def case_for_boundary(pred_idx, succ_idx, capacity):
    if pred_idx is None:
        return "1_BEFORE_FIRST_LEAF"
    if succ_idx is None:
        return "4_AFTER_LAST_LEAF"
    # Each ROOT CHILD is a distinct subtree, spanning capacity/FANOUT slots.
    # Do not confuse these with the 5-position leaf polynomial nodes.
    per_root_subtree = capacity // FANOUT
    if pred_idx // per_root_subtree == succ_idx // per_root_subtree:
        return "2_BETWEEN_LEAVES_SAME_SUBTREE"
    return "3_BETWEEN_DISTINCT_ROOT_SUBTREES"

def build_nonmembership(source, new_key, plan, ctx):
    occupied = source["occupied"]
    rank = plan["rank"]
    predecessor = occupied[rank - 1][0] if rank > 0 else None
    successor = occupied[rank][0] if rank < len(occupied) else None
    capacity = source["layout"]["capacity"]
    gap_indices = list(range(
        (predecessor + 1) if predecessor is not None else 0,
        successor if successor is not None else capacity
    ))
    proof = {
        "kind": "nonmembership", "query_key": new_key,
        "case": case_for_boundary(predecessor, successor, capacity),
        "predecessor": None if predecessor is None else build_path(
            source["layout"], source["states"], source["levels"], predecessor, ctx),
        "successor": None if successor is None else build_path(
            source["layout"], source["states"], source["levels"], successor, ctx),
        "empty_slots": [build_path(source["layout"], source["states"],
                                   source["levels"], i, ctx, empty=True)
                        for i in gap_indices],
    }
    return proof

def verify_nonmembership(proof, trusted_root, ctx):
    if proof.get("kind") != "nonmembership":
        raise AssertionError("Wrong nonmembership proof type")
    target = proof["query_key"]
    if not isinstance(target, int) or not 1 <= target <= KEY_MAX:
        raise AssertionError("Invalid query key")
    predecessor = proof["predecessor"]
    successor = proof["successor"]
    if predecessor is None and successor is None:
        raise AssertionError("Missing boundaries; empty-tree case unsupported")
    counts = {"paths": 0, "pairing_checks": 0}

    def check_path(p):
        count = verify_path(p, trusted_root, ctx)
        counts["paths"] += 1
        counts["pairing_checks"] += count

    if predecessor is not None:
        if predecessor["type"] != "member" or not predecessor["key"] < target:
            raise AssertionError("Invalid predecessor or lower inequality")
        check_path(predecessor)
    if successor is not None:
        if successor["type"] != "member" or not target < successor["key"]:
            raise AssertionError("Invalid successor or upper inequality")
        check_path(successor)
    capacity = FANOUT ** trusted_root["depth"]
    pi = predecessor["index"] if predecessor is not None else None
    si = successor["index"] if successor is not None else None
    if pi is not None and si is not None and pi >= si:
        raise AssertionError("Predecessor must physically precede successor")
    expected_case = case_for_boundary(pi, si, capacity)
    if proof["case"] != expected_case:
        raise AssertionError("Incorrect nonmembership classification")
    expected_zero_indices = list(range(
        pi + 1 if pi is not None else 0,
        si if si is not None else capacity
    ))
    actual_zero_indices = [p["index"] for p in proof["empty_slots"]]
    if actual_zero_indices != expected_zero_indices:
        raise AssertionError("Missing, extra, or reordered zero-slot proofs")
    for item in proof["empty_slots"]:
        if item["type"] != "zero":
            raise AssertionError("Intervening slot must be proven empty")
        check_path(item)
    # Proof establishes that key lies between adjacent occupied physical
    # positions, with every gap slot authenticated as zero, or at a boundary.
    return counts

def predecessor_index(layout, index):
    pred = index - 1
    while pred >= 0 and layout["slots"][pred] == 0:
        pred -= 1
    return pred if pred >= 0 else None


def build_predecessor_bundle(layout, states, levels, index, pred, ctx):
    member = build_path(layout, states, levels, index, ctx)
    predecessor = build_path(layout, states, levels, pred, ctx) if pred is not None else None
    gaps = [build_path(layout, states, levels, i, ctx, empty=True)
            for i in range(0 if pred is None else pred + 1, index)]
    return member, predecessor, gaps


def verify_predecessor(member, pred, gaps, key, index, root, ctx):
    if member["type"] != "member" or member["key"] != key or member["index"] != index:
        raise AssertionError("Wrong queried member")
    checks = 0
    if pred is not None:
        if pred["type"] != "member" or not (pred["key"] < key and 0 <= pred["index"] < index):
            raise AssertionError("Wrong predecessor")
        checks += verify_path(pred, root, ctx)
    left = 0 if pred is None else pred["index"] + 1
    if [x["index"] for x in gaps] != list(range(left, index)):
        raise AssertionError("Wrong intervening positions")
    for gap in gaps:
        if gap["type"] != "zero":
            raise AssertionError("Wrong gap type")
        checks += verify_path(gap, root, ctx)
    return checks


def build_post_proofs(layout, states, levels, new_key, ctx):
    index = layout["key_to_index"][str(new_key)]
    return build_predecessor_bundle(layout, states, levels, index, predecessor_index(layout, index), ctx)


def verify_post_proofs(proofs, trusted_new_root, ctx, *, key, index):
    member, pred, gaps = proofs
    checks = verify_path(member, trusted_new_root, ctx)
    checks += verify_predecessor(member, pred, gaps, key, index, trusted_new_root, ctx)
    return {"paths": 1 + int(pred is not None) + len(gaps), "pairing_checks": checks}


def read_query_csv(path, key_field, id_field):
    with Path(path).open(newline="") as f:
        rows = list(csv.DictReader(f))
    rows.sort(key=lambda r: int(r[id_field]))
    if not rows or len({int(r[id_field]) for r in rows}) != len(rows) or len({int(r[key_field]) for r in rows}) != len(rows):
        raise ValueError("Replay CSV must contain distinct trial IDs and query keys")
    return rows


def check_snapshot_manifest(data, manifest):
    if manifest is None:
        return
    obj = loads_json(Path(manifest))
    expected = obj.get("source_sha256", obj.get("source_hashes", obj))
    if expected != data["source_hashes"]:
        raise AssertionError("Snapshot does not match archived file fingerprints")


def check_replay_fields(reference, actual, names):
    for name in names:
        value = reference.get(name)
        if value not in (None, "") and str(actual.get(name)) != str(value):
            raise AssertionError(f"Replay mismatch in {name}: {actual.get(name)!r} != {value!r}")


def reference_sampling_ms(row):
    if row is None:
        return None
    if row.get("key_sampling_ms") not in (None, ""):
        return float(row["key_sampling_ms"])
    if row.get("key_sampling_ns") not in (None, ""):
        return int(row["key_sampling_ns"]) / 1e6
    return None


def summarize_csv(path, fields):
    import statistics
    with Path(path).open(newline="") as f:
        rows = list(csv.DictReader(f))
    stats = {}
    for field in fields:
        vals = [float(r[field]) for r in rows if r.get(field) not in (None, "")]
        if vals:
            stats[field] = {"n": len(vals), "mean": statistics.mean(vals),
                            "sample_sd": statistics.stdev(vals) if len(vals) > 1 else 0.0}
            print(f"{field}: {stats[field]['mean']:.6f} +/- {stats[field]['sample_sd']:.6f} ms (n={len(vals)})", flush=True)
    return stats


def benchmark_json_bytes(proof):
    """Actual transmitted proof JSON bytes, not size of a Python dict."""
    return len(json.dumps(proof, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8"))

def write_trial_json(scratch, layout, states):
    """Rewrite actual JSONL/JSON scratch files. Source is never overwritten."""
    with (scratch / "leaf_values.jsonl").open("w", encoding="utf-8") as f:
        for state in states:
            f.write(json.dumps(state, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    with (scratch / "leaf_layout.json").open("w", encoding="utf-8") as f:
        json.dump(layout, f, separators=(",", ":"), ensure_ascii=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())

def write_expansion_node_files(scratch, levels, root):
    """Persist updated KZG nodes and trusted root to real scratch files.

    Combined with the existing JSONL/layout scratch files, these fully
    serialize the expanded tree. Files are overwritten each independent trial.
    The immutable input snapshot is never modified.
    """
    with (scratch / "expanded_nodes.pkl").open("wb") as f:
        pickle.dump(levels, f, protocol=pickle.HIGHEST_PROTOCOL)
        f.flush()
        os.fsync(f.fileno())
    with (scratch / "expanded_root.json").open("w", encoding="utf-8") as f:
        json.dump(root, f, separators=(",", ":"), ensure_ascii=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
