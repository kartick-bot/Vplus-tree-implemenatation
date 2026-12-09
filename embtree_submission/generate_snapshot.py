#!/usr/bin/env python3
"""Bulk-load a reproducible 80%-occupied EMB-tree snapshot."""
import argparse, hashlib, json, time
from pathlib import Path
from collections import Counter
import numpy as np
from embtree_core import EMBTree, Leaf, Inner, record_hash, save_snapshot, verify_read, owner_key, export_records, Baseline

def build_snapshot(b, d, seed, output_root):
    kind = "embtree"

    t0 = time.perf_counter()

    cfg = f"{b}_{d}"

    capacity = b ** d
    leaf_count = b ** (d - 1)

    occupied = capacity * 4 // 5
    empty = capacity - occupied

    key_max = 1 << capacity.bit_length()

    minimum_leaf = (b + 1) // 2
    removable_per_leaf = b - minimum_leaf

    assert empty <= leaf_count * removable_per_leaf

    output = output_root / cfg

    if output.exists():
        raise FileExistsError(
            f"Refusing to overwrite {output}"
        )

    output.mkdir(parents=True)

    print("=" * 75)
    print(f"BUILDING {kind.upper()} {b}^{d}")
    print("=" * 75)

    print(f"Capacity       : {capacity:,}")
    print(f"Occupied       : {occupied:,}")
    print(f"Unused         : {empty:,}")
    print(f"Leaves         : {leaf_count:,}")
    print(f"Key universe   : [1, {key_max:,}]")
    print(f"Minimum leaf   : {minimum_leaf}")
    print(f"Maximum leaf   : {b}")

    # Uniformly sample unique keys from the bounded universe.

    rng = np.random.default_rng(seed)

    keys = rng.choice(
        key_max,
        size=occupied,
        replace=False
    )

    keys += 1
    keys.sort()

    assert len(keys) == occupied
    assert keys[0] >= 1
    assert keys[-1] <= key_max
    assert np.all(keys[1:] > keys[:-1])

    print("KEY UNIQUENESS AND ORDER: PASS", flush=True)

    # Randomly distribute unused capacity.
    # No leaf may fall below its minimum occupancy.

    occupancy_rng = np.random.default_rng(seed + 1)

    vacancies = occupancy_rng.choice(
        leaf_count * removable_per_leaf,
        size=empty,
        replace=False
    )

    vacancies //= removable_per_leaf

    empty_per_leaf = np.bincount(
        vacancies,
        minlength=leaf_count
    )

    leaf_sizes = b - empty_per_leaf

    del vacancies, empty_per_leaf

    assert len(leaf_sizes) == leaf_count
    assert int(leaf_sizes.sum()) == occupied
    assert int(leaf_sizes.min()) >= minimum_leaf
    assert int(leaf_sizes.max()) <= b

    distribution = Counter(
        int(n) for n in leaf_sizes
    )

    print("LEAF OCCUPANCY DISTRIBUTION")

    for n in sorted(distribution):
        print(f"  {n}/{b}: {distribution[n]:,} leaves")

    print("OCCUPANCY VALIDATION: PASS", flush=True)

    # Both structures use identical keys and leaf occupancy.
    # Only their authentication mechanisms differ.

    tree = EMBTree(fanout=b, fk=b)

    # Construct the leaf level in ascending key order.
    # No dummy or placeholder records are inserted.

    level = []
    previous_leaf = None
    offset = 0

    json_path = output / f"keys_{cfg}.json"

    with json_path.open("w", encoding="utf-8") as f:

        f.write("{\n")

        for leaf_id, n in enumerate(leaf_sizes, 1):

            n = int(n)

            leaf_keys = [
                int(k) for k in keys[offset:offset+n]
            ]

            values = []

            for j, key in enumerate(leaf_keys):

                line = f"This is key {key}"

                value = hashlib.sha256(
                    line.encode("utf-8")
                ).hexdigest()

                values.append(value)

                if offset + j:
                    f.write(",\n")

                f.write(
                    json.dumps(str(key))
                    + ": "
                    + json.dumps(line)
                )

            hashes = [
                record_hash(k, v)
                for k, v in zip(leaf_keys, values)
            ]

            leaf = Leaf(leaf_keys, values, hashes)

            # Existing MB/EMB authentication implementation.

            tree._rehash(leaf)

            if previous_leaf is not None:
                previous_leaf.next = leaf

            previous_leaf = leaf

            level.append((leaf, leaf_keys[0]))

            offset += n

            if leaf_id % 100000 == 0 or leaf_id == leaf_count:
                print(
                    f"Leaves: {leaf_id:,}/{leaf_count:,} | "
                    f"Records: {offset:,}/{occupied:,}",
                    flush=True
                )

        f.write("\n}\n")

    assert offset == occupied

    # Bottom-up construction of internal levels.
    # Each separator is the smallest key of its right subtree.

    height = 1
    total_nodes = len(level)

    while len(level) > 1:

        assert len(level) % b == 0

        next_level = []

        for start in range(0, len(level), b):

            group = level[start:start+b]

            children = [entry[0] for entry in group]

            separators = [
                entry[1] for entry in group[1:]
            ]

            parent = Inner(separators, children)

            tree._rehash(parent)

            next_level.append(
                (parent, group[0][1])
            )

        level = next_level

        height += 1
        total_nodes += len(level)

        print(
            f"Constructed level {height}: "
            f"{len(level):,} nodes",
            flush=True
        )

    tree.root = level[0][0]
    tree.root_hash = tree.root.digest
    tree.size = occupied
    tree.height = height

    assert tree.height == d
    assert tree.size == occupied
    assert total_nodes == (b ** d - 1) // (b - 1)

    print("TREE HEIGHT AND NODE COUNTS: PASS")

    # Check membership authentication.
    # These are correctness checks, not timed INSERT trials.

    sample_indices = np.linspace(
        0, occupied - 1, 20, dtype=np.int64
    )

    for index in sample_indices:

        key = int(keys[index])

        expected = hashlib.sha256(
            f"This is key {key}".encode("utf-8")
        ).hexdigest()

        value, proof = tree.read(key)

        assert value == expected

        assert verify_read(
            key, value, proof, tree.root_hash
        )

    print("MEMBERSHIP VERIFICATION: PASS")

    # Authenticate the root using the data owner's signature.

    owner = owner_key(seed)
    public = owner.public()

    root_signature = owner.sign(tree.root_hash)

    assert public.verify(tree.root_hash, root_signature)

    print("ROOT SIGNATURE VERIFICATION: PASS", flush=True)

    # Save the immutable baseline snapshot.

    snapshot = output / f"{kind}_{cfg}.pkl"

    save_snapshot(tree, snapshot)

    manifest = {
        "tree_type": kind,
        "embedded_fanout": b,
        "embedded_slots": b,
        "embedded_height": 1,
        "padding_hash_hex": bytes(32).hex(),
        "configuration": cfg,
        "fanout": b,
        "depth": d,
        "height": tree.height,
        "capacity": capacity,
        "size": occupied,
        "occupied": occupied,
        "empty": empty,
        "leaf_count": leaf_count,
        "minimum_leaf_occupancy": minimum_leaf,
        "maximum_leaf_occupancy": b,
        "leaf_occupancy_distribution": dict(
            sorted(distribution.items())
        ),
        "actual_fill_factor": occupied / capacity,
        "key_universe_min": 1,
        "key_universe_max": key_max,
        "seed": seed,
        "total_nodes": total_nodes,
        "root_hash_hex": tree.root_hash.hex(),
        "root_signature_hex": root_signature.hex(),
        "rsa_public_n_hex": format(public.n, "x"),
        "rsa_public_e": public.e,
        "rsa_key_bits": public.n.bit_length(),
        "snapshot_bytes": snapshot.stat().st_size,
        "snapshot_file": snapshot.name,
        "json_file": json_path.name,
        "build_seconds": time.perf_counter() - t0
    }


    manifest_path = output / "manifest.json"

    manifest_path.write_text(
        json.dumps(manifest, indent=2) + "\n"
    )

    export_records(tree, output / f"records_{cfg}.jsonl")
    # Release construction objects before the independent persisted-tree audit.
    del tree, level, previous_leaf, leaf, parent, children, group, next_level, keys, leaf_sizes
    Baseline(output)
    print(json.dumps(manifest, indent=2))
    print("SNAPSHOT CONSTRUCTION: PASS", flush=True)

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--fanout', type=int, choices=(5,6,7), required=True)
    p.add_argument('--depth', type=int, required=True)
    p.add_argument('--seed', type=int, default=2027)
    p.add_argument('--output-root', type=Path, default=Path('snapshots'))
    p.add_argument('--allow-small-test', action='store_true')
    a=p.parse_args()
    if a.depth not in (6,9) and not (a.allow_small_test and 2<=a.depth<=5):
        p.error('Use depth 6 or 9, or --allow-small-test for depth 2–5')
    build_snapshot(a.fanout,a.depth,a.seed,a.output_root.resolve())
