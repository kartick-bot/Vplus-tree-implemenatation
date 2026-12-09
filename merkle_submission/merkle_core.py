"""Shared immutable Merkle snapshot and proof utilities for READ/UPDATE."""
import argparse
from array import array
import csv
import hashlib
import json
import random
import socket
from bisect import bisect_left
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from time import perf_counter_ns

import generate_snapshot as gen
import insert as old

HERE = Path(__file__).resolve().parent
SOURCE_HASHES = {
    'generate_snapshot.py': '1997647da65799953ab9a98633d838155f4113a07f00fefd01c46113e4ea4f4b',
    'insert.py': '08cbbbb88269d94f3ff12b1cc1ccfcdb6e68629e27264d76274aea26c68b6846',
}
CONFIGS = ('5_6', '5_9', '6_6', '6_9', '7_6', '7_9')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(8 * 1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def source_checks():
    for name, digest in SOURCE_HASHES.items():
        require(sha(HERE / name) == digest, f'Original source checksum mismatch: {name}')


def snapshot_checks(folder):
    # Hash every original regular file, not just the pickle metadata.
    return {p.name: sha(p) for p in sorted(folder.iterdir()) if p.is_file()}


def check_tree(tree, jsonl, *, label='baseline'):
    """Untimed complete audit: strict order, records, NULL slots and every hash."""
    previous_key = previous_index = -1
    rank = 0
    current = tree.record(0) if len(tree) else None
    with jsonl.open('rb') as f:
        for index in range(tree.capacity):
            if current is not None and current[0] == index:
                _, (key, line) = current
                require(previous_key < key <= tree.key_max and key >= 1,
                        'Keys not strictly ascending or outside universe')
                require(previous_index < index, 'Invalid physical index')
                raw = f.readline()
                require(bool(raw) and json.loads(raw) == line, 'JSONL record mismatch')
                digest = gen.hashLeaf((key, line))
                previous_key, previous_index = key, index
                rank += 1
                current = tree.record(rank) if rank < len(tree) else None
            else:
                digest = gen.NULL_HASH
            require(tree.digest(0, index) == digest, f'Leaf digest mismatch: {index}')
        require(rank == len(tree) and current is None and not f.read(1), 'Record count mismatch')
    for height in range(1, tree.depth + 1):
        for index in range(tree.capacity // tree.factor ** height):
            start = index * tree.factor
            expected = gen.hashChildren(tree.digest(height - 1, j)
                                       for j in range(start, start + tree.factor))
            require(tree.digest(height, index) == expected, f'Internal digest mismatch: {height}/{index}')
    print(f'{label}: complete tree and JSONL audit PASS', flush=True)


def load(cfg, folder, resources):
    path = folder / f'merkle_tree_{cfg}.pkl'
    jsonl = folder / f'leaf_values_{cfg}.jsonl'
    require(path.is_file() and jsonl.is_file(), 'Snapshot or JSONL missing')
    tree = old.Snapshot(path, resources)
    factor, depth = map(int, cfg.split('_'))
    require((tree.factor, tree.depth) == (factor, depth), 'Configuration mismatch')
    require(tree.count == tree.capacity * 4 // 5, 'Unexpected occupancy')
    check_tree(tree, jsonl)
    return tree, jsonl


def sample(tree, rng, used, present):
    while True:
        if present:
            key = tree[rng.randrange(len(tree))]
        else:
            key = rng.randint(1, tree.key_max)
            rank = bisect_left(tree, key)
            if rank < len(tree) and tree[rank] == key:
                continue
        if key not in used:
            used.add(key)
            return key


def search(tree, key):
    rank = bisect_left(tree, key)
    hit = rank < len(tree) and tree[rank] == key
    left = tree.record(rank - 1) if rank else None
    member = tree.record(rank) if hit else None
    next_rank = rank + int(hit)
    right = tree.record(next_rank) if next_rank < len(tree) else None
    return rank, member, left, right


def member_proof(tree, member):
    return old.leafProof(tree, *member)


def verify_member(proof, key, line, root, tree):
    return (int(proof['key']) == key and proof['line'] == line
            and old.verifyLeaf(proof, root, tree.depth, tree.factor, tree.key_max))


def ordering_proof(tree, member, left, right=None):
    """Authenticate the immediate predecessor and intervening empty slots."""
    index = member[0]
    return {
        'predecessor': old.leafProof(tree, *left) if left else None,
        'leftEmptyPaths': old.emptyProof(tree, left[0] + 1 if left else 0, index),
    }


def verify_ordering(proof, verified_member, key, root, tree):
    """The caller must first verify target membership against the same root."""
    left = proof['predecessor']
    index = verified_member['index']
    start = left['index'] + 1 if left else 0
    if not (int(verified_member['key']) == key and 0 <= start <= index < tree.capacity):
        return False
    if not old.verifyNeighbors(left, None, key, root, tree.depth, tree.factor, tree.key_max):
        return False
    return old.verifyEmpty(proof['leftEmptyPaths'], start, index, root, tree.depth, tree.factor)


def verify_absence(proof, key, root, tree):
    if proof['predecessor'] is None and proof['successor'] is None and len(tree):
        return False
    return old.verifyNonMembership(proof, key, root, tree.depth, tree.factor, tree.key_max)


def proof_stats(proof):
    paths = []
    if 'siblings' in proof:
        paths.append(proof['siblings'])
    for name in ('predecessor', 'successor'):
        leaf = proof.get(name)
        if leaf is not None:
            paths.append(leaf['siblings'])
    for name in ('emptyPaths', 'leftEmptyPaths', 'rightEmptyPaths'):
        paths.extend(proof.get(name, []))
    count = sum(len(siblings) for path in paths for siblings in path)
    return {
        'proof_bytes': len(json.dumps(proof, separators=(',', ':'), sort_keys=True).encode('utf-8')),
        'sibling_hashes': count,
        'hash_bytes': count * 32,
        'paths': len(paths),
    }


def measure(row, name, fn, *args):
    start = perf_counter_ns()
    result = fn(*args)
    row[name + '_ns'] = perf_counter_ns() - start
    return result


def record_stats(row, prefix, proof):
    row.update({f'{prefix}_{k}': v for k, v in proof_stats(proof).items()})
    row[f'{prefix}_verified'] = 1


def metrics_fields(prefixes, timings, meta, extra):
    return (meta + [x + '_ns' for x in timings] + [x + '_ms' for x in timings]
            + [f'{p}_{x}' for p in prefixes for x in ('proof_bytes','sibling_hashes','hash_bytes','paths','verified')]
            + extra)


def complete_times(row, timings, total_name):
    for name in timings:
        val = row.get(name + '_ns', '')
        row[name + '_ms'] = val / 1e6 if val != '' else ''
    row[total_name + '_ns'] = sum(row.get(x + '_ns', 0) or 0 for x in timings)
    row[total_name + '_ms'] = row[total_name + '_ns'] / 1e6


TOTAL_FIELDS = [f'total_{kind}_file_{unit}' for kind in ('without', 'with') for unit in ('ns', 'ms')]


def file_totals(row, timings, total_name, exclude_sampling=False):
    """Component sums; file I/O remains measured, not in computational total."""
    complete_times(row, timings, total_name)
    file_ns = sum(row.get(k + '_ns', 0) or 0 for k in ('file_read', 'file_update'))
    sampling = (row.get('key_sampling_ns', 0) or 0) if exclude_sampling else 0
    without = row[total_name + '_ns'] - file_ns - sampling
    with_file = without + file_ns
    for name, value in (('total_without_file', without), ('total_with_file', with_file), (total_name, without)):
        row[name + '_ns'] = value
        row[name + '_ms'] = value / 1e6


class RecordFile:
    """Build a compact rank-to-byte-offset index once, outside trial timings."""
    def __init__(self, source, count, resources):
        self.handle = resources.enter_context(source.open('rb'))
        self.offsets = array('Q')
        while True:
            offset = self.handle.tell()
            raw = self.handle.readline()
            if not raw:
                break
            self.offsets.append(offset)
        require(len(self.offsets) == count, 'JSONL index count mismatch')

    def read(self, ranks):
        values = []
        for rank in ranks:
            self.handle.seek(self.offsets[rank])
            values.append(json.loads(self.handle.readline()))
        return values


def arguments(op):
    p = argparse.ArgumentParser(description=f'Merkle {op.upper()} benchmark')
    p.add_argument('--fanout', type=int, choices=[5, 6, 7], required=True)
    p.add_argument('--depth', type=int, choices=[3, 6, 9], required=True)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--csv', type=Path, required=True)
    p.add_argument('--seed', type=int)
    p.add_argument('--pilot', action='store_true', help='10 correctness trials, separate from production')
    if op == 'update':
        p.add_argument('--batch', type=int, choices=[1, 2, 3, 4])
    args = p.parse_args()
    args.configuration = f'{args.fanout}_{args.depth}'
    if args.seed is None:
        args.seed = (4100000 if op == 'read' else 5100000) + args.fanout*10000 + args.depth*100
    if op == 'update':
        require(not (args.pilot and args.batch is not None),
                'Pilot and batch are mutually exclusive')
    args.source = args.source.resolve()
    args.csv = args.csv.resolve()
    require(args.source not in args.csv.parents, 'Results must not be written in baseline folder')
    require(not args.csv.exists() and not args.csv.with_suffix('.summary.json').exists(), 'Output exists; refusing overwrite')
    args.csv.parent.mkdir(parents=True, exist_ok=True)
    return args


def summary_file(args, summary):
    with args.csv.with_suffix('.summary.json').open('x', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write('\n')
