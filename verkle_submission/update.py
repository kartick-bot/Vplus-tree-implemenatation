#!/usr/bin/env python3
"""Verkle tree UPDATE operations."""
import argparse
import csv
import gc
import bisect
import hashlib
import json
import os
import random
import socket
import sys
from collections import Counter
from itertools import zip_longest
from pathlib import Path
from time import perf_counter_ns as clock
from importlib.metadata import version

SUFFIX = ' | updated'
TIMINGS = ('key_sampling_ns', 'search_ns', 'pre_membership_compute_ns',
           'pre_membership_verify_ns', 'file_update_ns', 'commitment_update_ns',
           'post_membership_compute_ns', 'post_membership_verify_ns')

def require(ok, message):
    if not ok:
        raise AssertionError(message)

def measure(fn, *args):
    t = clock()
    result = fn(*args)
    return result, clock() - t

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def sample_key(keys, rng, selected):
    while True:
        key = int(keys[rng.randrange(len(keys))])
        if key not in selected:
            selected.add(key)
            return key

def rewrite_jsonl(original, working, rank, old, new, count):
    # Identical timed full-file streaming rewrite in both implementations.
    # Preserve unrelated record bytes; no baseline write or trial chaining.
    temp = working.with_suffix('.tmp')
    require(not working.exists() and not temp.exists(), 'Working file exists')
    changed = lines = 0
    try:
        with original.open('rb') as src, temp.open('xb') as dst:
            for i, raw in enumerate(src):
                record = json.loads(raw)
                if i == rank:
                    require(record == old, 'Wrong original record')
                    dst.write((json.dumps(new, ensure_ascii=False) + '\n').encode('utf-8'))
                    changed += 1
                else:
                    dst.write(raw)
                lines += 1
            require(changed == 1 and lines == count, 'Wrong JSONL record count')
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(temp, working)
    finally:
        if temp.exists():
            temp.unlink()
    return lines

def audit_jsonl(original, working, rank, old, new, count):
    changed = lines = 0
    with original.open('rb') as a, working.open('rb') as b:
        for i, (before, after) in enumerate(zip_longest(a, b)):
            require(before is not None and after is not None, 'Different JSONL lengths')
            if i == rank:
                require(json.loads(before) == old and json.loads(after) == new and before != after,
                        'Updated JSONL record mismatch')
                changed += 1
            else:
                require(before == after, 'Unrelated JSONL record changed')
            lines += 1
    require(changed == 1 and lines == count, 'JSONL audit failed')

def root_text(root):
    return root.hex() if isinstance(root, bytes) else json.dumps(root, sort_keys=True, separators=(',', ':'))

def expect_rejected(fn, *args):
    try:
        fn(*args)
    except (AssertionError, ValueError):
        return
    raise AssertionError('Incorrect proof accepted')

class Implementation:
    structure = 'Verkle'
    search_type = 'binary'

    def __init__(self, source, *, full_audit=True):
        import verkle_core as vk
        self.vk = vk
        self.source = source
        self.data = vk.load_source(source, full_audit=full_audit)
        self.layout, self.states, self.levels = (self.data[k] for k in ('layout', 'states', 'levels'))
        self.keys = self.data['keys']
        self.baseline_root = self.data['root']
        self.ctx = vk.pairing_context(self.data['srs_g1'], self.data['srs_g2'])
        self.srs = self.data['srs']
        self.fanout = vk.FANOUT
        self.depth = self.baseline_root['depth']
        self.configuration = f'{self.fanout}_{self.depth}'
        self.jsonl = source / f'leaf_values_{self.configuration}.jsonl'
        self.full_audit = full_audit
        self.undo = []
        self.undo_value = None
        require(self.jsonl.is_file(), 'Missing JSONL')
        require(len(self.keys) == 4 * self.layout['capacity'] // 5, 'Invalid occupancy')

    def search(self, key):
        rank, _ = self.vk.binary_search_trace(self.keys, key)
        require(rank < len(self.keys) and self.keys[rank] == key, 'Missing key')
        index, slot = self.data['occupied'][rank]
        require(slot['key'] == key, 'Wrong slot')
        return index

    def records(self, index, key):
        slot = self.layout['slots'][index]
        rank = slot['jsonl_line']
        old = self.states[rank]
        require(slot['key'] == key and old == self.vk.state_line(key, index), 'Wrong original record')
        new = old + SUFFIX
        return rank, index, old, new, old, new

    def membership(self, index):
        return self.vk.build_path(self.layout, self.states, self.levels, index, self.ctx)

    def verify(self, proof, key, index, value, root, original):
        vk = self.vk
        require(proof['type'] == 'member' and proof['key'] == key and proof['index'] == index
                and proof['state'] == value, 'Incorrect requested record')
        if original:
            return vk.verify_path(proof, root, self.ctx)
        # Existing verifier assumes the synthetic original value; UPDATE binds
        # the requested new payload explicitly, retaining the opening checks.
        require(1 <= key <= vk.KEY_MAX and 0 <= index < self.layout['capacity'], 'Invalid key/index')
        require(root['root_type'] == 'ordered_child_commitments' and root['fanout'] == self.fanout
                and root['depth'] == self.depth and len(root['children']) == self.fanout, 'Invalid root')
        require(len(proof['steps']) == self.depth - 1, 'Invalid path length')
        expected = vk.record_to_field(key, value)
        pos = index
        for step in proof['steps']:
            c = vk.verify_opening(step, pos, expected, self.ctx)
            expected = vk.commitment_to_field(c)
            pos //= self.fanout
        require(proof['steps'][-1]['commitment'] == root['children'][pos], 'Root binding failed')
        return len(proof['steps'])

    def proof_metrics(self, prefix, proof, checks):
        require(checks == len(proof['steps']), 'Wrong opening count')
        return {f'{prefix}_membership_proof_bytes': self.vk.benchmark_json_bytes(proof),
                f'{prefix}_membership_g1_bytes': sum(len(bytes.fromhex(s['commitment'])) + len(bytes.fromhex(s['witness'])) for s in proof['steps']),
                f'{prefix}_membership_kzg_checks': checks,
                f'{prefix}_membership_pairing_evaluations': 2 * checks}

    def apply(self, index, value):
        vk = self.vk
        require(not self.undo and self.undo_value is None, 'Unrestored baseline')
        rank = self.layout['slots'][index]['jsonl_line']
        self.undo_value = (rank, self.states[rank])
        self.states[rank] = value
        pos = index
        for level, nodes in enumerate(self.levels):
            group = pos // self.fanout
            start = group * self.fanout
            self.undo.append((level, group, nodes[group]))
            if level == 0:
                children = None
                ys = [0 if s == 0 else vk.record_to_field(s['key'], self.states[s['jsonl_line']])
                      for s in self.layout['slots'][start:start+self.fanout]]
            else:
                children = self.levels[level-1][start:start+self.fanout]
                ys = [vk.commitment_to_field(n['commitment']) for n in children]
            nodes[group] = vk.make_node(level, group, ys, self.srs, children)
            pos = group
        root = dict(self.baseline_root, children=[n['commitment'].hex() for n in self.levels[-1]])
        require(len(self.undo) == self.depth - 1, 'Wrong number of affected nodes')
        return root, len(self.undo)

    def audit_updated(self, index, root, pilot):
        vk = self.vk
        pos = index
        for level, group, old in self.undo:
            require(group == pos // self.fanout, 'Wrong update path')
            node = self.levels[level][group]
            # Exactly one evaluation changes in each affected polynomial.
            for x in node['xs']:
                a, b = vk.evaluate(old['coeffs'], x), vk.evaluate(node['coeffs'], x)
                require((a != b) == (x == pos), 'Unexpected change to polynomial evaluation')
            require(node['commitment'] != old['commitment'], 'Unchanged affected commitment')
            pos = group
        require(sum(a != b for a,b in zip(root['children'], self.baseline_root['children'])) == 1, 'Wrong root changes')
        if pilot:
            vk.validate_levels(self.layout, self.states, self.levels, self.srs, root)

    def rollback(self):
        for level, group, old in reversed(self.undo):
            self.levels[level][group] = old
            require(self.levels[level][group] is old, 'Rollback failed')
        self.undo.clear()
        if self.undo_value is not None:
            rank, old = self.undo_value
            self.states[rank] = old
            self.undo_value = None
        require([n['commitment'].hex() for n in self.levels[-1]] == self.baseline_root['children'], 'Root rollback failed')

    def locate(self, key):
        index = self.search(key)
        rank = bisect.bisect_left(self.keys, key)
        require(self.data['occupied'][rank][0] == index, 'Search mismatch')
        pred = self.data['occupied'][rank-1][0] if rank else None
        return index, rank, pred

    def prove(self, index, pred):
        return self.vk.build_predecessor_bundle(self.layout, self.states, self.levels, index, pred, self.ctx)

    def verify_bundle(self, bundle, key, index, value, root, original):
        member, pred, gaps = bundle
        return self.verify(member, key, index, value, root, original) + self.vk.verify_predecessor(member, pred, gaps, key, index, root, self.ctx)

    def final_audit(self):
        require(not self.undo and self.undo_value is None, 'Pending rollback')
        if self.full_audit:
            self.vk.validate_levels(self.layout, self.states, self.levels, self.srs, self.baseline_root)
        require({p.name: digest(p) for p in sorted(self.source.iterdir()) if p.is_file()} == self.data['source_hashes'], 'Original snapshot changed')

def bundle_metrics(impl, prefix, proof, checks):
    member, pred, gaps = proof
    paths = [member] + ([pred] if pred is not None else []) + gaps
    require(checks == sum(len(p['steps']) for p in paths), 'Wrong opening count')
    return {f'{prefix}_membership_proof_bytes': impl.vk.benchmark_json_bytes(proof),
            f'{prefix}_membership_g1_bytes': 96 * checks,
            f'{prefix}_membership_witness_bytes': 48 * checks,
            f'{prefix}_membership_paths': len(paths),
            f'{prefix}_membership_kzg_checks': checks,
            f'{prefix}_membership_pairing_evaluations': 2 * checks}


def run_trial(impl, iteration, rng, selected, working, pilot, *, replay=None, measure_file=True):
    row = {'iteration': iteration, 'configuration': impl.configuration,
           'structure': impl.structure, 'host': socket.gethostname(), 'search_type': impl.search_type}
    if replay is None:
        key, row['key_sampling_ns'] = measure(sample_key, impl.keys, rng, selected)
    else:
        key = int(replay['query_key'])
        require(key not in selected, 'Duplicate replay key')
        selected.add(key)
        row['key_sampling_ns'] = 0
        row['iteration'] = int(replay['iteration'])
    row['query_key'] = key
    (location, _, pred), row['search_ns'] = measure(impl.locate, key)
    rank, label, old, new, old_value, new_value = impl.records(location, key)
    row.update(record_rank=rank, dataset_label=label, old_value=old_value, new_value=new_value)
    old_root = impl.baseline_root
    row['old_root'] = root_text(old_root)
    pre, row['pre_membership_compute_ns'] = measure(impl.prove, location, pred)
    checks, row['pre_membership_verify_ns'] = measure(impl.verify_bundle, pre, key, location, old_value, old_root, True)
    row.update(bundle_metrics(impl, 'pre', pre, checks))
    try:
        row['file_update_ns'] = 0
        updated, row['commitment_update_ns'] = measure(impl.apply, location, new_value)
        new_root, recomputed = updated
        require(new_root != old_root, 'Root unchanged after value update')
        row['new_root'] = root_text(new_root)
        row['commitments_recomputed'] = recomputed
        post, row['post_membership_compute_ns'] = measure(impl.prove, location, pred)
        checks, row['post_membership_verify_ns'] = measure(impl.verify_bundle, post, key, location, new_value, new_root, False)
        row.update(bundle_metrics(impl, 'post', post, checks))
        if measure_file:
            _, row['file_update_ns'] = measure(rewrite_jsonl, impl.jsonl, working, rank, old, new, len(impl.keys))
        started = clock()
        if measure_file:
            audit_jsonl(impl.jsonl, working, rank, old, new, len(impl.keys))
        impl.audit_updated(location, new_root, pilot)
        # Negative tests outside timers: old/new proof replay and wrong payload.
        if pilot:
            expect_rejected(impl.verify_bundle, pre, key, location, old_value, new_root, True)
            expect_rejected(impl.verify_bundle, post, key, location, new_value, old_root, False)
            expect_rejected(impl.verify_bundle, post, key, location, old_value, new_root, False)
            if pre[1] is not None:
                expect_rejected(impl.verify_bundle, (pre[0], None, pre[2]), key, location, old_value, old_root, True)
            if pre[2]:
                expect_rejected(impl.verify_bundle, (pre[0], pre[1], pre[2][:-1]), key, location, old_value, old_root, True)
        row['audit_ns'] = clock() - started
    finally:
        started = clock()
        impl.rollback()
        if working.exists():
            working.unlink()
        row['restore_ns'] = clock() - started
    row.update(pre_membership_verified=1, post_membership_verified=1,
               all_proofs_verified=1, jsonl_verified=int(measure_file), baseline_restored=1,
               structure_unchanged=1, full_tree_audit=int(pilot))
    row['total_update_ns'] = sum(row[f] for f in TIMINGS)
    row['total_without_file_ns'] = row['total_update_ns'] - row['file_update_ns']
    row['total_with_file_ns'] = row['total_update_ns'] if measure_file else None
    row['file_work_measured'] = int(measure_file)
    for f, value in list(row.items()):
        if f.endswith('_ns'):
            row[f[:-3] + '_ms'] = None if value is None else value / 1_000_000
    ref_sample = impl.vk.reference_sampling_ms(replay)
    row['reference_key_sampling_ms'] = ref_sample
    row['derived_without_file_ms'] = (row['total_without_file_ms'] + ref_sample) if ref_sample is not None else row['total_without_file_ms']
    if replay:
        impl.vk.check_replay_fields(replay, row, ('old_root', 'new_root', 'commitments_recomputed', 'record_rank'))
        for ref, actual in (('pre_kzg_checks', 'pre_membership_kzg_checks'), ('post_kzg_checks', 'post_membership_kzg_checks')):
            if replay.get(ref) not in (None, ''):
                require(int(replay[ref]) == row[actual], f'Replay opening mismatch: {ref}')
    return row

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--csv', type=Path, required=True)
    parser.add_argument('--seed', type=int, required=True)
    parser.add_argument('--pilot', action='store_true')
    parser.add_argument('--runs', type=int, default=1000)
    parser.add_argument('--queries-from', type=Path, help='Replay iteration/query_key from archived CSV')
    parser.add_argument('--skip-file-work', action='store_true')
    parser.add_argument('--snapshot-manifest', type=Path, help='Archived source_sha256 JSON for exact snapshot verification')
    parser.add_argument('--skip-full-audit', action='store_true', help='Only for previously fully audited trusted disk snapshots')
    args = parser.parse_args()
    require(sys.flags.optimize == 0, 'Do not run with -O; existing verifiers use assertions')
    require(version('py_arkworks_bls12381') == '0.5.0', 'Wrong Arkworks version')
    source = args.source.resolve()
    output = args.csv.resolve()
    summary = output.with_suffix('.summary.json')
    working = output.with_name(output.stem + '.working.jsonl')
    require(not output.is_relative_to(source), 'Output must be outside source directory')
    for path in (output, summary, working, working.with_suffix('.tmp')):
        require(not path.exists(), f'Refusing overwrite: {path}')
    output.parent.mkdir(parents=True, exist_ok=True)
    t = clock()
    impl = Implementation(source, full_audit=not args.skip_full_audit)
    startup_ns = clock() - t
    impl.vk.check_snapshot_manifest(impl.data, args.snapshot_manifest)
    count = 10 if args.pilot else args.runs
    replay = impl.vk.read_query_csv(args.queries_from, 'query_key', 'iteration') if args.queries_from else None
    if replay is not None:
        require(all(r['configuration'] == impl.configuration for r in replay), 'Replay configuration mismatch')
        count = len(replay)
    require(count > 0, 'Invalid count')
    require(len(impl.keys) >= count, 'Insufficient distinct keys')
    rng = random.Random(args.seed)
    selected = set()
    print(f'{impl.structure} UPDATE | {impl.configuration} | {count} trials | {impl.search_type} search', flush=True)
    first = impl.keys[0]
    idx, _, pred = impl.locate(first)
    require(pred is None, 'First record has predecessor')
    impl.verify_bundle(impl.prove(idx, pred), first, idx, impl.records(idx, first)[-2], impl.baseline_root, True)
    if not args.skip_full_audit:
        gc.collect()
    gc.disable()  # match measured UPDATE replay policy
    with output.open('x', newline='') as f:
        writer = None
        for i in range(1, count + 1):
            row = run_trial(impl, i, rng, selected, working, args.pilot, replay=replay[i-1] if replay else None, measure_file=not args.skip_file_work)
            if writer is None:
                writer = csv.DictWriter(f, fieldnames=list(row))
                writer.writeheader()
            writer.writerow(row)
            f.flush()
            if args.pilot or i <= 3 or i % 25 == 0:
                print(f"{i}/{count} | key {row['query_key']} | commitments {row['commitments_recomputed']} | total {row['total_update_ms']:.6f} ms | PASS", flush=True)
    require(len(selected) == count, 'Duplicate queries')
    impl.final_audit()
    result = dict(structure=impl.structure, configuration=impl.configuration, host=socket.gethostname(),
                  seed=args.seed, completed=count, unique_keys=len(selected), startup_ns=startup_ns,
                  all_proofs_verified=True, snapshot_unchanged=True, root_unchanged_after_rollback=True,
                  jsonl_unchanged=True, independent_trials=True, pilot=args.pilot,
                  repeat_full_crypto_audit=not args.skip_full_audit, file_work_measured=not args.skip_file_work,
                  replay_source=str(args.queries_from) if args.queries_from else None,
                  full_tree_audit_per_trial=args.pilot, negative_tests_per_trial=args.pilot)
    result['source_sha256'] = impl.data['source_hashes']
    result['timings'] = impl.vk.summarize_csv(output, ('total_without_file_ms', 'derived_without_file_ms', 'total_with_file_ms', 'file_update_ms'))
    with summary.open('x') as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))
    print('ALL UPDATE TRIALS: PASS')

if __name__ == '__main__':
    main()
