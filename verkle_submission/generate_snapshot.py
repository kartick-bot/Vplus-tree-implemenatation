#!/usr/bin/env python3
"""Generate a Verkle tree snapshot."""
from __future__ import annotations

import argparse
import bisect
import fcntl
import hashlib
import json
import os
import pickle
import secrets
import shutil
import struct
import time
from pathlib import Path

import numpy as np
import verkle_core as vk
from py_arkworks_bls12381 import G1Point, G2Point, Scalar

FORMAT = 'verkle-disk-v2-key100'
BATCH = 25000
NODE_HEADER = struct.Struct('<I')
OFFSET = struct.Struct('<Q')


def atomic_json(path, value):
    tmp = path.with_name(path.name + '.tmp')
    with tmp.open('w', encoding='utf8') as f:
        json.dump(value, f, indent=2, ensure_ascii=False)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def write_numpy(path, array):
    tmp = path.with_name(path.name + '.tmp')
    with tmp.open('wb') as f:
        array.tofile(f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def file_hash(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            block = f.read(8 << 20)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def read_u32(path, count):
    assert path.stat().st_size == count * 4, f'Incorrect length: {path}'
    return np.memmap(path, mode='r', dtype='<u4', shape=(count,))


KEY_DTYPE = np.dtype([('hi', '<u8'), ('lo', '<u8')])


def sample_key_limbs(rng, count):
    """Uniform distinct keys; preserve the original 16-byte format."""

    if not 0 <= count <= vk.KEY_MAX:
        raise ValueError("Invalid key sample size")

    result = np.empty(count, dtype=KEY_DTYPE)

    result['hi'] = 0

    result['lo'] = rng.choice(
        vk.KEY_MAX,
        size=count,
        replace=False
    ).astype(np.uint64, copy=False)

    result['lo'] += np.uint64(1)

    return result


def strict_key_order(data):
    h, l = data['hi'], data['lo']
    return bool(np.all((h[1:] > h[:-1]) | ((h[1:] == h[:-1]) & (l[1:] > l[:-1]))))


class DiskKeys100:
    def __init__(self, path, count):
        assert path.stat().st_size == count * KEY_DTYPE.itemsize, f'Incorrect length: {path}'
        self.data = np.memmap(path, mode='r', dtype=KEY_DTYPE, shape=(count,))

    def __len__(self):
        return len(self.data)

    def __getitem__(self, rank):
        row = self.data[rank]
        return (int(row['hi']) << 64) | int(row['lo'])


def create_sampling(stage, n, count, seed):
    """Uniform unique keys in the configured universe, retaining draw order."""
    print('Sampling random occupied physical indices and uniform unique keys...', flush=True)
    rng = np.random.default_rng(seed)
    sampled_positions = rng.choice(n, size=count, replace=False).astype('<u4', copy=False)
    sampled_keys = sample_key_limbs(rng, count)

    order = np.argsort(
        sampled_keys,
        order=['hi', 'lo'],
        kind='quicksort'
    )

    sorted_keys = sampled_keys[order].copy()

    sorted_positions = np.sort(sampled_positions).astype('<u4', copy=False)
    assert len(sorted_positions) == count and int(sorted_positions[-1]) < n
    assert not np.any(sorted_positions[1:] == sorted_positions[:-1])
    assert strict_key_order(sorted_keys)
    write_numpy(stage / 'sampled_positions.u4', sampled_positions)
    write_numpy(stage / 'sampled_keys.u16', sampled_keys)
    write_numpy(stage / 'occupied_positions.u4', sorted_positions)
    write_numpy(stage / 'occupied_keys.u16', sorted_keys)
    del sampled_positions, sampled_keys, sorted_positions, sorted_keys, order


def generate_public_srs():
    tau = secrets.randbelow(vk.R - 1) + 1
    base_g1, base_g2 = G1Point(), G2Point()
    g1 = []
    t = 1
    for _ in range(vk.FANOUT):
        g1.append(base_g1 * Scalar(t))
        t = (t * tau) % vk.R
    g2 = [base_g2, base_g2 * Scalar(tau)]
    public_g1 = [p.to_compressed_bytes() for p in g1]
    public_g2 = [p.to_compressed_bytes() for p in g2]
    vk.pairing_context(public_g1, public_g2)  # real PyArkworks SRS pairing checks
    return public_g1, public_g2


def initialize(stage, args):
    if stage.exists() and (stage / 'checkpoint.json').exists():
        if not args.resume:
            raise RuntimeError(f'Partial snapshot exists: {stage} (supply --resume)')
        meta = json.loads((stage / 'checkpoint.json').read_text())
        for field, expected in [('fanout', args.fanout), ('depth', args.depth),
                                ('seed', args.seed), ('format', FORMAT),
                                ('key_universe_max', vk.KEY_MAX), ('key_encoding_bytes', vk.KEY_BYTES)]:
            if meta[field] != expected:
                raise RuntimeError(f'Existing partial snapshot has different {field}')
        return meta
    if stage.exists() and any(stage.iterdir()):
        raise RuntimeError(f'Unrecognized nonempty stage; refusing to overwrite: {stage}')
    stage.mkdir(parents=True, exist_ok=True)
    n = args.fanout ** args.depth
    occupied = (4 * n) // 5
    create_sampling(stage, n, occupied, args.seed)
    public_g1, public_g2 = generate_public_srs()
    meta = {
        'format': FORMAT, 'fanout': args.fanout, 'depth': args.depth,
        'capacity': n, 'occupied_count': occupied, 'empty_count': n - occupied,
        'seed': args.seed,
        'positions_sampling': 'numpy.random.Generator.choice(capacity, size=occupied, replace=False)',
        'keys_sampling': 'uniform PCG64 choice without replacement from [1, key_universe_max]',
        'key_universe_max': vk.KEY_MAX, 'key_encoding_bytes': vk.KEY_BYTES,
        'placement': 'ascending independent sampled keys mapped to ascending sampled occupied positions',
        'srs_g1_hex': [v.hex() for v in public_g1],
        'srs_g2_hex': [v.hex() for v in public_g2],
        'completed_levels': [], 'validated': False,
    }
    atomic_json(stage / 'checkpoint.json', meta)
    return meta


def level_paths(stage, level):
    stem = stage / f'level_{level:02d}'
    return stem.with_suffix('.nodes.bin'), stem.with_suffix('.offsets.u8'), stem.with_suffix('.commitments.g1'), stem.with_suffix('.progress.json')


def fsync_files(handles):
    for f in handles:
        f.flush()
        os.fsync(f.fileno())


def build_level(stage, meta, level, g1, positions, keys, batch):
    fanout, capacity = meta['fanout'], meta['capacity']
    count = capacity // (fanout ** (level + 1))
    nodes_path, offsets_path, comm_path, progress_path = level_paths(stage, level)
    if level in meta['completed_levels']:
        assert offsets_path.stat().st_size == count * 8
        assert comm_path.stat().st_size == count * 48
        print(f'Level {level} already checkpointed: {count:,} nodes', flush=True)
        return
    progress = json.loads(progress_path.read_text()) if progress_path.exists() else {'count': 0, 'node_bytes': 0}
    done = int(progress['count'])
    if not 0 <= done <= count:
        raise RuntimeError('Invalid checkpoint count')
    for path, size in [(nodes_path, int(progress['node_bytes'])),
                       (offsets_path, done * 8), (comm_path, done * 48)]:
        if not path.exists():
            if size:
                raise RuntimeError(f'Missing checkpoint file {path}')
            path.touch()
        if path.stat().st_size < size:
            raise RuntimeError(f'Truncated checkpoint file {path}')
        with path.open('r+b') as f:
            f.truncate(size)  # remove any uncommitted trailing records
    start_time = time.monotonic()
    print(f'Level {level}: {count:,} polynomial commitments, resume from {done:,}', flush=True)
    # Leaf values are calculated sequentially from persistent sorted arrays.
    rank = int(np.searchsorted(positions, done * fanout)) if level == 0 else None
    prev = None
    if level:
        prev_commits = level_paths(stage, level - 1)[2]
        prev = prev_commits.open('rb', buffering=1 << 20)
        prev.seek(done * fanout * 48)  # resume from the correct parent input
    try:
        with nodes_path.open('ab', buffering=4 << 20) as nodes_f, \
             offsets_path.open('ab', buffering=1 << 20) as offsets_f, \
             comm_path.open('ab', buffering=1 << 20) as comm_f:
            for group in range(done, count):
                start = group * fanout
                if level == 0:
                    ys = []
                    for index in range(start, start + fanout):
                        if rank < len(positions) and int(positions[rank]) == index:
                            key = int(keys[rank])
                            ys.append(vk.record_to_field(key, vk.state_line(key, index)))
                            rank += 1
                        else:
                            ys.append(0)
                    children = None
                else:
                    chunk = prev.read(48 * fanout)
                    if len(chunk) != 48 * fanout:
                        raise RuntimeError(f'Previous level is truncated at {level}/{group}')
                    commits = [chunk[i:i+48] for i in range(0, len(chunk), 48)]
                    ys = [vk.commitment_to_field(c) for c in commits]
                    children = [{'commitment': c} for c in commits]
                node = vk.make_node(level, group, ys, g1, children)
                raw = pickle.dumps(node, protocol=pickle.HIGHEST_PROTOCOL)
                if len(raw) >= 2**32:
                    raise RuntimeError('Unexpectedly large node')
                offsets_f.write(OFFSET.pack(nodes_f.tell()))
                nodes_f.write(NODE_HEADER.pack(len(raw)))
                nodes_f.write(raw)
                comm_f.write(node['commitment'])
                if (group + 1) % batch == 0 or group + 1 == count:
                    fsync_files([nodes_f, offsets_f, comm_f])
                    atomic_json(progress_path, {'count': group + 1, 'node_bytes': nodes_f.tell()})
                    print(f'  level {level}: {group+1:,}/{count:,}, elapsed {time.monotonic()-start_time:.1f}s', flush=True)
    finally:
        if prev is not None:
            prev.close()
    meta['completed_levels'].append(level)
    atomic_json(stage / 'checkpoint.json', meta)
    print(f'Level {level} done ({time.monotonic()-start_time:.1f}s)', flush=True)


class DiskLevel:
    """Random-access single-node reader, not a materialized node list."""
    def __init__(self, stage, level, count):
        self.nodes_path, self.offsets_path, self.commits_path, _ = level_paths(stage, level)
        self.count = count
        assert self.offsets_path.stat().st_size == count * 8
        assert self.commits_path.stat().st_size == count * 48
        self.offsets = np.memmap(self.offsets_path, dtype='<u8', mode='r', shape=(count,))
        self.f = self.nodes_path.open('rb')

    def __getitem__(self, i):
        if not 0 <= i < self.count:
            raise IndexError(i)
        self.f.seek(int(self.offsets[i]))
        length_buf = self.f.read(4)
        if len(length_buf) != 4:
            raise RuntimeError('Truncated node header')
        size, = NODE_HEADER.unpack(length_buf)
        raw = self.f.read(size)
        if len(raw) != size:
            raise RuntimeError('Truncated node payload')
        return pickle.loads(raw)  # trusted local snapshot only

    def __len__(self):
        return self.count

    def close(self):
        self.f.close()


class DiskSlots:
    def __init__(self, positions, keys):
        self.positions, self.keys = positions, keys

    def __getitem__(self, index):
        rank = int(np.searchsorted(self.positions, index))
        if rank < len(self.positions) and int(self.positions[rank]) == index:
            return {'key': int(self.keys[rank]), 'jsonl_line': rank}
        return 0


class DiskStates:
    def __init__(self, positions, keys):
        self.positions, self.keys = positions, keys

    def __getitem__(self, rank):
        return vk.state_line(int(self.keys[rank]), int(self.positions[rank]))


def sampled_pairing_audit(stage, meta, positions, keys):
    print('Performing genuine PyArkworks bilinear pairing checks on six persisted paths...', flush=True)
    fanout, depth = meta['fanout'], meta['depth']
    public_g1 = [bytes.fromhex(x) for x in meta['srs_g1_hex']]
    public_g2 = [bytes.fromhex(x) for x in meta['srs_g2_hex']]
    ctx = vk.pairing_context(public_g1, public_g2)
    levels = [DiskLevel(stage, level, meta['capacity'] // fanout ** (level + 1))
              for level in range(depth - 1)]
    top_path = level_paths(stage, depth - 2)[2]
    with top_path.open('rb') as f:
        top = f.read()
    if len(top) != fanout * 48:
        raise RuntimeError('Top level commitment size does not match fanout')
    root = {'fanout': fanout, 'depth': depth, 'root_type': 'ordered_child_commitments',
            'children': [top[i:i+48].hex() for i in range(0, len(top), 48)]}
    atomic_json(stage / f'root_record_{fanout}_{depth}.json', root)
    assert int(positions[0]) >= 0 and int(positions[-1]) < meta['capacity']
    assert np.all(positions[1:] > positions[:-1])
    assert strict_key_order(keys.data)
    assert 1 <= keys[0] <= keys[-1] <= vk.KEY_MAX
    indices = [int(positions[0]), int(positions[len(positions)//2]), int(positions[-1])]
    empty = []
    for candidate in [0, meta['capacity']//2, meta['capacity']-1]:
        idx = candidate
        while idx < meta['capacity'] and DiskSlots(positions, keys)[idx] != 0:
            idx += 1
        if idx >= meta['capacity']:
            idx = candidate
            while idx >= 0 and DiskSlots(positions, keys)[idx] != 0:
                idx -= 1
        if idx < 0:
            raise RuntimeError('Could not locate empty position')
        empty.append(idx)
    layout = {'capacity': meta['capacity'], 'slots': DiskSlots(positions, keys)}
    states = DiskStates(positions, keys)
    try:
        for idx, zero in [(i, False) for i in indices] + [(i, True) for i in empty]:
            proof = vk.build_path(layout, states, levels, idx, ctx, empty=zero)
            assert vk.verify_path(proof, root, ctx) == depth - 1
    finally:
        for level in levels:
            level.close()
    print('Real pairing-verified member and empty-slot paths: PASS (6/6)', flush=True)
    return root


def write_json_ints(f, data):
    first = True
    for number in data:
        if not first:
            f.write(',')
        first = False
        f.write(str(int(number)))


def make_human_files(stage, meta, positions, keys):
    """Write complete JSON/JSONL/index lists by streaming (no giant Python dicts)."""
    fanout, depth, n, count = (meta[k] for k in ('fanout', 'depth', 'capacity', 'occupied_count'))
    suffix = f'{fanout}_{depth}'
    layout_path = stage / f'leaf_layout_{suffix}.json'
    states_path = stage / f'leaf_values_{suffix}.jsonl'
    indices_path = stage / f'indices_{suffix}.json'
    report_path = stage / f'leaf_index_report_{suffix}.txt'
    manifest_path = stage / f'sampling_manifest_{suffix}.json'
    if all(p.exists() for p in [layout_path, states_path, indices_path, report_path, manifest_path]):
        return
    # Write files to .tmp first so partial outputs are never treated as final.
    print('Persisting complete JSON layout, JSONL states, occupancy lists, and index report...', flush=True)
    tmp = lambda p: p.with_name(p.name + '.tmp')
    for path in [layout_path, states_path, indices_path, report_path, manifest_path]:
        if tmp(path).exists():
            tmp(path).unlink()  # incomplete reports are reproducibly regenerated
    with tmp(layout_path).open('w', encoding='utf8', buffering=1 << 20) as layout, \
         tmp(states_path).open('w', encoding='utf8', buffering=1 << 20) as states, \
         tmp(report_path).open('w', encoding='utf8', buffering=1 << 20) as report, \
         tmp(indices_path).open('w', encoding='utf8', buffering=1 << 20) as indices:
        layout.write(json.dumps({'branching_factor': fanout, 'depth': depth, 'capacity': n,
                'occupied_count': count, 'empty_count': n - count, 'seed': meta['seed'],
                'key_universe_max': vk.KEY_MAX, 'key_encoding_bytes': vk.KEY_BYTES,
                'jsonl_file': states_path.name, 'source_snapshot': 'fresh_disk_snapshot'},
                separators=(',', ':'))[:-1] + ',"slots":[')
        indices.write('{"fanout":'+str(fanout)+',"depth":'+str(depth)+',"capacity":'+str(n)+
                      ',"occupied_count":'+str(count)+',"empty_count":'+str(n-count)+
                      ',"occupied_indices":[')
        write_json_ints(indices, positions)
        indices.write('],"empty_indices":[')
        rank = 0
        first_empty = True
        for i in range(n):
            if i:
                layout.write(',')
            if rank < count and int(positions[rank]) == i:
                key = int(keys[rank])
                layout.write('{"key":' + str(key) + ',"jsonl_line":' + str(rank) + '}')
                state = vk.state_line(key, i)
                states.write(json.dumps(state, ensure_ascii=False) + '\n')
                report.write(f'{i}: occupied | key={key} | state={state}\n')
                rank += 1
            else:
                layout.write('0')
                report.write(f'{i}: empty | value=0\n')
                if not first_empty:
                    indices.write(',')
                indices.write(str(i))
                first_empty = False
            if i and i % 1_000_000 == 0:
                print(f'  serialized positions {i:,}/{n:,}', flush=True)
        assert rank == count
        indices.write(']}\n')
        layout.write('],"key_to_index":{')
        for rank in range(count):
            if rank:
                layout.write(',')
            layout.write('"'+str(int(keys[rank]))+'":'+str(int(positions[rank])))
        layout.write('}}\n')
    for p in [layout_path, states_path, report_path, indices_path]:
        os.replace(tmp(p), p)
    manifest = {
        'format': FORMAT, 'fanout': fanout, 'depth': depth, 'capacity': n,
        'random_seed': meta['seed'], 'occupied_count': count, 'empty_count': n-count,
        'occupied_target_fraction': 0.8,
        'key_universe_max': vk.KEY_MAX, 'key_encoding_bytes': vk.KEY_BYTES,
        'sampling_method': meta['positions_sampling'], 'key_sampling_method': meta['keys_sampling'],
        'placement_rule': meta['placement'],
        'indices_in_sampled_order_file': 'sampled_positions.u4',
        'keys_in_sampled_order_file': 'sampled_keys.u16',
        'sorted_indices_file': 'occupied_positions.u4',
        'sorted_keys_file': 'occupied_keys.u16',
        'sampling_order_binary_types': {'indices': 'little-endian uint32', 'keys': '16-byte record: high uint64 LE, then low uint64 LE'},
        'note': 'Complete lists are in indices JSON; original unsorted sampling orders in binary files.',
    }
    atomic_json(manifest_path, manifest)
    print('All human-readable snapshot reports: SAVED', flush=True)


def finalize(stage, finished, meta, root):
    fanout, depth = meta['fanout'], meta['depth']
    paths = [stage / f'level_{i:02d}.commitments.g1' for i in range(depth-1)]
    level_summaries = []
    for i in range(depth - 1):
        nodes, offsets, commitments, progress = level_paths(stage, i)
        expected = meta['capacity'] // fanout ** (i+1)
        if json.loads(progress.read_text())['count'] != expected:
            raise RuntimeError(f'Level {i} was not completely checkpointed')
        if offsets.stat().st_size != expected * 8 or commitments.stat().st_size != expected * 48:
            raise RuntimeError(f'Level {i} size mismatch')
        level_summaries.append({'level': i, 'node_count': expected,
                 'nodes_file': nodes.name, 'offsets_file': offsets.name,
                 'commitments_file': commitments.name,
                 'nodes_sha256': file_hash(nodes),
                 'offsets_sha256': file_hash(offsets),
                 'commitments_sha256': file_hash(commitments)})
    tree = {'format': FORMAT, 'fanout': fanout, 'depth': depth,
            'capacity': meta['capacity'], 'occupied_count': meta['occupied_count'],
            'key_universe_max': vk.KEY_MAX, 'key_encoding_bytes': vk.KEY_BYTES,
            'layout_file': f'leaf_layout_{fanout}_{depth}.json',
            'jsonl_file': f'leaf_values_{fanout}_{depth}.jsonl',
            'indices_file': f'indices_{fanout}_{depth}.json',
            'sampling_manifest_file': f'sampling_manifest_{fanout}_{depth}.json',
            'levels': level_summaries,
            'root': root, 'srs_g1_hex': meta['srs_g1_hex'],
            'srs_g2_hex': meta['srs_g2_hex'],
            'loadable_by_legacy_dense_insert': False}
    atomic_json(stage / f'verkle_tree_{fanout}_{depth}.json', tree)
    meta['validated'] = True
    atomic_json(stage / 'checkpoint.json', meta)
    if finished.exists():
        raise FileExistsError(f'Refusing to replace existing snapshot: {finished}')
    os.rename(stage, finished)  # stage and final live in same Gojiro NFS directory
    print(f'COMPLETE SNAPSHOT: {fanout}^{depth}', flush=True)
    print(f'Output: {finished}', flush=True)
    print(f'80% randomly scattered: {meta["occupied_count"]:,}/{meta["capacity"]:,}', flush=True)
    print(f'Leaf commitments: {meta["capacity"]//fanout:,}', flush=True)
    print(f'Total commitments: {sum(meta["capacity"]//fanout**j for j in range(1,depth)):,}', flush=True)
    print('Full occupied/empty lists in indices JSON; per-index details in TXT.', flush=True)
    print('PyArkworks pairing-verified sample proofs: PASS', flush=True)
    print('Format: disk-v2-key100; INSERT requires disk-aware reader', flush=True)


def main():
    p = argparse.ArgumentParser(description='Disk-backed, resumable PyArkworks Verkle snapshot builder')
    p.add_argument('--fanout', type=int, required=True)
    p.add_argument('--depth', type=int, required=True)
    p.add_argument('--seed', type=int, default=2027)
    p.add_argument('--output-root', type=Path, required=True)
    p.add_argument('--resume', action='store_true', help='Resume a stopped partial snapshot')
    p.add_argument('--batch', type=int, default=BATCH)
    p.add_argument('--allow-small-test', action='store_true', help='Permit 5^3 or 6^4 smoke tests')
    args = p.parse_args()
    import sys
    from importlib.metadata import version
    if sys.flags.optimize != 0 or version("py-arkworks-bls12381") != "0.5.0" or np.__version__ != "2.2.2":
        p.error("Use the pinned dependencies and Python without -O")
    if not (args.fanout in (5, 6, 7) and args.depth in (6, 9)) and not args.allow_small_test:
        p.error('Production mode supports fanout 5, 6, 7 and depth 6, 9 only; --allow-small-test for smoke tests')
    if args.batch < 1:
        p.error('--batch must be >= 1')
    vk.configure_tree(args.fanout)
    vk.configure_key_universe(args.fanout ** args.depth)
    root = args.output_root.resolve()
    if not root.is_dir():
        p.error(f'Missing shared output root: {root}')
    folder = root / f'{args.fanout}_{args.depth}'
    if not folder.is_dir():
        p.error(f'Missing configuration folder (do not create automatically): {folder}')
    done_path = folder / f'snapshot_{args.fanout}_{args.depth}_001'
    stage = folder / f'.snapshot_{args.fanout}_{args.depth}_001.partial'
    if done_path.exists():
        p.error(f'Snapshot already exists; refusing overwrite: {done_path}')
    # Per-configuration lock held for the full process lifetime.
    lockfile = folder / '.snapshot_disk.lock'
    with lockfile.open('a+') as lfd:
        try:
            fcntl.flock(lfd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            p.error(f'Snapshot generator already active for {folder}')
        meta = initialize(stage, args)
        positions = read_u32(stage / 'occupied_positions.u4', meta['occupied_count'])
        keys = DiskKeys100(stage / 'occupied_keys.u16', meta['occupied_count'])
        assert len(positions) == meta['occupied_count']
        assert len(keys) == meta['occupied_count']
        g1 = vk.public_srs([bytes.fromhex(x) for x in meta['srs_g1_hex']])
        vk.pairing_context([bytes.fromhex(x) for x in meta['srs_g1_hex']],
                           [bytes.fromhex(x) for x in meta['srs_g2_hex']])
        print(f'KEY UNIVERSE: [1, {vk.KEY_MAX}]; encoding: {vk.KEY_BYTES} bytes', flush=True)
        print(f'BUILD {args.fanout}^{args.depth}: {meta["occupied_count"]:,} occupied, '
              f'{meta["empty_count"]:,} empty; real PyArkworks', flush=True)
        for level in range(args.depth - 1):
            build_level(stage, meta, level, g1, positions, keys, args.batch)
        root_record = sampled_pairing_audit(stage, meta, positions, keys)
        make_human_files(stage, meta, positions, keys)
        finalize(stage, done_path, meta, root_record)


if __name__ == '__main__':
    main()
