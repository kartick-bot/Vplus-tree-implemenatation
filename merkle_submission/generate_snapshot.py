#!/usr/bin/env python3
"""Generate an 80%-occupied Merkle snapshot."""

import argparse
import hashlib
import heapq
import json
import pickle
import random
import struct
from array import array
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory


BRANCHING_FACTOR = 5
DEPTH = 3
LEAF_COUNT = BRANCHING_FACTOR ** DEPTH
POPULATED_COUNT = LEAF_COUNT * 4 // 5
NULL_HASH = hashlib.sha256(b'\x03').digest()
REQUESTED_TREES = ((5, 6), (5, 9), (6, 6), (6, 9), (7, 6), (7, 9))
PACKED_THRESHOLD = 1_000_000
KEY_CHUNK_SIZE = 250_000
RECORD = struct.Struct('<IQ')


def keyMaxForCapacity(capacity):
    return 1 << capacity.bit_length()


def hashLeaf(leaf):
    if leaf == 0:
        return NULL_HASH
    key, line = leaf
    payload = key.to_bytes(9, 'big') + line.encode('utf-8')
    return hashlib.sha256(b'\x01' + payload).digest()


def hashChildren(children):
    return hashlib.sha256(b'\x02' + b''.join(children)).digest()


def build_levels(leaves, branchingFactor=BRANCHING_FACTOR):
    """Return digest levels in order from the leaves to the root."""
    levels = [[hashLeaf(leaf) for leaf in leaves]]
    while len(levels[-1]) > 1:
        children = levels[-1]
        parents = [
            hashChildren(children[start:start + branchingFactor])
            for start in range(0, len(children), branchingFactor)
        ]
        levels.append(parents)
    return levels


def create_output_directory(base):
    """Reserve the next numbered directory, including during concurrent runs."""
    base.parent.mkdir(parents=True, exist_ok=True)
    for run in count(1):
        directory = base.with_name(f'{base.name}_{run:03d}')
        try:
            directory.mkdir()
        except FileExistsError:
            continue
        return directory, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=2027, help='base seed (default: 2027)')
    parser.add_argument('--branching-factor', type=int, choices=(5, 6, 7))
    parser.add_argument('--depth', type=int, choices=(3, 6, 9))
    parser.add_argument('--all', action='store_true', help='generate all six requested trees')
    parser.add_argument('--output', type=Path,
                        help='base path for a single tree, or parent directory with --all')
    args = parser.parse_args()
    if args.all and (args.branching_factor is not None or args.depth is not None):
        parser.error('--all cannot be combined with --branching-factor or --depth')
    trees = REQUESTED_TREES if args.all else ((args.branching_factor or 5, args.depth or 3),)
    directory = Path(__file__).resolve().parent
    try:
        for branchingFactor, depth in trees:
            name = f'snapshot_{branchingFactor}_{depth}'
            if args.all:
                outputBase = (args.output or directory) / name
            else:
                outputBase = args.output or directory / name
            generate_snapshot(outputBase, args.seed, branchingFactor, depth)
    except OSError as error:
        parser.exit(1, f'Snapshot generation failed: {error}\n')


def generate_snapshot(output_base, seed, branchingFactor=BRANCHING_FACTOR, depth=DEPTH):
    leafCount = branchingFactor ** depth
    populatedCount = leafCount * 4 // 5
    print(f'Generating a {branchingFactor}^{depth} Merkle snapshot with '
          f'{populatedCount:,} of {leafCount:,} leaves occupied.', flush=True)
    output_dir, run = create_output_directory(output_base)
    print(f'Run {run}, base seed {seed}, output folder {output_dir.resolve()}', flush=True)
    rng = random.Random(seed if run == 1 else f'{seed}:{run}')
    emptyRoot = NULL_HASH
    for _ in range(depth):
        emptyRoot = hashChildren([emptyRoot] * branchingFactor)
    state = {
        'branching_factor': branchingFactor,
        'depth': depth,
        'leaf_count': leafCount,
        'populated_count': populatedCount,
        'key_max': keyMaxForCapacity(leafCount),
        'seed': seed,
        'run': run,
        'null_hash': NULL_HASH,
        'empty_root': emptyRoot,
    }
    print(
        f"KEY UNIVERSE: [1, {state['key_max']}]",
        flush=True
    )

    treeName = f'{branchingFactor}_{depth}'
    jsonl = output_dir / f'leaf_values_{treeName}.jsonl'
    if leafCount >= PACKED_THRESHOLD:
        generatePackedSnapshot(state, output_dir, jsonl, rng)
    else:
        generateInMemorySnapshot(state, jsonl, rng)

    snapshot = output_dir / f'merkle_tree_{treeName}.pkl'
    with snapshot.open('wb') as output:
        pickle.dump(state, output, protocol=pickle.HIGHEST_PROTOCOL)
    print('Merkle root:', state['root'].hex(), flush=True)
    print('Snapshot:', snapshot.resolve(), flush=True)
    print('JSON Lines:', jsonl.resolve(), flush=True)


def generateInMemorySnapshot(state, jsonl, rng):
    leafCount, populatedCount = state['leaf_count'], state['populated_count']
    leaves = [0] * leafCount

    # Reject a single continuous block of occupied indices. Neighboring
    # occupied slots are unavoidable at 80 percent occupancy.
    while True:
        indices = sorted(rng.sample(range(leafCount), populatedCount))
        if indices[-1] - indices[0] + 1 > populatedCount:
            break
    if leafCount == LEAF_COUNT:
        print(f'Selected indices ({len(indices)}, sorted): {indices}', flush=True)
        emptyIndices = sorted(set(range(leafCount)).difference(indices))
        print(f'Empty indices ({len(emptyIndices)}, sorted): {emptyIndices}', flush=True)

    # Uniformly sample unique keys from the configured universe.
    sampled_keys = set()
    while len(sampled_keys) < populatedCount:
        sampled_keys.add(rng.randint(1, state['key_max']))
    keys = sorted(sampled_keys)

    with jsonl.open('w', encoding='utf-8') as values:
        for index, key in zip(indices, keys):
            line = recordLine(key, index)
            values.write(json.dumps(line) + '\n')

    with jsonl.open('r', encoding='utf-8') as values:
        for (index, key), line in zip(zip(indices, keys), values):
            leaves[index] = (key, json.loads(line))

    levels = build_levels(leaves, state['branching_factor'])
    state.update({
        'root': levels[-1][0],
        'levels': levels,
        'leaves': leaves,
        'keys': keys,
        'key_value_db': {key: leaves[index][1] for index, key in zip(indices, keys)},
    })


def recordLine(key, index):
    return f'this is line for key {key} at index {index}'


def iterPackedRecords(snapshotPath, state):
    """Yield sorted (leaf index, key) pairs from a packed snapshot."""
    path = snapshotPath.with_name(state['record_file'])
    with path.open('rb') as source:
        while block := source.read(RECORD.size * 8192):
            for index, offset in RECORD.iter_unpack(block):
                yield index, offset + 1


def readKeyChunk(path):
    with path.open('rb') as source:
        while data := source.read(65536):
            offsets = array('Q')
            offsets.frombytes(data)
            yield from offsets


def sampleSortedKeys(rng, size, scratchDir, key_max):
    """Uniformly sample distinct offsets in ascending order."""

    if not 0 <= size <= key_max:
        raise ValueError("Invalid key sample size")

    remaining = size

    for offset in range(key_max):

        if remaining == 0:
            return

        if rng.randrange(key_max - offset) < remaining:
            remaining -= 1
            yield offset

    if remaining:
        raise ValueError("Incomplete key sample")


def generatePackedSnapshot(state, outputDir, jsonl, rng):
    """Write packed records and Merkle levels with bounded working memory."""
    leafCount, remaining = state['leaf_count'], state['populated_count']
    branchingFactor = state['branching_factor']
    recordsPath = outputDir / 'occupied_leaves.bin'
    levelPaths = [outputDir / f'level_{height}.bin' for height in range(state['depth'] + 1)]
    # Packed records store the zero-based leaf index and key minus one. Omitted
    # indices are empty and still have a NULL digest at level zero.
    with TemporaryDirectory(dir=outputDir) as temp:
        offsets = sampleSortedKeys(rng, remaining, Path(temp), state['key_max'])
        print('Uniformly sampling distinct sorted keys.', flush=True)
        with recordsPath.open('wb', buffering=1 << 20) as records, \
                jsonl.open('w', encoding='utf-8', newline='\n', buffering=1 << 20) as values, \
                levelPaths[0].open('wb', buffering=1 << 20) as hashes:
            for index in range(leafCount):
                if rng.randrange(leafCount - index) < remaining:
                    offset = next(offsets)
                    key = offset + 1
                    line = recordLine(key, index)
                    records.write(RECORD.pack(index, offset))
                    values.write(json.dumps(line) + '\n')
                    hashes.write(hashLeaf((key, line)))
                    remaining -= 1
                else:
                    hashes.write(NULL_HASH)
                if (index + 1) % 5_000_000 == 0:
                    print(f'Wrote {index + 1:,} of {leafCount:,} leaves.', flush=True)
        if remaining or next(offsets, None) is not None:
            raise ValueError('Packed snapshot has an incorrect occupied leaf count')

    groupSize = branchingFactor * len(NULL_HASH)
    blockSize = groupSize * 8192
    for sourcePath, targetPath in zip(levelPaths, levelPaths[1:]):
        with sourcePath.open('rb') as source, targetPath.open('wb', buffering=1 << 20) as target:
            while block := source.read(blockSize):
                target.write(b''.join(
                    hashChildren((block[start:start + groupSize],))
                    for start in range(0, len(block), groupSize)
                ))
    state.update({
        'storage': 'packed-v1',
        'record_file': recordsPath.name,
        'record_format': '<IQ (index, key minus one)',
        'level_files': [path.name for path in levelPaths],
        'jsonl_file': jsonl.name,
        'root': levelPaths[-1].read_bytes(),
    })


if __name__ == '__main__':
    main()
