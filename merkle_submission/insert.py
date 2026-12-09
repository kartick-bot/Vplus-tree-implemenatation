#!/usr/bin/env python3
"""Insert into a saved Merkle snapshot and verify proofs for each update.

The non-membership and ordering proofs rely on occupied keys being sorted.
"""

import argparse
import csv
import mmap
import json
import os
import tempfile
import pickle
import random
from bisect import bisect_left
from contextlib import ExitStack
from pathlib import Path
from time import perf_counter_ns

from generate_snapshot import (
    keyMaxForCapacity,
    NULL_HASH,
    RECORD,
    create_output_directory as createOutputDirectory,
    build_levels,
    hashChildren,
    hashLeaf,
    recordLine,
)


# Sibling paths and leaf authentication


def siblingPath(tree, index, height=0):
    """Collect siblings in child order from the selected node up to the root."""
    path = []
    factor = tree.factor
    for level in range(height, tree.depth):
        start = index - index % factor
        path.append([tree.digest(level, child).hex()
                     for child in range(start, start + factor)
                     if child != index])
        index //= factor
    return path


def verifyPath(digest, index, height, path, root, depth, factor):
    """Rebuild the root from a leaf or an aligned subtree."""
    if not 0 <= height <= depth or not 0 <= index < factor ** (depth - height):
        return False
    if len(path) != depth - height:
        return False
    for siblings in path:
        if len(siblings) != factor - 1:
            return False
        children = [bytes.fromhex(sibling) for sibling in siblings]
        if any(len(child) != len(NULL_HASH) for child in children):
            return False
        children.insert(index % factor, digest)
        digest = hashChildren(children)
        index //= factor
    return digest == root


def leafProof(tree, index, leaf):
    key, line = leaf
    return {'index': index, 'key': str(key), 'line': line,
            'siblings': siblingPath(tree, index)}


def verifyLeaf(proof, root, depth, factor, keyMax):
    key = int(proof['key'])
    return 1 <= key <= keyMax and verifyPath(
        hashLeaf((key, proof['line'])), proof['index'], 0, proof['siblings'], root, depth, factor
    )


# Empty ranges


def emptyBlocks(start, stop, factor):
    """Cover [start, stop) with aligned, maximal subtrees."""
    while start < stop:
        width, height = 1, 0
        while start % (width * factor) == 0 and start + width * factor <= stop:
            width *= factor
            height += 1
        yield start // width, height
        start += width


def emptyProof(tree, start, stop):
    return [siblingPath(tree, index, height)
            for index, height in emptyBlocks(start, stop, tree.factor)]


def verifyEmpty(paths, start, stop, root, depth, factor):
    blocks = list(emptyBlocks(start, stop, factor))
    if len(paths) != len(blocks):
        return False
    for (index, height), path in zip(blocks, paths):
        digest = NULL_HASH
        for _ in range(height):
            digest = hashChildren([digest] * factor)
        if not verifyPath(digest, index, height, path, root, depth, factor):
            return False
    return True


# Non-membership, membership, and ordering


def neighborBounds(left, right, capacity):
    start = left['index'] + 1 if left else 0
    stop = right['index'] if right else capacity
    return start, stop


def absenceCase(left, right, factor):
    if left is None:
        return 1
    if right is None:
        return 4
    return 2 if left['index'] // factor == right['index'] // factor else 3


def nonMembershipProof(tree, predecessor, successor):
    left = leafProof(tree, *predecessor) if predecessor is not None else None
    right = leafProof(tree, *successor) if successor is not None else None
    start, stop = neighborBounds(left, right, tree.capacity)
    return {'case': absenceCase(left, right, tree.factor), 'predecessor': left, 'successor': right,
            'emptyPaths': emptyProof(tree, start, stop)}


def verifyNeighbors(left, right, key, root, depth, factor, keyMax):
    return ((left is None or (int(left['key']) < key and verifyLeaf(left, root, depth, factor, keyMax)))
            and (right is None or (key < int(right['key']) and verifyLeaf(right, root, depth, factor, keyMax))))


def verifyNonMembership(proof, key, root, depth, factor, keyMax):
    left, right = proof['predecessor'], proof['successor']
    capacity = factor ** depth
    start, stop = neighborBounds(left, right, capacity)
    return (1 <= key <= keyMax and 0 <= start <= stop <= capacity
            and proof['case'] == absenceCase(left, right, factor)
            and verifyNeighbors(left, right, key, root, depth, factor, keyMax)
            and verifyEmpty(proof['emptyPaths'], start, stop, root, depth, factor))


def membershipProof(tree, index, key, predecessor):
    return {
        'inserted': leafProof(tree, index, (key, recordLine(key, index))),
        'predecessor': leafProof(tree, *predecessor) if predecessor is not None else None,
    }


def verifyMembership(proof, key, index, root, depth, factor, keyMax):
    inserted = proof['inserted']
    predecessor = proof['predecessor']
    if inserted['index'] != index or int(inserted['key']) != key or not verifyLeaf(inserted, root, depth, factor, keyMax):
        return False
    if predecessor is None:
        return index == 0
    return (predecessor['index'] + 1 == index
            and int(predecessor['key']) < key
            and verifyLeaf(predecessor, root, depth, factor, keyMax))


def printOrderingProof(proof):
    """Show the authenticated predecessor and its relation to the inserted key."""
    inserted = proof['inserted']
    predecessor = proof['predecessor']
    print(f'Ordering proof - inserted index {inserted["index"]}, key {inserted["key"]}', flush=True)
    if predecessor is None:
        print('Ordering proof - no predecessor (inserted at index 0)', flush=True)
        return

    print(f'Ordering proof - predecessor index {predecessor["index"]}, '
          f'key {predecessor["key"]}', flush=True)
    print(f'Key order verified: {predecessor["key"]} < {inserted["key"]}', flush=True)
    print(f'Consecutive indices verified: {predecessor["index"]} + 1 = '
          f'{inserted["index"]}', flush=True)


# Insertion and proof reporting


class Snapshot:
    """Read occupied records in key order and access baseline digests by index."""

    def __init__(self, path, resources):
        with path.open('rb') as source:
            state = pickle.load(source)
        self.factor = state['branching_factor']
        self.depth = state['depth']
        self.capacity = state['leaf_count']
        self.count = state['populated_count']
        self.root = state['root']
        self.key_max = state.get('key_max')
        if (self.factor < 2 or self.depth < 1 or self.capacity != self.factor ** self.depth
                or not 0 <= self.count <= self.capacity or self.key_max != keyMaxForCapacity(self.capacity)
                or state.get('null_hash', NULL_HASH) != NULL_HASH):
            raise ValueError('Invalid snapshot dimensions or hash parameters')
        self.empty = [NULL_HASH]
        for _ in range(self.depth):
            self.empty.append(hashChildren([self.empty[-1]] * self.factor))
        self.packed = state.get('storage') == 'packed-v1'
        if self.packed:
            self.records = self.mapFile(path.with_name(state['record_file']),
                                        self.count * RECORD.size, resources)
            if len(state['level_files']) != self.depth + 1:
                raise ValueError('Invalid packed level count')
            self.levels = [
                self.mapFile(path.with_name(name),
                             self.capacity // self.factor ** height * len(NULL_HASH), resources)
                for height, name in enumerate(state['level_files'])
            ]
        else:
            if state.get('storage') is not None:
                raise ValueError(f'Unsupported snapshot storage {state["storage"]!r}')
            if len(state['leaves']) != self.capacity:
                raise ValueError('Invalid snapshot leaf count')
            self.records = [(index, leaf) for index, leaf in enumerate(state['leaves']) if leaf != 0]
            self.levels = state['levels']
            if (len(self.records) != self.count or
                    any(left[1][0] >= right[1][0]
                        for left, right in zip(self.records, self.records[1:]))):
                raise ValueError('Snapshot keys must be unique and in ascending leaf order')
        if (len(self.levels) != self.depth + 1 or self.digest(self.depth, 0) != self.root):
            raise ValueError('Snapshot levels do not match the saved root')

    @staticmethod
    def mapFile(path, size, resources):
        if path.stat().st_size != size:
            raise ValueError(f'Invalid file size for {path}')
        if not size:
            return b''
        with path.open('rb') as source:
            return resources.enter_context(mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ))

    def __len__(self):
        return self.count

    def __getitem__(self, rank):
        if self.packed:
            return RECORD.unpack_from(self.records, rank * RECORD.size)[1] + 1
        return self.records[rank][1][0]

    def record(self, rank):
        if self.packed:
            index, offset = RECORD.unpack_from(self.records, rank * RECORD.size)
            key = offset + 1
            return index, (key, recordLine(key, index))
        return self.records[rank]

    def digest(self, height, index):
        if self.packed:
            offset = index * len(NULL_HASH)
            return self.levels[height][offset:offset + len(NULL_HASH)]
        return self.levels[height][index]


class UpdatedTree:
    """Overlay affected hashes on the original tree, with virtual empty space on growth."""

    def __init__(self, snapshot, expanded):
        self.snapshot = snapshot
        self.factor = snapshot.factor
        self.depth = snapshot.depth + expanded
        self.capacity = self.factor ** self.depth
        self.changes = [{} for _ in range(self.depth + 1)]

    def digest(self, height, index):
        changed = self.changes[height].get(index)
        if changed is not None:
            return changed
        if index < self.snapshot.capacity // self.factor ** height:
            return self.snapshot.digest(height, index)
        return self.snapshot.empty[height]

    def insert(self, index, key, rank, gap):
        leaves = self.changes[0]
        leaves[index] = hashLeaf((key, recordLine(key, index)))
        for slot in range(index + 1, gap + 1):
            _, (shiftedKey, _) = self.snapshot.record(rank)
            leaves[slot] = hashLeaf((shiftedKey, recordLine(shiftedKey, slot)))
            rank += 1
        start, stop = index, gap + 1
        for height in range(1, self.depth + 1):
            start //= self.factor
            stop = (stop + self.factor - 1) // self.factor
            for node in range(start, stop):
                offset = node * self.factor
                self.changes[height][node] = hashChildren(
                    self.digest(height - 1, child)
                    for child in range(offset, offset + self.factor)
                )


class FullyRebuiltTree(UpdatedTree):
    """Materialize and reconstruct the entire expanded Merkle tree."""

    def __init__(self, snapshot):

        super().__init__(snapshot, True)

        # Allocate every physical position in the expanded tree.
        self.leaves = [0] * self.capacity

        # Populate the expanded tree from the immutable baseline.
        for rank in range(len(snapshot)):
            index, leaf = snapshot.record(rank)
            self.leaves[index] = leaf

        # Reconstruct every hash level using the original
        # snapshot-generation algorithm.
        self.levels = build_levels(self.leaves, self.factor)

        assert len(self.leaves) == self.capacity
        assert len(self.levels) == self.depth + 1

        for height, level in enumerate(self.levels):
            assert len(level) == self.capacity // self.factor ** height

    def digest(self, height, index):

        changed = self.changes[height].get(index)

        if changed is not None:
            return changed

        return self.levels[height][index]

    def insert(self, index, key, rank, gap):

        # Preserve the original INSERT and hash-update algorithm.
        super().insert(index, key, rank, gap)

        # Materialize the inserted key.
        self.leaves[index] = (
            key,
            recordLine(key, index)
        )

        # Materialize the shifted keys.
        for slot in range(index + 1, gap + 1):

            _, (shiftedKey, _) = self.snapshot.record(rank)

            self.leaves[slot] = (
                shiftedKey,
                recordLine(shiftedKey, slot)
            )

            rank += 1

        # Apply the updated hashes to the physical tree.
        for height, changes in enumerate(self.changes):

            for node, digest in changes.items():
                self.levels[height][node] = digest

            changes.clear()


def measureInsertion(snapshot, key, measurements, verbose=False, jsonl=None, work=None):
    """Verify absence, insert the key, and verify against the updated root."""
    started = perf_counter_ns()
    rank = bisect_left(snapshot, key)
    predecessor = snapshot.record(rank - 1) if rank else None
    successor = snapshot.record(rank) if rank < len(snapshot) else None
    index = predecessor[0] + 1 if predecessor is not None else 0
    measurements['binarySearchNs'] = perf_counter_ns() - started

    started = perf_counter_ns()
    absence = nonMembershipProof(snapshot, predecessor, successor)
    measurements['nonMembershipGenerateNs'] = perf_counter_ns() - started
    started = perf_counter_ns()
    verified = verifyNonMembership(absence, key, snapshot.root, snapshot.depth, snapshot.factor, snapshot.key_max)
    measurements['nonMembershipVerifyNs'] = perf_counter_ns() - started
    if not verified:
        raise ValueError('Non-membership proof failed against the original root.')

    started = perf_counter_ns()
    gap, nextRank = index, rank
    while nextRank < len(snapshot) and snapshot.record(nextRank)[0] == gap:
        gap += 1
        nextRank += 1
    gapSearchNs = perf_counter_ns() - started
    expanded = gap == snapshot.capacity
    started = perf_counter_ns()
    if expanded:
        updated = FullyRebuiltTree(snapshot)
    else:
        updated = UpdatedTree(snapshot, False)
    buildNs = perf_counter_ns() - started
    measurements['rebalancingBuildNs'] = buildNs if expanded else 0

    started = perf_counter_ns()
    updated.insert(index, key, rank, gap)
    root = updated.digest(updated.depth, 0)
    insertionNs = gapSearchNs + perf_counter_ns() - started
    if not expanded:
        insertionNs += buildNs
    measurements['insertionNs'] = insertionNs
    measurements['rebalancingInsertNs'] = insertionNs if expanded else 0

    started = perf_counter_ns()
    inclusion = membershipProof(updated, index, key, predecessor)
    measurements['membershipGenerateNs'] = perf_counter_ns() - started
    started = perf_counter_ns()
    verified = verifyMembership(inclusion, key, index, root, updated.depth, updated.factor, snapshot.key_max)
    measurements['membershipVerifyNs'] = perf_counter_ns() - started
    if not verified:
        raise ValueError('Membership or ordering proof failed against the updated root.')

    # The baseline file is immutable. Stream a trial-specific output, including
    # the original representation's index-dependent values for shifted records.
    measurements['file_update_ns'] = 0
    if jsonl is not None:
        started = perf_counter_ns()
        target = work / 'inserted.jsonl'
        rewrite_insert(snapshot, jsonl, target, rank, index, gap, key)
        measurements['file_update_ns'] = perf_counter_ns() - started
        target.unlink()
    measurements['total_without_file_ns'] = sum(measurements[n] for n in (
        'binarySearchNs', 'nonMembershipGenerateNs', 'nonMembershipVerifyNs',
        'rebalancingBuildNs', 'insertionNs', 'membershipGenerateNs', 'membershipVerifyNs'))
    measurements['total_with_file_ns'] = measurements['total_without_file_ns'] + measurements['file_update_ns']
    for name in ('file_update', 'total_without_file', 'total_with_file'):
        measurements[name + '_ms'] = measurements[name + '_ns'] / 1e6
    measurements['all_proofs_verified'] = 1
    measurements['baseline_restored'] = int(snapshot.digest(snapshot.depth, 0) == snapshot.root)
    if not measurements['baseline_restored']:
        raise ValueError('Baseline root changed')
    proofNs = sum(measurements[name] for name in (
        'nonMembershipGenerateNs', 'nonMembershipVerifyNs',
        'membershipGenerateNs', 'membershipVerifyNs',
    ))
    measurements['rebalancingProofNs'] = proofNs if expanded else 0
    measurements['rebalancingTotalNs'] = (
        measurements['rebalancingBuildNs']
        + measurements['rebalancingInsertNs']
        + measurements['rebalancingProofNs']
    )

    nonMembershipHashes = countSiblingHashes(absence)
    membershipHashes = countSiblingHashes(inclusion)
    measurements.update(
        sampledKey=key,
        insertionIndex=index,
        nonMembershipCase=absence['case'],
        shiftedKeys=gap - index,
        originalLeafCount=snapshot.capacity,
        updatedLeafCount=updated.capacity,
        nonMembershipSiblingHashes=nonMembershipHashes,
        nonMembershipProofBytes=nonMembershipHashes * len(NULL_HASH),
        membershipSiblingHashes=membershipHashes,
        membershipProofBytes=membershipHashes * len(NULL_HASH),
    )
    if verbose:
        print(f'Non-membership proof verified (case {absence["case"]})', flush=True)
        print('Membership and ordering proofs verified', flush=True)
        printOrderingProof(inclusion)
        print('New Merkle root:', root.hex(), flush=True)
    return root


def countSiblingHashes(proof):
    """Count every sibling digest supplied to the verifier, including repeats."""
    paths = []
    for name in ('inserted', 'predecessor', 'successor'):
        leaf = proof.get(name)
        if leaf is not None:
            paths.append(leaf['siblings'])
    paths.extend(proof.get('emptyPaths', ()))
    return sum(len(siblings) for path in paths for siblings in path)


def rewrite_insert(snapshot, source, target, rank, index, gap, key):
    """Stream the unchanged records and insert/shift only the affected records."""
    count = 0
    with source.open('rb') as src, target.open('xb') as dst:
        for r, raw in enumerate(src):
            physical, (existing, value) = snapshot.record(r)
            if json.loads(raw) != value:
                raise ValueError('Baseline JSONL record mismatch')
            if r == rank:
                dst.write((json.dumps(recordLine(key, index)) + '\n').encode('utf-8'))
            if r >= rank and physical < gap:
                raw = (json.dumps(recordLine(existing, physical + 1)) + '\n').encode('utf-8')
            dst.write(raw)
            count += 1
        if count != len(snapshot):
            raise ValueError('Baseline JSONL count mismatch')
        if rank == count:
            dst.write((json.dumps(recordLine(key, index)) + '\n').encode('utf-8'))
        dst.flush()
        os.fsync(dst.fileno())


def runInsertions(snapshot, rng, outputDir, iterations, startIteration, verbose, jsonl):
    if startIteration + iterations - 1 > snapshot.key_max - len(snapshot):
        raise ValueError("Insufficient distinct absent keys")

    sampledKeys = set()

    def sampleKey():
        while True:
            key = rng.randint(1, snapshot.key_max)
            rank = bisect_left(snapshot, key)
            if key not in sampledKeys and (rank == len(snapshot) or snapshot[rank] != key):
                sampledKeys.add(key)
                return key

    for _ in range(1, startIteration):
        sampleKey()
    csvPath = outputDir / 'insertion_timings.csv'
    with tempfile.TemporaryDirectory(prefix='merkle_insert_', dir=outputDir) as tmp, csvPath.open('x', encoding='utf-8', newline='') as output:
        for iteration in range(startIteration, startIteration + iterations):
            started = perf_counter_ns()
            key = sampleKey()
            measurements = {'iteration': iteration, 'keySamplingNs': perf_counter_ns() - started}
            measureInsertion(snapshot, key, measurements, verbose, jsonl, Path(tmp))
            if iteration == startIteration:
                writer = csv.DictWriter(output, fieldnames=list(measurements))
                writer.writeheader()
            writer.writerow(measurements)
            output.flush()
    print('Insertion timings:', csvPath.resolve(), flush=True)


def findOriginalSnapshot(directory):
    snapshots = [
        (int(path.parent.name.removeprefix('snapshot_5_3_')), path)
        for path in directory.glob('snapshot_5_3_*/merkle_tree_5_3.pkl')
        if path.parent.name.removeprefix('snapshot_5_3_').isdecimal()
    ]
    if not snapshots:
        raise FileNotFoundError('Run generate_snapshot.py first to create a baseline snapshot.')
    return max(snapshots)[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True,
                        help='path to the trusted original snapshot')
    parser.add_argument('--seed', type=int, default=2027, help='insertion seed (default: 2027)')
    parser.add_argument('--iterations', type=int, default=1000,
                        help='independent insertions into the original snapshot (default: 1000)')
    parser.add_argument('--start-iteration', type=int, default=1,
                        help='first iteration number in the seeded sequence (default: 1)')
    parser.add_argument('--verbose', action='store_true', help='print individual proof results')
    parser.add_argument('--output', type=Path,
                        help='base path for numbered result folders (default: beside the original folder)')
    args = parser.parse_args()
    if args.iterations < 1 or args.start_iteration < 1:
        parser.error('--iterations and --start-iteration must be at least 1')

    try:
        originalPath = args.original or findOriginalSnapshot(Path(__file__).resolve().parent)
        originalPath = originalPath.resolve()
        outputBase = args.output or originalPath.parent.with_name(
            f'{originalPath.parent.name}_insertions'
        )
        import merkle_core as c
        c.source_checks()
        outputBase = outputBase.resolve()
        if outputBase == originalPath.parent or originalPath.parent in outputBase.parents:
            raise ValueError('Results must not be written in baseline folder')
        before = c.snapshot_checks(originalPath.parent)
        with ExitStack() as resources:
            snapshot = Snapshot(originalPath, resources)
            jsonl = originalPath.with_name(f'leaf_values_{snapshot.factor}_{snapshot.depth}.jsonl')
            c.require(len(snapshot) == snapshot.capacity * 4 // 5, 'Unexpected occupancy')
            c.check_tree(snapshot, jsonl)
            outputDir, _ = createOutputDirectory(outputBase)
            print('Original snapshot:', originalPath, flush=True)
            runInsertions(snapshot, random.Random(args.seed), outputDir, args.iterations,
                          args.start_iteration, args.verbose, jsonl)
        c.require(c.snapshot_checks(originalPath.parent) == before, 'Baseline file changed')
        c.source_checks()
        print('INSERT COMPLETE: all proofs verified; baseline unchanged', flush=True)
    except (OSError, pickle.UnpicklingError, EOFError, KeyError, ValueError) as error:
        parser.exit(1, f'Snapshot insertion failed: {error}\n')



if __name__ == '__main__':
    main()
