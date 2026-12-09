
# ===== KZG =====
"""Standard, non-hiding KZG over the BLS12-381 scalar field.
Public SRS only is stored. Local setup is for experiments, not a production ceremony.
"""
import hashlib
import secrets
from functools import lru_cache
R = 52435875175126190479447740508185965837690552500527637822603658699938581184513

def Mapping(domain, payload):
    return int.from_bytes(hashlib.sha256(domain + payload).digest(), 'big') % R

def mul_poly(a, b):
    c = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            c[i + j] = (c[i + j] + x * y) % R
    return c

@lru_cache(maxsize=None)
def basis(width):
    out = []
    for i in range(width):
        p, den = ([1], 1)
        for j in range(width):
            if j != i:
                p = mul_poly(p, [-j % R, 1])
                den = den * (i - j) % R
        out.append(tuple((x * pow(den, -1, R) % R for x in p)))
    return tuple(out)

def interpolate(values):
    return tuple((sum((y * b[j] for y, b in zip(values, basis(len(values))))) % R for j in range(len(values))))

def evaluate(coeffs, x):
    y = 0
    for c in reversed(coeffs):
        y = (y * x + c) % R
    return y

class KZG:

    def __init__(self, public):
        from py_arkworks_bls12381 import G1Point, G2Point, Scalar, GT
        self.G1, self.G2, self.Scalar, self.GT = (G1Point, G2Point, Scalar, GT)
        self.g1, self.g2 = (G1Point(), G2Point())
        self.powers = [G1Point.from_compressed_bytes(bytes.fromhex(x)) for x in public['g1']]
        self.tau_g2 = G2Point.from_compressed_bytes(bytes.fromhex(public['tau_g2']))
        if self.powers[0] != self.g1:
            raise ValueError('Invalid public SRS generator')

    @classmethod
    def SetupVPlus(cls, width):
        from py_arkworks_bls12381 import G1Point, G2Point, Scalar
        tau = secrets.randbelow(R - 1) + 1

        def sc(x):
            return Scalar.from_le_bytes_mod_order((x % R).to_bytes(32, 'little'))
        public = {'g1': [bytes((G1Point() * sc(pow(tau, i, R))).to_compressed_bytes()).hex() for i in range(width)], 'tau_g2': bytes((G2Point() * sc(tau)).to_compressed_bytes()).hex()}
        del tau
        return public

    def scalar(self, x):
        return self.Scalar.from_le_bytes_mod_order((x % R).to_bytes(32, 'little'))

    def msm(self, coeffs):
        return self.G1.multiexp_unchecked(self.powers[:len(coeffs)], [self.scalar(x) for x in coeffs])

    def ComputeComm(self, values):
        coeffs = interpolate(values)
        return (coeffs, bytes(self.msm(coeffs).to_compressed_bytes()))

    def Open(self, coeffs, x, y):
        q = [0] * (len(coeffs) - 1)
        carry = 0
        for j in range(len(coeffs) - 1, 0, -1):
            carry = (carry * x + coeffs[j]) % R
            q[j - 1] = carry
        if (coeffs[0] + x * carry) % R != y:
            raise ValueError('Opening value does not match stored polynomial')
        return bytes(self.msm(q).to_compressed_bytes())

    def VerOpen(self, commitment, x, y, witness):
        c = self.G1.from_compressed_bytes(commitment)
        w = self.G1.from_compressed_bytes(witness)
        if not c.is_in_subgroup() or not w.is_in_subgroup():
            return False
        left = c - self.g1 * self.scalar(y)
        right = self.tau_g2 - self.g2 * self.scalar(x)
        return self.GT.pairing_check([left, -w], [self.g2, right])


# ===== LEGACY_BPLUS =====
import bisect
import math

class BuilderNode:

    def __init__(self, order, is_leaf=False):
        self.order = order
        self.is_leaf = is_leaf
        self.keys = []
        self.children = []
        self.values = []
        self.nextNode = None
        self.parentNode = None
        self.left_pointer_commitment = None
        self.right_pointer_commitment = None

    def retrieveChildren(self, promoteIndex):
        splitAt = promoteIndex + 1
        leftChildren = self.children[:splitAt]
        rightChildren = self.children[splitAt:]
        return (leftChildren, rightChildren)

    def __repr__(self):
        if self.is_leaf:
            return f'<Leaf {self.keys}>'
        return f'<Internal {self.keys}>'

class VPlusTree:

    def __init__(self, order):
        if order < 3:
            raise ValueError('Order must be at least 3')
        self.order = order
        self.root = BuilderNode(order, is_leaf=True)

    @property
    def maxKeys(self):
        return self.order - 1

    def minInternalKeys(self):
        return math.floor((self.order - 1) / 2)

    def minLeafKeys(self):
        return math.ceil((self.order - 1) / 2)

    def isUnderflow(self, node):
        if node is self.root:
            return len(node.keys) < 1
        elif node.is_leaf:
            return len(node.keys) < self.minLeafKeys()
        else:
            return len(node.keys) < self.minInternalKeys()

    def splitNodeHelper(self, node):
        if node.is_leaf:
            midIndex = self.order // 2
            rightNode = BuilderNode(self.order, is_leaf=True)
            rightNode.keys = node.keys[midIndex:]
            rightNode.values = node.values[midIndex:]
            rightNode.nextNode = node.nextNode
            node.keys = node.keys[:midIndex]
            node.values = node.values[:midIndex]
            node.nextNode = rightNode
            rightNode.parentNode = node.parentNode
            promoteKey = rightNode.keys[0]
            return (rightNode, promoteKey)
        else:
            midIndex = (self.order - 1) // 2
            promoteKey = node.keys[midIndex]
            leftChildren, rightChildren = node.retrieveChildren(midIndex)
            rightNode = BuilderNode(self.order, is_leaf=False)
            rightNode.keys = node.keys[midIndex + 1:]
            rightNode.children = rightChildren
            for child in rightNode.children:
                child.parentNode = rightNode
            node.keys = node.keys[:midIndex]
            node.children = leftChildren
            rightNode.parentNode = node.parentNode
            return (rightNode, promoteKey)

    def search(self, key):
        currentNode = self.root
        while not currentNode.is_leaf:
            index = bisect.bisect_right(currentNode.keys, key)
            currentNode = currentNode.children[index]
        return currentNode

    def searchPath(self, key):
        path = []
        currentNode = self.root
        while not currentNode.is_leaf:
            index = bisect.bisect_right(currentNode.keys, key)
            chosenChild = currentNode.children[index]
            leftChild = currentNode.children[index - 1] if index - 1 >= 0 else None
            rightChild = currentNode.children[index + 1] if index + 1 < len(currentNode.children) else None
            path.append({'nodeKeys': list(currentNode.keys), 'index': index, 'leftChildKeys': None if leftChild is None else list(leftChild.keys), 'chosenChildKeys': list(chosenChild.keys), 'rightChildKeys': None if rightChild is None else list(rightChild.keys)})
            currentNode = chosenChild
        return (currentNode, path)

    def get(self, key):
        leaf = self.search(key)
        index = bisect.bisect_left(leaf.keys, key)
        if index < len(leaf.keys) and leaf.keys[index] == key:
            return leaf.values[index]
        return None

    def update(self, key, value):
        leaf = self.search(key)
        index = bisect.bisect_left(leaf.keys, key)
        if index < len(leaf.keys) and leaf.keys[index] == key:
            leaf.values[index] = value
            return True
        return False

    def insert(self, key, value):
        leaf = self.search(key)
        index = bisect.bisect_left(leaf.keys, key)
        if index < len(leaf.keys) and leaf.keys[index] == key:
            leaf.values[index] = value
            return
        leaf.keys.insert(index, key)
        leaf.values.insert(index, value)
        if len(leaf.keys) > self.maxKeys:
            self.splitLeaf(leaf)

    def splitLeaf(self, leaf):
        rightNode, promoteKey = self.splitNodeHelper(leaf)
        if leaf.parentNode is None:
            self.createNewRoot(leaf, rightNode, promoteKey)
        else:
            self.insertInternal(leaf.parentNode, promoteKey, rightNode)

    def insertInternal(self, parentNode, key, childNode):
        index = bisect.bisect_right(parentNode.keys, key)
        parentNode.keys.insert(index, key)
        parentNode.children.insert(index + 1, childNode)
        childNode.parentNode = parentNode
        if len(parentNode.keys) > self.maxKeys:
            self.splitInternal(parentNode)

    def splitInternal(self, node):
        rightNode, promoteKey = self.splitNodeHelper(node)
        if node.parentNode is None:
            self.createNewRoot(node, rightNode, promoteKey)
        else:
            self.insertInternal(node.parentNode, promoteKey, rightNode)

    def createNewRoot(self, leftChild, rightChild, key):
        newRoot = BuilderNode(self.order, is_leaf=False)
        newRoot.keys = [key]
        newRoot.children = [leftChild, rightChild]
        leftChild.parentNode = newRoot
        rightChild.parentNode = newRoot
        self.root = newRoot

    def bulkLoad(self, sortedItems):
        """
        sortedItems: list of (key, value) tuples, already sorted
        ascending and de-duplicated by key. Replaces the current tree
        entirely.
        """
        if not sortedItems:
            self.root = BuilderNode(self.order, is_leaf=True)
            return
        maxLeafKeys = self.maxKeys
        minLeaf = self.minLeafKeys()
        leafChunks = []
        i = 0
        n = len(sortedItems)
        while i < n:
            leafChunks.append(sortedItems[i:i + maxLeafKeys])
            i += maxLeafKeys
        if len(leafChunks) > 1 and len(leafChunks[-1]) < minLeaf:
            deficit = minLeaf - len(leafChunks[-1])
            leafChunks[-1] = leafChunks[-2][-deficit:] + leafChunks[-1]
            leafChunks[-2] = leafChunks[-2][:-deficit]
        leafNodes = []
        for chunk in leafChunks:
            node = BuilderNode(self.order, is_leaf=True)
            node.keys = [k for k, v in chunk]
            node.values = [v for k, v in chunk]
            leafNodes.append(node)
        for idx in range(len(leafNodes) - 1):
            leafNodes[idx].nextNode = leafNodes[idx + 1]
        if len(leafNodes) == 1:
            self.root = leafNodes[0]
            self.root.parentNode = None
            return
        maxChildren = self.order
        minChildren = self.minInternalKeys() + 1
        currentLevel = leafNodes
        while len(currentLevel) > 1:
            groups = []
            i = 0
            while i < len(currentLevel):
                groups.append(currentLevel[i:i + maxChildren])
                i += maxChildren
            if len(groups) > 1 and len(groups[-1]) < minChildren:
                deficit = minChildren - len(groups[-1])
                groups[-1] = groups[-2][-deficit:] + groups[-1]
                groups[-2] = groups[-2][:-deficit]
            nextLevel = []
            for group in groups:
                parent = BuilderNode(self.order, is_leaf=False)
                parent.children = group
                parent.keys = [self._firstKey(child) for child in group[1:]]
                for child in group:
                    child.parentNode = parent
                nextLevel.append(parent)
            currentLevel = nextLevel
        self.root = currentLevel[0]
        self.root.parentNode = None

    def _firstKey(self, node):
        while not node.is_leaf:
            node = node.children[0]
        return node.keys[0]

    def show(self):
        currentLevel = [self.root]
        depth = 0
        while currentLevel:
            nextLevel = []
            nodes = []
            for node in currentLevel:
                nodes.append(repr(node))
                if not node.is_leaf:
                    nextLevel.extend(node.children)
            print(f'Level {depth}: ' + ' | '.join(nodes))
            currentLevel = nextLevel
            depth += 1

    def getHeight(self):
        height = 0
        currentNode = self.root
        while not currentNode.is_leaf:
            height += 1
            currentNode = currentNode.children[0]
        return height

    def getDepth(self, node):
        depth = 0
        currentNode = node
        while currentNode.parentNode is not None:
            depth += 1
            currentNode = currentNode.parentNode
        return depth

    def countNodes(self):
        count = 0
        queue = [self.root]
        while queue:
            node = queue.pop(0)
            count += 1
            if not node.is_leaf:
                queue.extend(node.children)
        return count

    def countKeys(self):
        count = 0
        for leaf in self.getAllLeaves():
            count += len(leaf.keys)
        return count

    def getAllLeaves(self):
        leaves = []
        currentNode = self.root
        while not currentNode.is_leaf:
            currentNode = currentNode.children[0]
        while currentNode:
            leaves.append(currentNode)
            currentNode = currentNode.nextNode
        return leaves

    def validate(self, strict=True):
        if self.root.is_leaf and self.root.parentNode is not None:
            raise ValueError('Leaf root should not have a parent.')
        if not self.root.is_leaf and self.root.parentNode is not None:
            raise ValueError('Internal root should not have a parent.')
        queue = [self.root]
        while queue:
            node = queue.pop(0)
            if not node.is_leaf:
                if len(node.children) != len(node.keys) + 1:
                    raise ValueError(f'Internal node {node.keys} has {len(node.children)} children but {len(node.keys)} keys.')
                for child in node.children:
                    if child.parentNode != node:
                        raise ValueError(f'Child {child.keys} does not point back to parent {node.keys}.')
                    queue.append(child)
        if strict:
            pass

    def verifyTree(self):
        leafDepth = None
        leafKeys = []

        def verifyNode(node, lowerBound, upperBound, depth):
            nonlocal leafDepth
            if node.keys != sorted(node.keys):
                raise Exception('Keys not sorted in node: ' + str(node.keys))
            for key in node.keys:
                if lowerBound is not None and key < lowerBound:
                    raise Exception('Key violates lower bound: ' + str(key))
                if upperBound is not None and key > upperBound:
                    raise Exception('Key violates upper bound: ' + str(key))
            if len(node.keys) > self.maxKeys:
                raise Exception(f'Node {node.keys} exceeds maxKeys={self.maxKeys}')
            if node is not self.root:
                if node.is_leaf and len(node.keys) < self.minLeafKeys():
                    raise Exception(f'Leaf {node.keys} below minLeafKeys={self.minLeafKeys()}')
                if not node.is_leaf and len(node.keys) < self.minInternalKeys():
                    raise Exception(f'Internal {node.keys} below minInternalKeys={self.minInternalKeys()}')
            if node.is_leaf:
                if leafDepth is None:
                    leafDepth = depth
                elif leafDepth != depth:
                    raise Exception('Leaves are not at the same depth')
                leafKeys.extend(node.keys)
                return
            if len(node.children) != len(node.keys) + 1:
                raise Exception('Internal node child count incorrect')
            for i, child in enumerate(node.children):
                childLower = node.keys[i - 1] if i > 0 else lowerBound
                childUpper = node.keys[i] if i < len(node.keys) else upperBound
                verifyNode(child, childLower, childUpper, depth + 1)
        verifyNode(self.root, None, None, 0)
        if leafKeys != sorted(leafKeys):
            raise Exception('Leaf chain is not globally sorted')
        print('Tree structure is valid.')


# ===== TREE =====
"""B+ path-copy insertion with per-separator pointer commitments.
Each child vector is committed once. Adjacent separator pointers alias the same
child commitment. The parent vector maps full separator entries, not bare links.
"""
from bisect import bisect_left, bisect_right
from dataclasses import dataclass

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def record_line(key, label):
    return f'this is line for key {key} at index {label}'

def u64(x):
    return int(x).to_bytes(8, 'big')

def record_value(key, value):
    y = Mapping(b'\x01', int(key).to_bytes(9, 'big') + value.encode('utf-8'))
    require(y != 0, 'Record maps to reserved NULL value')
    return y

@dataclass(frozen=True)
class Entry:
    index: int
    count: int
    key: int
    left: bytes
    right: bytes

    def encode(self):
        return u64(self.index) + u64(self.count) + u64(self.key) + self.left + self.right

    def field(self):
        y = Mapping(b'\x02', self.encode())
        require(y != 0, 'Internal entry maps to reserved NULL value')
        return y

@dataclass(frozen=True)
class Node:
    leaf: bool
    keys: tuple
    links: tuple
    coeffs: tuple = ()
    commitment: bytes = b''
    values: tuple = ()

def RetrieveState(node, i):
    return node.values[i] if node.values else record_line(node.keys[i], node.links[i])

def entries(store, node):
    return tuple((Entry(i, len(node.keys), key, store.get(node.links[i]).commitment, store.get(node.links[i + 1]).commitment) for i, key in enumerate(node.keys)))

def vector(store, node, width):
    ys = [record_value(k, RetrieveState(node, i)) for i, k in enumerate(node.keys)] if node.leaf else [e.field() for e in entries(store, node)]
    require(len(ys) <= width, 'Node overflow')
    return ys + [0] * (width - len(ys))

def commit_node(store, node, kzg, width):
    coeffs, c = kzg.ComputeComm(vector(store, node, width))
    return Node(node.leaf, node.keys, node.links, coeffs, c, node.values)

def root_public(store, root, height):
    node = store.get(root)
    if node.leaf:
        return (height, node.commitment)
    return (height, entries(store, node))

def SearchPath(store, root, key):
    route = []
    node = store.get(root)
    while not node.leaf:
        i = bisect_right(node.keys, key)
        route.append((node, i))
        node = store.get(node.links[i])
    i = bisect_left(node.keys, key)
    return (route, node, i, i < len(node.keys) and node.keys[i] == key)

def neighboring_leaf(store, route, direction):
    for p in range(len(route) - 1, -1, -1):
        node, i = route[p]
        j = i + direction
        if 0 <= j < len(node.links):
            new = route[:p] + [(node, j)]
            child = store.get(node.links[j])
            while not child.leaf:
                j = 0 if direction > 0 else len(child.links) - 1
                new.append((child, j))
                child = store.get(child.links[j])
            return (new, child)
    return None

def neighbors(store, loc, existing=False):
    route, leaf, i, present = loc
    left = (route, leaf, i - 1) if i > 0 else None
    j = i + int(existing)
    right = (route, leaf, j) if j < len(leaf.keys) else None
    if left is None:
        prev = neighboring_leaf(store, route, -1)
        if prev:
            left = (*prev, len(prev[1].keys) - 1)
    if right is None:
        nex = neighboring_leaf(store, route, 1)
        if nex:
            right = (*nex, 0)
    return (left, right)

class Overlay:
    """Per-trial nodes only. The source store remains read-only."""

    def __init__(self, base, kzg, order):
        self.base, self.kzg, self.order = (base, kzg, order)
        self.nodes = {}
        self.next_id = -1
        self.stats = {'leaf_splits': 0, 'internal_splits': 0, 'root_split': 0, 'commitments_recomputed': 0}

    def get(self, i):
        return self.nodes[i] if i < 0 else self.base.get(i)

    def add(self, node, root=False):
        if not root or node.leaf:
            node = commit_node(self, node, self.kzg, self.order - 1)
            self.stats['commitments_recomputed'] += 1
        i = self.next_id
        self.next_id -= 1
        self.nodes[i] = node
        return i

    def BuildTree(self, root, height, key, value, label=None, insert=False):
        order = self.order

        def descend(i, is_root):
            n = self.get(i)
            keys, links = (list(n.keys), list(n.links))
            if n.leaf:
                values = [RetrieveState(n, j) for j in range(len(keys))]
                pos = bisect_left(keys, key)
                found = pos < len(keys) and keys[pos] == key
                require(found != insert, 'Wrong operation/key presence')
                if insert:
                    keys.insert(pos, key)
                    links.insert(pos, label)
                    values.insert(pos, value)
                else:
                    values[pos] = value
                if len(keys) < order:
                    return (self.add(Node(True, tuple(keys), tuple(links), values=tuple(values)), is_root), None)
                mid = order // 2
                a = self.add(Node(True, tuple(keys[:mid]), tuple(links[:mid]), values=tuple(values[:mid])))
                b = self.add(Node(True, tuple(keys[mid:]), tuple(links[mid:]), values=tuple(values[mid:])))
                self.stats['leaf_splits'] += 1
                return (a, (keys[mid], b))
            pos = bisect_right(keys, key)
            child, split = descend(links[pos], False)
            links[pos] = child
            if split:
                sep, right = split
                keys.insert(pos, sep)
                links.insert(pos + 1, right)
            if len(keys) < order:
                return (self.add(Node(False, tuple(keys), tuple(links)), is_root), None)
            mid = (order - 1) // 2
            a = self.add(Node(False, tuple(keys[:mid]), tuple(links[:mid + 1])))
            b = self.add(Node(False, tuple(keys[mid + 1:]), tuple(links[mid + 1:])))
            self.stats['internal_splits'] += 1
            return (a, (keys[mid], b))
        new, split = descend(root, True)
        if split:
            sep, right = split
            new = self.add(Node(False, (sep,), (new, right)), True)
            height += 1
            self.stats['root_split'] = 1
        return (new, height)


# ===== STORAGE =====
"""Immutable, fixed-record disk snapshot; migrate trusted legacy ZODB topology.
No full commitment re-audit after generation. All coefficients are persisted.
"""
import argparse
import json
import mmap
import multiprocessing as mp
import os
import random
import struct
import sys
from pathlib import Path
from itertools import islice
PAIR = struct.Struct('<QQ')
ID = struct.Struct('<Q')

class Store:

    def __init__(self, folder, order, writable=False, meta=None):
        self.folder = Path(folder)
        self.order = order
        self.width = order - 1
        self.meta = meta or json.loads((self.folder / 'manifest.json').read_text())
        self.layout = struct.Struct('<BB6x' + 'Q' * self.width + 'Q' * order)
        self.size = self.layout.size + 32 * self.width + 48
        self.f = (self.folder / 'nodes.bin').open('r+b' if writable else 'rb')
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_WRITE if writable else mmap.ACCESS_READ)
        require(len(self.mm) == self.size * self.meta['node_count'], 'Snapshot size mismatch')

    def get(self, i):
        require(0 <= i < self.meta['node_count'], 'Invalid node id')
        off = i * self.size
        leaf, n, *data = self.layout.unpack_from(self.mm, off)
        require(leaf in (0, 1) and 0 < n <= self.width, 'Invalid node header')
        keys = tuple(data[:n])
        links = tuple(data[self.width:self.width + n + int(not leaf)])
        p = off + self.layout.size
        coeffs = tuple((int.from_bytes(self.mm[p + 32 * j:p + 32 * j + 32], 'little') for j in range(self.width)))
        c = self.mm[p + 32 * self.width:p + 32 * self.width + 48]
        return Node(bool(leaf), keys, links, coeffs, c)

    def put_topology(self, i, leaf, keys, links):
        n = len(keys)
        w = self.width
        require(0 < n <= w and len(links) == n + int(not leaf), 'Invalid topology')
        self.layout.pack_into(self.mm, i * self.size, int(leaf), n, *keys, *[0] * (w - n), *links, *[0] * (self.order - len(links)))

    def put_auth(self, i, coeffs, c):
        p = i * self.size + self.layout.size
        self.mm[p:p + 32 * self.width + 48] = b''.join((x.to_bytes(32, 'little') for x in coeffs)) + c

    def close(self):
        self.mm.close()
        self.f.close()

class Records:

    def __init__(self, folder, count):
        self.f = (Path(folder) / 'records.bin').open('rb')
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        self.count = count
        require(len(self.mm) == count * PAIR.size, 'Wrong record count')

    def __len__(self):
        return self.count

    def __getitem__(self, i):
        if not 0 <= i < self.count:
            raise IndexError(i)
        return self.pair(i)[0]

    def pair(self, i):
        return PAIR.unpack_from(self.mm, i * PAIR.size)

    def close(self):
        self.mm.close()
        self.f.close()

def encode_root(root):
    height, data = root
    return {'height': height, 'entries': [{'index': e.index, 'count': e.count, 'key': e.key, 'left': e.left.hex(), 'right': e.right.hex()} for e in data]} if height else {'height': height, 'commitment': data.hex()}

def decode_root(data):
    h = data['height']
    if not h:
        return (h, bytes.fromhex(data['commitment']))
    return (h, tuple((Entry(e['index'], e['count'], e['key'], bytes.fromhex(e['left']), bytes.fromhex(e['right'])) for e in data['entries'])))

def source_records(path, meta):
    import ZODB
    import ZODB.FileStorage
    storage = ZODB.FileStorage.FileStorage(str(path), read_only=True)
    db = ZODB.DB(storage)
    conn = db.open()
    try:
        s = conn.root()['snapshot']
        m = s['metadata']
        require(m['order'] == meta['order'] and m['power'] == meta['depth'] and (m['capacity'] == meta['capacity']) and (m['keyCount'] == meta['occupied']), 'Legacy metadata mismatch')
        require(s['rootNodeId'] == 0, 'Unexpected legacy root ID')
        meta['node_count'] = int(s['nodeCount'])
        meta['height'] = int(m['shape']['height'])
        yield None
        for chunk in s['nodeChunks']:
            for r in chunk:
                n = r['scalarState']
                leaf = bool(n['is_leaf'])
                keys = tuple(n['keys'])
                yield (leaf, keys, tuple(r['childIds']), tuple(n['values']) if leaf else ())
            conn.cacheMinimize()
    finally:
        conn.close()
        db.close()
        storage.close()
import gc

def sampleSlotLayout(capacity, populatedCount, keyMax, rng):
    """Random occupied indices + distinct sorted keys from [1, keyMax]."""
    while True:
        fullIndices = sorted(rng.sample(range(capacity), populatedCount))
        if fullIndices[-1] - fullIndices[0] + 1 > populatedCount:
            break
    sampledKeys = set()
    while len(sampledKeys) < populatedCount:
        sampledKeys.add(rng.randint(1, keyMax))
    return (fullIndices, sorted(sampledKeys))

def synthetic_records(meta, seed):
    """Generate records and B+ topology from scratch."""
    import gc
    order = meta['order']
    depth = meta['depth']
    count = meta['occupied']
    capacity = meta['capacity']
    key_max = meta['key_max']
    rng = random.Random(seed + order + depth)
    labels, keys = sampleSlotLayout(capacity, count, key_max, rng)
    require(len(labels) == len(keys) == count, 'Incorrect sampled record count')
    insertion_order = list(range(count))
    rng.shuffle(insertion_order)
    tree = VPlusTree(order)
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for done, rank in enumerate(insertion_order, 1):
            tree.insert(keys[rank], labels[rank])
            if done % 1000000 == 0:
                print(f'Inserted {done:,}/{count:,} records', flush=True)
    finally:
        if gc_was_enabled:
            gc.enable()
    del labels, keys, insertion_order

    def dfs():
        stack = [tree.root]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.children))
    node_count = 0
    for node in dfs():
        node._snapshot_id = node_count
        node_count += 1
    meta['node_count'] = node_count
    meta['height'] = tree.getHeight()
    meta['seed'] = seed
    yield None
    for node in dfs():
        children = tuple((child._snapshot_id for child in node.children))
        values = tuple((record_line(key, label) for key, label in zip(node.keys, node.values))) if node.is_leaf else ()
        yield (node.is_leaf, tuple(node.keys), children, values)

def read_ids(path, batch=512):
    with path.open('rb') as f:
        while True:
            b = f.read(batch * ID.size)
            if not b:
                break
            yield [x[0] for x in ID.iter_unpack(b)]
_WORKER_STORE = None
_WORKER_KZG = None

def init_worker(folder, order, meta, public):
    global _WORKER_STORE, _WORKER_KZG
    _WORKER_STORE = Store(folder, order, meta=meta)
    _WORKER_KZG = KZG(public)

def compute_batch(ids):
    out = []
    for i in ids:
        n = commit_node(_WORKER_STORE, _WORKER_STORE.get(i), _WORKER_KZG, _WORKER_STORE.width)
        out.append((i, n.coeffs, n.commitment))
    return out

def generate(order, depth, args):
    cap = order ** depth
    count = 4 * cap // 5
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    meta = {'format': 'vplus-pointer-v1', 'configuration': f'{order}_{depth}', 'order': order, 'depth': depth, 'capacity': cap, 'occupied': count, 'nominal_empty': cap - count, 'key_max': 1 << cap.bit_length(), 'source': str(args.legacy) if args.legacy else 'synthetic pilot', 'vector_width': order - 1}
    source = source_records(Path(args.legacy), meta) if args.legacy else synthetic_records(meta, args.seed)
    next(source)
    layout = struct.Struct('<BB6x' + 'Q' * (order - 1) + 'Q' * order)
    size = layout.size + 32 * (order - 1) + 48
    with (out / 'nodes.bin').open('xb') as f:
        f.truncate(size * meta['node_count'])
    store = Store(out, order, writable=True, meta=meta)
    levels = [(out / f'level_{d}.bin').open('xb') for d in range(meta['height'] + 1)]
    depths = bytearray(meta['node_count'])
    leaf_count = seen = 0
    last_key = 0
    last_label = -1
    print('MIGRATING B+ TOPOLOGY', flush=True)
    with (out / 'records.bin').open('xb') as records, (out / 'leaf_values.jsonl').open('x', encoding='utf-8') as jsonl:
        for i, (leaf, keys, children, values) in enumerate(source):
            d = depths[i]
            levels[d].write(ID.pack(i))
            if leaf:
                require(d == meta['height'] and len(keys) == len(values), 'Wrong leaf structure')
                leaf_count += 1
                labels = []
                for key, value in zip(keys, values):
                    require(isinstance(value, str), 'Legacy value is not a record string')
                    label = int(value.rsplit(' ', 1)[-1])
                    require(last_key < key <= meta['key_max'] and last_label < label < cap and (value == record_line(key, label)), 'Legacy sorted data/label mismatch')
                    records.write(PAIR.pack(key, label))
                    jsonl.write(json.dumps(value, ensure_ascii=False) + '\n')
                    labels.append(label)
                    seen += 1
                    last_key, last_label = (key, label)
                store.put_topology(i, True, keys, labels)
            else:
                for c in children:
                    require(i < c < meta['node_count'], 'Legacy DFS child order mismatch')
                    depths[c] = d + 1
                store.put_topology(i, False, keys, children)
            if (i + 1) % 1000000 == 0:
                print(f'Topology nodes {i + 1:,}', flush=True)
    require(i + 1 == meta['node_count'] and seen == count, 'Incorrect snapshot counts')
    for f in levels:
        f.close()
    del depths
    store.mm.flush()
    meta.update(leaf_count=leaf_count, physical_leaf_capacity=leaf_count * (order - 1), physical_zero_slots=leaf_count * (order - 1) - count)
    public = KZG.SetupVPlus(order - 1)
    (out / 'srs.json').write_text(json.dumps(public, indent=2))
    print('BUILDING POINTER COMMITMENTS BOTTOM-UP', flush=True)
    pool = None
    try:
        if args.workers > 1:
            pool = mp.get_context('fork').Pool(args.workers, initializer=init_worker, initargs=(out, order, meta, public))
        else:
            init_worker(out, order, meta, public)
        for d in range(meta['height'], -1 if meta['height'] == 0 else 0, -1):
            batches = read_ids(out / f'level_{d}.bin')
            done = 0
            results = pool.imap(compute_batch, batches, chunksize=1) if pool else map(compute_batch, batches)
            for batch in results:
                for i, coeffs, c in batch:
                    store.put_auth(i, coeffs, c)
                done += len(batch)
                if done % 131072 == 0:
                    print(f'Level {d}: {done:,}', flush=True)
            store.mm.flush()
            print(f'Level {d}: {done:,} commitments built', flush=True)
        if pool:
            pool.close()
            pool.join()
            pool = None
        root = encode_root(root_public(store, 0, meta['height']))
        (out / 'trusted_root.json').write_text(json.dumps(root, indent=2))
        (out / 'manifest.json').write_text(json.dumps(meta, indent=2))
    finally:
        if pool:
            pool.terminate()
            pool.join()
        if args.workers == 1 and _WORKER_STORE:
            _WORKER_STORE.close()
        store.close()
    print(json.dumps(meta, indent=2), flush=True)
    print('SNAPSHOT COMPLETE (no redundant full commitment validation)', flush=True)


# ===== PROOFS =====
"""Function 2/3/4/6: one opening of a selected entry per committed vector.
One shared VerifyProof; semantic checks for ordering and absence use its output.
Root entries (not a separate KZG root polynomial) are authenticated by the client.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class Opening:
    commitment: bytes
    index: int
    value: int
    witness: bytes
    entry: object = None

@dataclass(frozen=True)
class Proof:
    root_entry: object
    sides: tuple
    steps: tuple
    key: object
    value: object

def pointer_entry(store, node, child):
    j = 0 if child == 0 else child - 1
    return (Entry(j, len(node.keys), node.keys[j], store.get(node.links[j]).commitment, store.get(node.links[j + 1]).commitment), child != 0)

def MembershipProof(store, slot, kzg):
    route, leaf, i = slot
    width = store.order - 1
    require(0 <= i < width, 'No such physical slot')
    key = leaf.keys[i] if i < len(leaf.keys) else None
    val = RetrieveState(leaf, i) if key is not None else None
    y = record_value(key, val) if key is not None else 0
    root_entry = None
    sides = []
    steps = []
    for depth, (node, child) in enumerate(route):
        entry, side = pointer_entry(store, node, child)
        sides.append(side)
        if depth == 0:
            root_entry = entry
        else:
            y0 = entry.field()
            steps.append(Opening(node.commitment, entry.index, y0, kzg.Open(node.coeffs, entry.index, y0), entry))
    steps.append(Opening(leaf.commitment, i, y, kzg.Open(leaf.coeffs, i, y)))
    return Proof(root_entry, tuple(sides), tuple(steps), key, val)

@dataclass(frozen=True)
class Position:
    key: object
    value: object
    route: tuple
    child_counts: tuple
    index: int

def VerifyProof(proof, trusted_root, kzg, width):
    """Verify using proof, trusted root and public SRS only. No server state."""
    height, root = trusted_root
    require(len(proof.steps) == max(1, height) and len(proof.sides) == height, 'Wrong path length')
    route = []
    counts = []

    def select(e, side):
        require(0 <= e.index < e.count <= width, 'Wrong separator index/count')
        require(side or e.index == 0, 'Noncanonical pointer')
        child = e.index + 1 if side else 0
        route.append(child)
        counts.append(e.count + 1)
        return e.right if side else e.left
    if height:
        e = proof.root_entry
        require(e is not None and e in root, 'Root entry not trusted')
        expected = select(e, proof.sides[0])
    else:
        expected = root
    for j, step in enumerate(proof.steps):
        require(step.commitment == expected and 0 <= step.index < width, 'Incorrect path link or index')
        if j < len(proof.steps) - 1:
            e = step.entry
            require(e is not None and e.index == step.index, 'Missing internal entry')
            y = e.field()
        else:
            require(step.entry is None, 'Not a leaf opening')
            require((proof.key is None) == (proof.value is None), 'Invalid NULL payload')
            y = 0 if proof.key is None else record_value(proof.key, proof.value)
        require(step.value == y and kzg.VerOpen(expected, step.index, y, step.witness), 'KZG verification failed')
        if j < len(proof.steps) - 1:
            expected = select(e, proof.sides[j + 1])
    return Position(proof.key, proof.value, tuple(route), tuple(counts), proof.steps[-1].index)

def VerifyMembership(proof, root, kzg, width, key, value):
    p = VerifyProof(proof, root, kzg, width)
    require(p.key == key and p.value == value, 'Unexpected requested key/value')
    return p

def first(p):
    return p.index == 0 and all((x == 0 for x in p.route))

def last_leaf(p):
    return all((i == n - 1 for i, n in zip(p.route, p.child_counts)))

def leaf_end(p, z, width):
    if p.index == width - 1:
        require(z is None, 'Full leaf has no following NULL slot')
    else:
        require(z is not None and z.key is None and (z.route == p.route) and (z.index == p.index + 1), 'Missing authenticated next zero')

def adjacent(a, b, z, width):
    if a.route == b.route:
        require(b.index == a.index + 1 and z is None, 'Not adjacent in leaf')
        return
    leaf_end(a, z, width)
    require(b.index == 0 and len(a.route) == len(b.route), 'Wrong boundary')
    d = next((i for i, (x, y) in enumerate(zip(a.route, b.route)) if x != y))
    require(a.child_counts[d] == b.child_counts[d] and b.route[d] == a.route[d] + 1, 'Leaves not neighboring subtrees')
    require(all((a.route[i] == a.child_counts[i] - 1 for i in range(d + 1, len(a.route)))) and all((b.route[i] == 0 for i in range(d + 1, len(b.route)))), 'Not consecutive leaves')

def end_proof(store, slot, kzg):
    r, n, i = slot
    return MembershipProof(store, (r, n, i + 1), kzg) if i < store.order - 2 else None

def ProofOfOrdering(store, loc, kzg):
    a, _ = neighbors(store, loc, True)
    if a is None:
        return (None, None)
    z = end_proof(store, a, kzg) if a[0] != loc[0] else None
    return (MembershipProof(store, a, kzg), z)

def VerifyOrdering(bundle, target, root, kzg, width):
    a, z = bundle
    if a is None:
        require(z is None and first(target), 'Not first record')
        return
    a = VerifyProof(a, root, kzg, width)
    z = VerifyProof(z, root, kzg, width) if z is not None else None
    require(a.key is not None and a.key < target.key, 'Wrong predecessor')
    adjacent(a, target, z, width)

def NonMembershipProof(store, loc, kzg):
    require(not loc[3], 'Key present')
    a, b = neighbors(store, loc)
    case = 1 if a is None else 4 if b is None else 2 if a[0] == b[0] else 3
    z = end_proof(store, a, kzg) if case in (3, 4) else None
    return (case, MembershipProof(store, a, kzg) if a else None, MembershipProof(store, b, kzg) if b else None, z)

def VerifyNonMembership(bundle, key, root, kzg, width):
    case, a, b, z = bundle
    a = VerifyProof(a, root, kzg, width) if a else None
    b = VerifyProof(b, root, kzg, width) if b else None
    z = VerifyProof(z, root, kzg, width) if z else None
    if a is not None:
        require(a.key is not None and a.key < key, 'Wrong lower bound')
    if b is not None:
        require(b.key is not None and key < b.key, 'Wrong upper bound')
    if case == 1:
        require(a is None and b is not None and (z is None) and first(b), 'Wrong first boundary')
    elif case == 4:
        require(a is not None and b is None and last_leaf(a), 'Wrong last boundary')
        leaf_end(a, z, width)
    elif case in (2, 3):
        require(a is not None and b is not None and ((a.route == b.route) == (case == 2)), 'Wrong absence case')
        adjacent(a, b, z, width)
    else:
        raise ValueError('Unknown case')

def stats(bundle):
    if isinstance(bundle, Proof):
        paths = [bundle]
    else:
        paths = [x for x in bundle if isinstance(x, Proof)]
    checks = sum((len(x.steps) for x in paths))
    size = 0
    for p in paths:
        size += 1 + 8 + 8 + len(p.sides) + (120 if p.root_entry else 0)
        size += sum((137 + (120 if s.entry else 0) for s in p.steps))
        if p.key is not None:
            size += 8 + len(p.value.encode('utf-8'))
    return {'paths': len(paths), 'kzg_checks': checks, 'pairing_terms': 2 * checks, 'logical_proof_bytes': size}


# ===== PROTOCOLS =====
"""V+ tree manuscript protocols.

The trusted root is supplied by the verifier.
Mutations use private overlays for independent trials.
"""
from time import perf_counter_ns

def measure(fn, *args):
    start = perf_counter_ns()
    result = fn(*args)
    return (result, (perf_counter_ns() - start) / 1000000.0)

def SetupVPlus(order, public=None):
    """Protocol 1: initialize public KZG parameters."""
    require(order >= 3, 'Invalid tree order')
    if public is None:
        public = KZG.SetupVPlus(order - 1)
    return (KZG(public), public)

def ReadVPlus(store, root_id, trusted_root, key, kzg):
    """Protocol 3: authenticated lookup."""
    width = store.order - 1
    loc, search = measure(SearchPath, store, root_id, key)
    if loc[3]:
        value = RetrieveState(loc[1], loc[2])
        proof, mc = measure(MembershipProof, store, loc[:3], kzg)
        position, mv = measure(VerifyMembership, proof, trusted_root, kzg, width, key, value)
        ordering, oc = measure(ProofOfOrdering, store, loc, kzg)
        _, ov = measure(VerifyOrdering, ordering, position, trusted_root, kzg, width)
        a = stats(proof)
        b = stats(ordering)
        return {'present': True, 'value': value, 'proofs': (proof, ordering), 'paths': a['paths'] + b['paths'], 'checks': a['kzg_checks'] + b['kzg_checks'], 'search_ms': search, 'compute_ms': mc + oc, 'verify_ms': mv + ov}
    bundle, nc = measure(NonMembershipProof, store, loc, kzg)
    _, nv = measure(VerifyNonMembership, bundle, key, trusted_root, kzg, width)
    s = stats(bundle)
    return {'present': False, 'value': None, 'proofs': bundle, 'paths': s['paths'], 'checks': s['kzg_checks'], 'search_ms': search, 'compute_ms': nc, 'verify_ms': nv}

def _MutateVPlus(store, root_id, trusted_root, key, value, label, kzg, insert):
    pre = ReadVPlus(store, root_id, trusted_root, key, kzg)
    if pre['present'] == insert:
        return {'success': False, 'pre': pre}
    overlay = Overlay(store, kzg, store.order)
    try:

        def mutation():
            nr, nh = overlay.BuildTree(root_id, trusted_root[0], key, value, label, insert=insert)
            candidate = root_public(overlay, nr, nh)
            return (nr, nh, candidate)
        (nr, nh, candidate), change_ms = measure(mutation)
        post = ReadVPlus(overlay, nr, candidate, key, kzg)
        require(post['present'] and post['value'] == value, 'Post-operation verification failed')
        result = {'success': True, 'pre': pre, 'post': post, 'candidate_root': candidate, 'height': nh, 'changed_nodes': dict(overlay.nodes), 'mutation_stats': dict(overlay.stats), 'commitment_update_ms': change_ms, 'core_ms': pre['search_ms'] + pre['compute_ms'] + pre['verify_ms'] + change_ms + post['search_ms'] + post['compute_ms'] + post['verify_ms']}
    finally:
        overlay.nodes.clear()
    require(root_public(store, root_id, trusted_root[0]) == trusted_root, 'Baseline root changed')
    return result

def InsertVPlus(store, root_id, trusted_root, key, value, label, kzg):
    """Protocol 2: verify absence and insert."""
    return _MutateVPlus(store, root_id, trusted_root, key, value, label, kzg, insert=True)

def UpdateVPlus(store, root_id, trusted_root, key, value, label, kzg):
    """Protocol 4: verify membership and update."""
    return _MutateVPlus(store, root_id, trusted_root, key, value, label, kzg, insert=False)


# ===== SNAPSHOT =====
"""Height-constrained V+ snapshot construction."""
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from itertools import accumulate
from array import array
import json
import shutil

def RebuildSnapshot(source, output, order, depth):
    source = Path(source).resolve()
    output = Path(output).resolve()
    require(not output.exists(), 'Output already exists')
    require(not output.is_relative_to(source), 'Output must not be inside source')
    old = json.loads((source / 'manifest.json').read_text())
    require(old['order'] == order and old['depth'] == depth and (old['occupied'] == 4 * order ** depth // 5), 'Source configuration mismatch')
    width = order - 1
    min_children = (order + 1) // 2
    leaf_count = old['leaf_count']
    counts = [0] * (depth + 1)
    counts[depth] = leaf_count
    for level in range(depth, 1, -1):
        children = counts[level]
        parents = max((children + order - 1) // order, 2 * min_children ** (level - 2))
        require(parents * min_children <= children <= parents * order, 'Cannot construct requested height')
        counts[level - 1] = parents
    counts[0] = 1
    require(2 <= counts[1] <= order, 'Invalid root fanout')
    starts = list(accumulate([0] + counts[:-1]))
    output.mkdir(parents=True)
    meta = dict(old)
    meta.update(height=depth, node_count=sum(counts), source=str(source), original_height=old['height'], construction='height_constrained_internal_rebuild', level_node_counts=counts, leaf_commitments_reused=leaf_count)
    for name in ('records.bin', 'leaf_values.jsonl', 'srs.json'):
        shutil.copy2(source / name, output / name)
    public = json.loads((output / 'srs.json').read_text())
    kzg, _ = SetupVPlus(order, public)
    old_store = Store(source, order, meta=old)
    try:
        with (output / 'nodes.bin').open('xb') as f:
            f.truncate(old_store.size * meta['node_count'])
        store = Store(output, order, writable=True, meta=meta)
        try:
            for level, count in enumerate(counts):
                with (output / f'level_{level}.bin').open('xb') as f:
                    for i in range(starts[level], starts[level] + count):
                        f.write(ID.pack(i))
            minima = array('Q', [0]) * meta['node_count']
            seen = 0
            copied = 0
            last_key = 0
            with (source / 'records.bin').open('rb') as records:
                for batch in read_ids(source / f"level_{old['height']}.bin"):
                    for old_id in batch:
                        leaf = old_store.get(old_id)
                        require(leaf.leaf and order // 2 <= len(leaf.keys) <= width, 'Invalid leaf occupancy')
                        new_id = starts[depth] + copied
                        for key, label in zip(leaf.keys, leaf.links):
                            require(key > last_key, 'Incorrect global ordering')
                            require(PAIR.unpack(records.read(PAIR.size)) == (key, label), 'Dataset mismatch')
                            last_key = key
                            seen += 1
                        store.put_topology(new_id, True, leaf.keys, leaf.links)
                        store.put_auth(new_id, leaf.coeffs, leaf.commitment)
                        minima[new_id] = leaf.keys[0]
                        copied += 1
                require(not records.read(1), 'Unexpected additional records')
            require(seen == old['occupied'] and copied == leaf_count, 'Incorrect leaf or record count')
            rebuilt = 0
            for level in range(depth - 1, -1, -1):
                q, r = divmod(counts[level + 1], counts[level])
                cursor = starts[level + 1]
                for j in range(counts[level]):
                    n = q + int(j < r)
                    require((2 if level == 0 else min_children) <= n <= order, 'Incorrect internal occupancy')
                    links = tuple(range(cursor, cursor + n))
                    keys = tuple((minima[i] for i in links[1:]))
                    node_id = starts[level] + j
                    store.put_topology(node_id, False, keys, links)
                    minima[node_id] = minima[links[0]]
                    if level:
                        node = commit_node(store, store.get(node_id), kzg, width)
                        store.put_auth(node_id, node.coeffs, node.commitment)
                        rebuilt += 1
                    cursor += n
                require(cursor == starts[level + 1] + counts[level + 1], 'Incorrect child partition')
                print(f'Level {level}: {counts[level]:,} nodes', flush=True)
            meta['internal_commitments_recomputed'] = rebuilt
            root = root_public(store, 0, depth)
            store.mm.flush()
            (output / 'trusted_root.json').write_text(json.dumps(encode_root(root), indent=2))
            (output / 'manifest.json').write_text(json.dumps(meta, indent=2))
        finally:
            store.close()
    finally:
        old_store.close()
    print('Height:', depth)
    print('Records:', seen)
    print('Nodes:', sum(counts))
    print('Leaves:', copied)
    print('Internal commitments:', rebuilt)
    return output

def GenerateSnapshot(order, depth, output, seed=2026, workers=1, source=None):
    output = Path(output).resolve()
    require(not output.exists(), 'Output already exists')
    if source is not None:
        return RebuildSnapshot(source, output, order, depth)
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix='vplus_build_', dir=output.parent) as temp:
        intermediate = Path(temp) / 'initial'
        args = SimpleNamespace(output=intermediate, legacy=None, seed=seed, workers=workers, synthetic=True)
        generate(order, depth, args)
        RebuildSnapshot(intermediate, output, order, depth)
    manifest = output / 'manifest.json'
    meta = json.loads(manifest.read_text())
    meta['source'] = 'generated from scratch'
    meta['seed'] = seed
    manifest.write_text(json.dumps(meta, indent=2))
    return output

def rewrite_update_jsonl(original, working, rank, old, new, count):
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

def rewrite_jsonl(original,working,rank,old,new,count,insert=False):
    """Same parse-per-line, rank-based stream, flush and fsync as Verkle UPDATE.
    For INSERT, add one record before rank; all unrelated bytes remain unchanged.
    """
    if not insert:
        return rewrite_update_jsonl(original, working, rank, old, new, count)
    temp=working.with_suffix('.tmp')
    require(not working.exists() and not temp.exists(),'Working file exists')
    changed=lines=0
    encoded=(json.dumps(new,ensure_ascii=False)+'\n').encode('utf-8')
    try:
        with original.open('rb') as src,temp.open('xb') as dst:
            for i,raw in enumerate(src):
                record=json.loads(raw)
                if i==rank:
                    if insert:
                        dst.write(encoded);dst.write(raw)
                    else:
                        require(record==old,'Wrong original record');dst.write(encoded)
                    changed+=1
                else:dst.write(raw)
                lines+=1
            if insert and rank==lines:
                dst.write(encoded);changed+=1
            require(changed==1 and lines==count,'Wrong JSONL record count')
            dst.flush();os.fsync(dst.fileno())
        os.replace(temp,working)
    finally:
        if temp.exists():temp.unlink()


# ===== EXPERIMENT EXECUTION =====

import argparse
import csv
import gc
import hashlib
import json
import os
import random
import statistics

from bisect import bisect_left
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns


def snapshot_fingerprint(folder):

    result = {}

    for path in sorted(folder.iterdir()):

        if not path.is_file():
            continue

        h = hashlib.sha256()

        with path.open("rb") as f:

            for block in iter(
                lambda: f.read(4*1024*1024), b""
            ):
                h.update(block)

        result[path.name] = h.hexdigest()

    return result


def QueryPlan(records, key_max, seed,
              operation, trials, query_csv=None):

    rng = random.Random(seed)
    seen = set()

    if query_csv is not None:

        with Path(query_csv).open(newline="") as f:
            rows = list(csv.DictReader(f))

        require(bool(rows), "Empty query CSV")

        for row in rows:

            start = perf_counter_ns()

            key = int(row["query_key"])

            rank = bisect_left(records, key)

            present = (
                rank < len(records)
                and records[rank] == key
            )

            require(
                1 <= key <= key_max,
                "Query outside key universe"
            )

            require(
                key not in seen,
                "Duplicate replay query"
            )

            if operation != "read":
                require(
                    present == (operation == "update"),
                    "Incorrect replay key presence"
                )

            seen.add(key)

            yield (
                key, rank, present,
                (perf_counter_ns()-start)/1e6
            )

        return

    require(trials > 0, "Invalid trial count")

    if operation == "read":

        require(
            trials % 2 == 0,
            "READ requires an even trial count"
        )

        kinds = (
            [True]*(trials//2)
            + [False]*(trials//2)
        )

        rng.shuffle(kinds)

    else:
        kinds = [operation == "update"]*trials

    require(
        kinds.count(True) <= len(records),
        "Insufficient present keys"
    )

    require(
        kinds.count(False) <= key_max-len(records),
        "Insufficient absent keys"
    )

    for present in kinds:

        start = perf_counter_ns()

        while True:

            key = (
                records[rng.randrange(len(records))]
                if present
                else rng.randint(1, key_max)
            )

            rank = bisect_left(records, key)

            found = (
                rank < len(records)
                and records[rank] == key
            )

            if key not in seen and found == present:

                seen.add(key)
                break

        yield (
            key, rank, present,
            (perf_counter_ns()-start)/1e6
        )


def ProofMetrics(result):

    if result["present"]:

        a, b = result["proofs"]

        size = (
            stats(a)["logical_proof_bytes"]
            + stats(b)["logical_proof_bytes"]
        )

    else:

        size = stats(
            result["proofs"]
        )["logical_proof_bytes"]

    return {
        "paths": result["paths"],
        "kzg_checks": result["checks"],
        "witness_bytes": 48*result["checks"],
        "logical_proof_bytes": size
    }


def RunExperiment(operation, args):

    snapshot = args.snapshot.resolve()
    output = args.output.resolve()

    require(
        not output.exists(),
        "Output CSV already exists"
    )

    require(
        not output.is_relative_to(snapshot),
        "Output must be outside baseline snapshot"
    )

    output.parent.mkdir(
        parents=True, exist_ok=True
    )

    meta = json.loads(
        (snapshot/"manifest.json").read_text()
    )

    order = meta["order"]
    depth = meta["depth"]
    count = meta["occupied"]

    require(
        order in (5, 6, 7)
        and depth in (6, 9),
        "Unsupported configuration"
    )

    require(
        meta["height"] == depth,
        "Snapshot height mismatch"
    )

    require(
        count == 4*order**depth//5,
        "Incorrect baseline occupancy"
    )

    before = snapshot_fingerprint(snapshot)

    kzg, _ = SetupVPlus(
        order,
        json.loads(
            (snapshot/"srs.json").read_text()
        )
    )

    store = Store(snapshot, order, meta=meta)
    records = Records(snapshot, count)

    root = decode_root(
        json.loads(
            (snapshot/"trusted_root.json").read_text()
        )
    )

    require(
        root_public(store, 0, depth) == root,
        "Invalid trusted root"
    )

    rows = []
    gc_enabled = gc.isenabled()

    try:

        gc.disable()

        with TemporaryDirectory(
            prefix="vplus_trials_",
            dir=output.parent
        ) as temp:

            working = Path(temp)/"working.jsonl"

            plan = QueryPlan(
                records,
                meta["key_max"],
                args.seed,
                operation,
                args.trials,
                args.query_csv
            )

            for n, item in enumerate(plan, 1):

                key, rank, present, sampling = item

                row = {
                    "configuration": f"{order}_{depth}",
                    "operation": operation.upper(),
                    "trial": n,
                    "query_key": key,
                    "query_type": (
                        "membership" if present
                        else "nonmembership"
                    ),
                    "key_sampling_ms": sampling,
                    "pointer_search_ms": 0.0,
                    "pre_compute_ms": 0.0,
                    "pre_verify_ms": 0.0,
                    "file_update_ms": 0.0,
                    "commitment_update_ms": 0.0,
                    "post_search_ms": 0.0,
                    "post_compute_ms": 0.0,
                    "post_verify_ms": 0.0,
                    "commitments_recomputed": 0,
                    "leaf_splits": 0,
                    "internal_splits": 0,
                    "root_split": 0,
                    "height_before": depth,
                    "height_after": depth
                }

                if operation == "read":

                    result = ReadVPlus(
                        store, 0, root, key, kzg
                    )

                    require(
                        result["present"] == present,
                        "READ presence mismatch"
                    )

                    row.update(
                        pointer_search_ms=
                            result["search_ms"],
                        pre_compute_ms=
                            result["compute_ms"],
                        pre_verify_ms=
                            result["verify_ms"]
                    )

                    for k, v in ProofMetrics(
                        result
                    ).items():
                        row[f"pre_{k}"] = v

                    for k in ProofMetrics(result):
                        row[f"post_{k}"] = 0

                else:

                    insert = operation == "insert"

                    if insert:
                        old_value = None
                        value = record_line(key, rank)

                    else:

                        _, label = records.pair(rank)

                        old_value = record_line(
                            key, label
                        )

                        value = old_value + " | updated"

                    fn = (
                        InsertVPlus if insert
                        else UpdateVPlus
                    )

                    result = fn(
                        store, 0, root,
                        key, value, rank, kzg
                    )

                    require(
                        result["success"],
                        "Operation rejected"
                    )

                    pre = result["pre"]
                    post = result["post"]

                    # Measure the original streaming
                    # JSONL rewrite independently.

                    start = perf_counter_ns()

                    rewrite_jsonl(
                        snapshot/"leaf_values.jsonl",
                        working,
                        rank,
                        old_value,
                        value,
                        count,
                        insert=insert
                    )

                    file_ms = (
                        perf_counter_ns()-start
                    )/1e6

                    working.unlink()

                    row.update(
                        pointer_search_ms=
                            pre["search_ms"],
                        pre_compute_ms=
                            pre["compute_ms"],
                        pre_verify_ms=
                            pre["verify_ms"],
                        file_update_ms=file_ms,
                        commitment_update_ms=
                            result["commitment_update_ms"],
                        post_search_ms=
                            post["search_ms"],
                        post_compute_ms=
                            post["compute_ms"],
                        post_verify_ms=
                            post["verify_ms"],
                        height_after=result["height"]
                    )

                    row.update(
                        result["mutation_stats"]
                    )

                    for phase, proof in (
                        ("pre", pre),
                        ("post", post)
                    ):

                        for k, v in ProofMetrics(
                            proof
                        ).items():
                            row[f"{phase}_{k}"] = v

                    restored = SearchPath(
                        store, 0, key
                    )

                    require(
                        restored[3] == present,
                        "Baseline presence changed"
                    )

                    if present:

                        require(
                            RetrieveState(
                                restored[1],
                                restored[2]
                            ) == old_value,
                            "Baseline value changed"
                        )

                require(
                    root_public(store, 0, depth) == root,
                    "Baseline root changed"
                )

                row["derived_without_file_ms"] = sum(
                    row[k] for k in (
                        "key_sampling_ms",
                        "pointer_search_ms",
                        "pre_compute_ms",
                        "pre_verify_ms",
                        "commitment_update_ms",
                        "post_search_ms",
                        "post_compute_ms",
                        "post_verify_ms"
                    )
                )

                row["total_ms"] = (
                    row["derived_without_file_ms"]
                    + row["file_update_ms"]
                )

                row["all_proofs_verified"] = True
                row["baseline_restored"] = True

                rows.append(row)

                if n % 25 == 0:
                    print(
                        f"{operation.upper()} "
                        f"{n} trials complete",
                        flush=True
                    )

    finally:

        records.close()
        store.close()

        if gc_enabled:
            gc.enable()

    require(
        snapshot_fingerprint(snapshot) == before,
        "Baseline snapshot modified"
    )

    require(bool(rows), "No completed trials")

    with output.open("x", newline="") as f:

        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )

        writer.writeheader()
        writer.writerows(rows)

    totals = [r["total_ms"] for r in rows]

    print("Operation:", operation.upper())
    print("Trials:", len(rows))
    print("Mean:", statistics.mean(totals), "ms")

    if len(totals) > 1:
        print("SD:", statistics.stdev(totals), "ms")

    print("All proofs verified: PASS")
    print("Baseline preservation: PASS")
    print("CSV:", output)


def OperationMain(operation):

    parser = argparse.ArgumentParser(
        description=f"V+ Tree {operation.upper()}"
    )

    parser.add_argument(
        "--snapshot", type=Path, required=True
    )

    parser.add_argument(
        "--output", type=Path, required=True
    )

    parser.add_argument(
        "--trials", type=int, default=1000
    )

    parser.add_argument(
        "--seed", type=int, default=2026
    )

    parser.add_argument(
        "--query-csv", type=Path, default=None
    )

    RunExperiment(
        operation, parser.parse_args()
    )
