"""Equal-order padded EMB-tree benchmark (Li et al., SIGMOD 2006, Sections 3.3 and 4.3).
External and embedded fanout are equal. Retain one padded embedded group per node.
Zero-valued hashes represent unused slots, not records. The paper permits discarding
this one-node embedded tree; retaining padding is an explicit experimental variant.
Deterministic 1024-bit RSA benchmark keys only. Load trusted local snapshots only.
"""
import argparse, csv, gc, hashlib, json, os, pickle, random, shutil, socket, statistics as st, sys, tempfile, time
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from time import perf_counter_ns
clock = time.perf_counter_ns


# Original hashing.py (SHA-256 776bf6281d8ada6803b196d9310f16e83acb8864313053dbb253c61bbfa9f67f)
HASH_SIZE = 32

RECORD_TAG = b"\x00"

NODE_TAG = b"\x01"

EMPTY = bytes(HASH_SIZE)

def H(data):
    return hashlib.sha256(data).digest()

def encode_record(key, value):
    """Turn a record into bytes, the same way every time.

    key:   written as decimal text (353 -> "353", -5 -> "-5"), with its length in front
    value: UTF-8 text, with its length in front
    The lengths make the bytes unambiguous: two different records never give the
    same bytes (without them, (1, "23") and (12, "3") would both be "123").
    """
    k = str(key).encode("utf-8")
    v = value.encode("utf-8")
    return len(k).to_bytes(4, "big") + k + len(v).to_bytes(4, "big") + v

def record_hash(key, value):
    """h = H(0x00 | record)"""
    return H(RECORD_TAG + encode_record(key, value))

def node_hash(entry_hashes):
    """h = H(0x01 | h_1 | h_2 | ... | h_n)"""
    return H(NODE_TAG + b"".join(entry_hashes))

# Original signature.py (SHA-256 052a5849ced889f93974d97dca2d994139854b87ce01504b301c7b3dcd7ce274)
KEY_BITS = 1024

PUBLIC_EXPONENT = 65537

KEY_SEED_OFFSET = 7777

_SHA256_DIGEST_INFO = bytes.fromhex('3031300d060960864801650304020105000420')

def _is_probable_prime(n, rng, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):  # Miller-Rabin
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def _random_prime(bits, rng):
    while True:
        # top two bits set, so p * q has exactly 2 * bits bits; odd
        candidate = rng.getrandbits(bits) | (0b11 << (bits - 2)) | 1
        if (candidate - 1) % PUBLIC_EXPONENT and _is_probable_prime(candidate, rng):
            return candidate

class OwnerKey:
    """The owner's RSA key pair. `public()` is what the client gets."""

    def __init__(self, seed, bits=KEY_BITS):
        rng = random.Random(seed)
        while True:
            p = _random_prime(bits // 2, rng)
            q = _random_prime(bits // 2, rng)
            if p != q and (p * q).bit_length() == bits:
                break
        self.n, self.e = p * q, PUBLIC_EXPONENT
        self.d = pow(self.e, -1, (p - 1) * (q - 1))
        self.p, self.q = p, q
        self.dp, self.dq = self.d % (p - 1), self.d % (q - 1)
        self.q_inv = pow(q, -1, p)
        self.size = (bits + 7) // 8  # signature length in bytes

    def public(self):
        return PublicKey(self.n, self.e)

    def sign(self, message):
        """Sign `message` (the root hash). Returns `size` bytes."""
        m = int.from_bytes(_encode(message, self.size), 'big')
        s1 = pow(m, self.dp, self.p)  # CRT: two half-size exponentiations
        s2 = pow(m, self.dq, self.q)
        h = (self.q_inv * (s1 - s2)) % self.p
        return (s2 + h * self.q).to_bytes(self.size, 'big')

class PublicKey:

    def __init__(self, n, e):
        self.n, self.e = n, e
        self.size = (n.bit_length() + 7) // 8

    def verify(self, message, signature):
        """True if `signature` is the owner's signature on `message`."""
        if not isinstance(signature, bytes) or len(signature) != self.size:
            return False
        s = int.from_bytes(signature, 'big')
        if s >= self.n:
            return False
        return pow(s, self.e, self.n).to_bytes(self.size, 'big') == _encode(message, self.size)

def _encode(message, size):
    """EMSA-PKCS1-v1_5 encoding of SHA-256(message), `size` bytes long."""
    t = _SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    return b'\x00\x01' + b'\xff' * (size - len(t) - 3) + b'\x00' + t

def owner_key(experiment_seed, bits=KEY_BITS):
    """The same owner key in every worker and every run (generated outside all timers)."""
    return OwnerKey(experiment_seed + KEY_SEED_OFFSET, bits)

# Original mbtree.py (SHA-256 3a26bb3a7b0abf99b0aedda012dd93204330f60ae7087443c0d8c7cf2b5828f9)
class Leaf:
    """Up to `fanout` records, sorted by key, plus a link to the next leaf."""

    def __init__(self, keys, values, hashes):
        self.keys = keys
        self.values = values
        self.hashes = hashes     # hashes[i] = H(record i)
        self.next = None
        self.digest = None       # this node's hash
        self.small_tree = None

class Inner:
    """Up to `fanout` children and one signpost key between each pair.

    keys[i] is the smallest key in the subtree of children[i + 1].
    """

    def __init__(self, keys, children):
        self.keys = keys
        self.children = children
        self.digest = None       # this node's hash
        self.small_tree = None

def entry_hashes(node):
    """The h_i values of a node's entries."""
    if isinstance(node, Leaf):
        return node.hashes
    return [child.digest for child in node.children]

def _check_key(key):
    if not isinstance(key, int) or isinstance(key, bool):
        raise TypeError(f"key must be an int, got {type(key).__name__}")

def _check_types(key, value):
    _check_key(key)
    if not isinstance(value, str):
        raise TypeError(f"value must be a str, got {type(value).__name__}")

class MBTree:

    def __init__(self, fanout=4):
        if fanout < 3:
            raise ValueError("fanout must be at least 3")
        self.fanout = fanout
        self.root = Leaf([], [], [])
        self.height = 1  # number of levels; a tree with only a leaf has height 1
        self.size = 0    # number of records
        self._rehash(self.root)
        self.root_hash = self.root.digest  # the hash of an empty tree

    # ---------- search ----------

    def _descend(self, key):
        """Walk from the root to the leaf where `key` belongs.

        Returns (path, leaf), where path is a list of (inner_node, child_index)
        pairs from the root down: the steps taken to reach the leaf.
        """
        path = []
        node = self.root
        while isinstance(node, Inner):
            i = bisect_right(node.keys, key)  # keys equal to a signpost go right
            path.append((node, i))
            node = node.children[i]
        return path, node

    def _locate(self, key):
        """Find `key`. Returns (path, leaf, i) with leaf.keys[i] == key, or i = None if absent."""
        _check_key(key)
        path, leaf = self._descend(key)
        i = bisect_left(leaf.keys, key)
        if i < len(leaf.keys) and leaf.keys[i] == key:
            return path, leaf, i
        return path, leaf, None

    def search(self, key):
        """Return the value stored for `key`, or None if the key is not in the tree."""
        _, leaf, i = self._locate(key)
        if i is None:
            return None
        return leaf.values[i]

    def range_search(self, low, high):
        """Return [(key, value), ...] for every record with low <= key <= high, in key order."""
        _check_key(low)
        _check_key(high)
        _, leaf = self._descend(low)
        i = bisect_left(leaf.keys, low)
        result = []
        while leaf is not None:
            while i < len(leaf.keys):
                if leaf.keys[i] > high:
                    return result
                result.append((leaf.keys[i], leaf.values[i]))
                i += 1
            leaf = leaf.next
            i = 0
        return result

    def _key_before(self, key):
        """The largest key in the tree that is smaller than `key`, or None."""
        path, leaf = self._descend(key)
        i = bisect_left(leaf.keys, key)
        if i > 0:
            return leaf.keys[i - 1]
        # Everything in this leaf is >= key: go up until I can step one child
        # to the left, then down that subtree's right edge to its last key.
        for node, j in reversed(path):
            if j > 0:
                child = node.children[j - 1]
                while isinstance(child, Inner):
                    child = child.children[-1]
                return child.keys[-1]
        return None

    def _key_after(self, key):
        """The smallest key in the tree that is larger than `key`, or None."""
        _, leaf = self._descend(key)
        i = bisect_right(leaf.keys, key)
        if i < len(leaf.keys):
            return leaf.keys[i]
        if leaf.next is not None:
            return leaf.next.keys[0]
        return None

    def _range_span(self, low, high):
        """What a range proof must show: (records, first, last).

        records: every record with low <= key <= high.
        first..last: the keys to show = the records plus one boundary record on
        each side (paper Section 3.2): the largest key < low and the smallest
        key > high. Both are None for an empty tree.
        """
        records = self.range_search(low, high)
        before = self._key_before(low)
        after = self._key_after(high)
        first = before
        if first is None:
            first = records[0][0] if records else after
        last = after
        if last is None:
            last = records[-1][0] if records else before
        if first is not None and first > last:
            # Only when low > high and some keys lie between them: showing one of
            # those keys (it is > high and < low) proves the empty answer.
            first = last = after
        return records, first, last

    # ---------- insert ----------

    def insert(self, key, value):
        """Insert a new record and return a non-membership proof: the proof that
        `key` was not in the tree before, checked against the root from before
        this insert (verify_read(key, None, proof, old_root)).
        Raises KeyError if the key exists: then no such proof is possible."""
        _check_types(key, value)
        found, proof = self.read(key)
        if found is not None:
            raise KeyError(f"key {key} already exists")

        h = record_hash(key, value)  # the only record hashed on insert (before any change)
        path, leaf = self._descend(key)
        i = bisect_left(leaf.keys, key)
        leaf.keys.insert(i, key)
        leaf.values.insert(i, value)
        leaf.hashes.insert(i, h)
        self.size += 1

        changed = [leaf]  # every node whose contents changed, bottom-up
        node = leaf
        while self._overfull(node):
            # Too full: split it and add the new right half to the parent.
            if isinstance(node, Leaf):
                signpost, right = self._split_leaf(node)
            else:
                signpost, right = self._split_inner(node)
            changed.append(right)
            if path:
                parent, j = path.pop()
                parent.keys.insert(j, signpost)
                parent.children.insert(j + 1, right)
            else:
                # The root itself split: make a new root above the two halves.
                parent = Inner([signpost], [node, right])
                self.root = parent
                self.height += 1
            changed.append(parent)
            node = parent

        # Nodes further up keep their shape, but something below them changed.
        for node, _ in reversed(path):
            changed.append(node)
        for node in changed:  # bottom-up, so children are ready before their parent
            self._rehash(node)
        self.root_hash = self.root.digest
        return proof

    def _overfull(self, node):
        if isinstance(node, Leaf):
            return len(node.keys) > self.fanout  # paper-aligned leaf record capacity
        return len(node.children) > self.fanout

    def _split_leaf(self, leaf):
        """Split an over-full leaf. Returns (signpost copied up, new right leaf)."""
        keep = (len(leaf.keys) + 1) // 2  # the left half gets the extra record
        right = Leaf(leaf.keys[keep:], leaf.values[keep:], leaf.hashes[keep:])
        del leaf.keys[keep:]
        del leaf.values[keep:]
        del leaf.hashes[keep:]  # the record hashes move with their records
        right.next = leaf.next
        leaf.next = right
        return right.keys[0], right

    def _split_inner(self, node):
        """Split an over-full inner node. Returns (signpost moved up, new right node)."""
        keep = (len(node.children) + 1) // 2  # the left half gets the extra child
        signpost = node.keys[keep - 1]
        right = Inner(node.keys[keep:], node.children[keep:])
        del node.keys[keep - 1:]
        del node.children[keep:]
        return signpost, right

    # ---------- update ----------

    def update(self, key, new_value):
        """Change the value of an existing record. Raises KeyError if the key is missing."""
        _check_types(key, new_value)
        path, leaf, i = self._locate(key)
        if i is None:
            raise KeyError(f"key {key} not found")
        h = record_hash(key, new_value)  # before any change
        leaf.values[i] = new_value
        leaf.hashes[i] = h
        self._update_hashes(path, leaf, i)
        self.root_hash = self.root.digest

    # ---------- authenticated reads (the server's side) ----------

    def read(self, key):
        """Return (value, proof).

        Key found: the proof lists, for every node from the leaf up to the root,
        the hashes to the LEFT and to the RIGHT of the entry on the path:
            [(left_hashes, right_hashes), ...]   (leaf first, root last)
        The client hashes the record, puts it between left and right, hashes
        that node, and repeats up to the root (see verify.py).

        Key missing (README assumption 8): value is None and the proof is the range
        proof for [key, key]. It shows the two neighbouring records, so it
        proves the key is absent; a server cannot hide a record by just
        saying "not found".
        """
        path, leaf, i = self._locate(key)
        if i is None:
            records, proof = self.read_range(key, key)
            return None, proof
        proof = self._steps_in_node(leaf, i)
        for node, j in reversed(path):  # leaf's parent first, root last
            proof += self._steps_in_node(node, j)
        return leaf.values[i], proof

    def read_range(self, low, high):
        """Return (records, proof) for all records with low <= key <= high.

        Paper Section 3.2, Figure 4: the proof also carries one boundary record
        on each side (the largest key < low and the smallest key > high), so the
        client can check that nothing in the range was left out.

        The proof is a copy of the tree in which every part the client does not
        need is replaced by its hash. Each node is a list of items:
            bytes           the hash of a hidden record or hidden subtree
            (key, value)    a record that is shown
            list            a child node that is shown (same format, nested)
        The nesting is the paper's "node boundary information" (footnote 1).
        """
        records, first, last = self._range_span(low, high)
        return records, self._range_proof(self.root, first, last)

    def _range_proof(self, node, first, last):
        """One node of a range proof. Entries lo..hi are shown: in a leaf the records
        with first <= key <= last, in an inner node the children that the walks to
        `first` and `last` pass through. Every other entry is replaced by its hash."""
        shown = []
        if isinstance(node, Leaf):
            lo = bisect_left(node.keys, first)
            hi = bisect_right(node.keys, last) - 1
            for i in range(lo, hi + 1):
                shown.append((node.keys[i], node.values[i]))
        else:
            lo = bisect_right(node.keys, first)
            hi = bisect_right(node.keys, last)
            for i in range(lo, hi + 1):
                shown.append(self._range_proof(node.children[i], first, last))
        return self._show_in_node(node, lo, hi, shown)

    # ---------- one node: how it is hashed and shown (the EMB-tree changes these) ----------

    def _rehash(self, node):
        """Recompute the node's hash from its entries."""
        node.digest = node_hash(entry_hashes(node))

    def _update_hashes(self, path, leaf, i):
        """After record i of `leaf` changed: re-hash the leaf and every node above it."""
        self._rehash(leaf)
        for node, _ in reversed(path):  # leaf's parent first, root last
            self._rehash(node)

    def _steps_in_node(self, node, i):
        """Read-proof steps for entry i of a node: the hashes left and right of it."""
        hashes = entry_hashes(node)
        return [(hashes[:i], hashes[i + 1:])]

    def _show_in_node(self, node, lo, hi, shown):
        """The node as a range-proof list: the hashes left of the shown entries,
        the shown entries (lo..hi), then the hashes right of them."""
        hashes = entry_hashes(node)
        return hashes[:lo] + shown + hashes[hi + 1:]

    # ---------- inspection (used by tests and the demo) ----------

    def levels(self):
        """The keys of every node, level by level: [[root keys], [next level...], ...]."""
        out = []
        nodes = [self.root]
        while nodes:
            out.append([list(n.keys) for n in nodes])
            below = []
            for n in nodes:
                if isinstance(n, Inner):
                    below += n.children
            nodes = below
        return out

# Original EMB-tree authentication functions; equal-order padded configuration.
def group_hash(members):
    """A group of only EMPTY slots stays EMPTY; any other group is hashed as a node."""
    if all(m == EMPTY for m in members):
        return EMPTY
    return node_hash(members)

def build_small_tree(entry_hashes, fk, slots):
    """A node's small tree, as a list of levels: the first level is the entry
    hashes padded with EMPTY up to `slots`; the last level is [the node's hash]."""
    entries = list(entry_hashes)
    if slots is None:  # fk >= fanout: one group, exactly the MB-tree's node hash
        return [entries, [node_hash(entries)]]
    assert len(entries) <= slots, "more entries than slots"
    levels = [entries + [EMPTY] * (slots - len(entries))]
    while len(levels[-1]) > 1:
        below = levels[-1]
        above = []
        for start in range(0, len(below), fk):
            above.append(group_hash(below[start:start + fk]))
        levels.append(above)
    return levels

class EMBTree(MBTree):

    def __init__(self, fanout=5, fk=None):
        if fk is None: fk = fanout
        if fk != fanout or fanout < 2:
            raise ValueError("This benchmark requires equal external and embedded fanout")
        # set before MBTree.__init__, which already hashes the (empty) root
        self.fk = fk
        self.slots = fanout
        super().__init__(fanout)

    # ---------- the four changes ----------

    def _rehash(self, node):
        """Rebuild the node's small tree from its entries; its top is the node's hash."""
        node.small_tree = build_small_tree(entry_hashes(node), self.fk, self.slots)
        node.digest = node.small_tree[-1][0]

    def _update_hashes(self, path, leaf, i):
        """Paper Section 4.3: after record i of `leaf` changed, recompute only the
        path up each small tree, from the leaf to the root."""
        self._set_entry(leaf, i, leaf.hashes[i])
        child = leaf
        for node, j in reversed(path):  # leaf's parent first, root last
            self._set_entry(node, j, child.digest)
            child = node

    def _steps_in_node(self, node, i):
        """Read-proof steps for entry i: one step per level of the small tree, each
        with the other members of i's group (f_k - 1 hashes; paper: (f_k - 1) * d_k)."""
        steps = []
        for level in node.small_tree[:-1]:
            start = i - i % self.fk  # first member of i's group
            group = level[start:start + self.fk]
            steps.append((group[:i - start], group[i - start + 1:]))
            i = i // self.fk  # the group's position one level up
        return steps

    def _show_in_node(self, node, lo, hi, shown):
        """The node's small tree as a range-proof list, with entries lo..hi shown.
        Going up one level at a time, every group that holds a shown entry is
        opened (a list of its members); every other group stays a hash (EMPTY for
        a group of only empty slots)."""
        fk = self.fk
        levels = node.small_tree
        for level in levels[:-2]:  # every level below the top group
            group_lo, group_hi = lo // fk, hi // fk  # the groups that get opened
            # their members, in order: hashes, the shown part, hashes
            members = level[group_lo * fk:lo] + shown + level[hi + 1:(group_hi + 1) * fk]
            shown = []
            for start in range(0, len(members), fk):
                shown.append(members[start:start + fk])
            lo, hi = group_lo, group_hi
        top_group = levels[-2]
        return top_group[:lo] + shown + top_group[hi + 1:]

    # ---------- helper ----------

    def _set_entry(self, node, i, h):
        """Give entry i a new hash; recompute only its path up the node's small tree."""
        levels = node.small_tree
        levels[0][i] = h
        for d in range(1, len(levels)):
            i = i // self.fk
            start = i * self.fk
            levels[d][i] = group_hash(levels[d - 1][start:start + self.fk])
        node.digest = levels[-1][0]

# Equal-order padded EMB verification object (production equal-order runner).
def extract_indices(vo):
    indices=[]
    def walk(items,path):
        for i,x in enumerate(items):
            q=path+(i,)
            if isinstance(x,tuple): indices.append(q)
            elif isinstance(x,list): walk(x,q)
    walk(vo,())
    return indices

def build_proof(tree,first,last):
    vo=tree._range_proof(tree.root,first,last)
    return {'vo':vo,'indices':extract_indices(vo)}

def authenticate_proof(proof,trusted_root,fanout,height):
    seq=[]; indices=[]; empty=EMPTY
    def walk(node,path,depth):
        if not isinstance(node,list) or len(node)!=fanout or depth>height:
            raise ValueError('Invalid padded node')
        hs=[]; padding=False; used=0
        for i,x in enumerate(node):
            q=path+(i,)
            if isinstance(x,bytes) and x==empty:
                padding=True; hs.append(empty); continue
            if padding: raise ValueError('Non-trailing padding')
            used+=1
            if isinstance(x,bytes):
                if len(x)!=HASH_SIZE: raise ValueError('Invalid hash')
                h=x; seq.append(None)
            elif depth==height:
                if not isinstance(x,tuple) or len(x)!=2 or type(x[0]) is not int or not isinstance(x[1],str):
                    raise ValueError('Invalid record')
                h=record_hash(*x); seq.append(x); indices.append(q)
            else:
                h=walk(x,q,depth+1)
            hs.append(h)
        minimum=(1 if height==1 else 2) if depth==1 else (fanout+1)//2
        if not minimum<=used<=fanout: raise ValueError('Invalid node occupancy')
        return group_hash(hs)
    try:
        root=walk(proof['vo'],(),1)
        if root!=trusted_root or indices!=proof['indices']: return None
        positions=[i for i,x in enumerate(seq) if x is not None]
        if not positions: return None
        records=[seq[i] for i in positions]
        if not all(x[0]<y[0] for x,y in zip(records,records[1:])): return None
        first,last=positions[0],positions[-1]
        return dict(records=records,indices=indices,consecutive=None not in seq[first:last+1],
                    leftmost=first==0,rightmost=last==len(seq)-1,root=root)
    except (TypeError,ValueError,KeyError,IndexError,RecursionError,AttributeError,OverflowError):
        return None

def compute_nonmembership(tree, key):

    records, first, last = tree._range_span(
        key, key
    )

    if records:
        raise ValueError("Key already exists")

    if first is None or last is None:
        raise ValueError("Empty tree not supported")

    proof = build_proof(tree, first, last)

    if first == last:

        if key < first:

            case = 1

        elif key > last:

            case = 4

        else:

            raise ValueError("Invalid boundary")

    else:

        assert first < key < last

        left, right = proof["indices"]

        if left[:-1] == right[:-1]:

            case = 2

        else:

            case = 3

    proof["case"] = case

    return proof

def verify_nonmembership(
    key,
    proof,
    trusted_root,
    fanout,
    height
):

    authenticated = authenticate_proof(
        proof,
        trusted_root,
        fanout,
        height
    )

    if authenticated is None:
        return False

    records = authenticated["records"]
    indices = authenticated["indices"]

    case = proof.get("case")

    if case == 1:

        return (
            len(records) == 1
            and key < records[0][0]
            and authenticated["leftmost"]
        )

    if case == 2:

        if len(records) != 2:
            return False

        left, right = indices

        predecessor = records[0][0]
        successor = records[1][0]

        return (
            predecessor < key < successor
            and left[:-1] == right[:-1]
            and right[-1] == left[-1] + 1
            and authenticated["consecutive"]
        )

    if case == 3:

        if len(records) != 2:
            return False

        left, right = indices

        predecessor = records[0][0]
        successor = records[1][0]

        return (
            predecessor < key < successor
            and left[:-1] != right[:-1]
            and right[-1] == 0
            and authenticated["consecutive"]
        )

    if case == 4:

        return (
            len(records) == 1
            and records[0][0] < key
            and authenticated["rightmost"]
        )

    return False

def compute_membership(tree, key):

    if tree.search(key) is None:
        raise ValueError("Key does not exist")

    return build_proof(tree, key, key)

def verify_membership(
    key,
    value,
    proof,
    trusted_root,
    fanout,
    height
):

    authenticated = authenticate_proof(
        proof,
        trusted_root,
        fanout,
        height
    )

    return (
        authenticated is not None
        and authenticated["records"] == [(key, value)]
    )

def compute_ordering(tree, key):

    if tree.search(key) is None:
        raise ValueError("Key does not exist")

    predecessor = tree._key_before(key)

    if predecessor is None:

        # The newly inserted key is the first record.

        return build_proof(tree, key, key)

    # Reveal exactly the immediate predecessor and
    # the newly inserted record.

    return build_proof(
        tree,
        predecessor,
        key
    )

def verify_ordering(
    key,
    value,
    proof,
    trusted_root,
    fanout,
    height
):

    authenticated = authenticate_proof(
        proof,
        trusted_root,
        fanout,
        height
    )

    if authenticated is None:
        return False

    records = authenticated["records"]

    if len(records) == 1:

        # No predecessor: prove the new key is
        # the first record in the tree.

        return (
            records[0] == (key, value)
            and authenticated["leftmost"]
        )

    if len(records) != 2:
        return False

    predecessor = records[0][0]

    return (
        predecessor < key
        and records[1] == (key, value)
        and authenticated["consecutive"]
    )

# Original verify.py (SHA-256 8f192f51212552fa086bad3c38386a862e35c10cc81cc73d61ab3f9ae27132b7)
def _is_hash(h):
    return isinstance(h, bytes) and len(h) == HASH_SIZE

def root_from_path(h, steps):
    """Climb from hash h to the root.

    steps: [(left_hashes, right_hashes), ...], bottom step first.
    At each step the node's hash is H(0x01 | left | h | right).
    """
    for left, right in steps:
        h = node_hash(list(left) + [h] + list(right))
    return h

HIDDEN = None

def _rebuild(node, seq):
    """Hash one node of a range proof (recursively).

    Also appends what the client "sees" at the bottom of the tree to `seq`, in
    key order: a (key, value) record, or HIDDEN for a hash that stands for
    something not shown. EMPTY (an empty slot of an EMB-tree node) hides
    nothing, so it is not added. A server cannot use EMPTY to hide a record:
    the real hash is not EMPTY, so the root would change.
    """
    if not isinstance(node, list):
        raise ValueError("a node must be a list")
    hashes = []
    for item in node:
        if isinstance(item, bytes):    # hidden record or hidden subtree
            if not _is_hash(item):
                raise ValueError("bad hash")
            hashes.append(item)
            if item != EMPTY:
                seq.append(HIDDEN)
        elif isinstance(item, tuple):  # a record that is shown
            key, value = item
            hashes.append(record_hash(key, value))
            seq.append((key, value))
        elif isinstance(item, list):   # a child node that is shown
            hashes.append(_rebuild(item, seq))
        else:
            raise ValueError("unknown item in proof")
    if hashes and all(h == EMPTY for h in hashes):
        return EMPTY  # same rule as the EMB-tree: a group of only empty slots is EMPTY
    return node_hash(hashes)

def verify_range(low, high, records, proof, trusted_root):
    """True if `records` is exactly every record with low <= key <= high in the
    tree whose root hash is trusted_root: correct AND complete."""
    try:
        seq = []
        if _rebuild(proof, seq) != trusted_root:
            return False  # 1. correctness: the shown records really are in the tree

        shown = [i for i in range(len(seq)) if seq[i] is not HIDDEN]
        if not shown:
            return seq == [] and list(records) == []  # only an empty tree, with an empty answer
        first, last = shown[0], shown[-1]
        # 2. the shown records sit next to each other: nothing hidden between them
        if HIDDEN in seq[first:last + 1]:
            return False
        # (The records come out in key order: the owner built the tree sorted,
        # and the root hash fixes that order.)
        recs = [seq[i] for i in shown]
        # 3. left end: a boundary record below `low`, or nothing at all before it
        if not (recs[0][0] < low or first == 0):
            return False
        # 4. right end: a boundary record above `high`, or nothing at all after it
        if not (recs[-1][0] > high or last == len(seq) - 1):
            return False
        # 5. the answer is exactly the shown records inside the range
        return [(k, v) for k, v in recs if low <= k <= high] == list(records)
    except (TypeError, ValueError, AttributeError, RecursionError):
        return False

def verify_read(key, value, proof, trusted_root):
    """True if (key, value) is a record in the tree whose root hash is trusted_root.

    value None means "not found": then the proof must show that the key is
    absent (it is the range proof for [key, key]).
    """
    if value is None:
        return verify_range(key, key, [], proof, trusted_root)
    try:
        for left, right in proof:
            if not all(_is_hash(x) for x in list(left) + list(right)):
                return False  # malformed proof
        return root_from_path(record_hash(key, value), proof) == trusted_root
    except (TypeError, ValueError, AttributeError):
        return False

def _leaves(root):
    stack = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, Leaf):
            yield node
        elif isinstance(node, Inner):
            stack.extend(reversed(node.children))
        else:
            raise TypeError(type(node))

def save_snapshot(tree, filename):
    path = Path(filename)
    leaves = list(_leaves(tree.root))
    old_next = [leaf.next for leaf in leaves]
    try:
        for leaf in leaves:
            leaf.next = None
        tmp = path.with_suffix(path.suffix + '.tmp')
        with open(tmp, 'wb') as f:
            pickle.dump(tree, f, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, path)
    finally:
        for leaf, next_leaf in zip(leaves, old_next):
            leaf.next = next_leaf

def load_snapshot(filename):
    # Only load snapshots generated by trusted local benchmark scripts.
    with open(filename, 'rb') as f:
        tree = SnapshotUnpickler(f).load()
    previous = None
    for leaf in _leaves(tree.root):
        if previous is not None:
            previous.next = leaf
        previous = leaf
    if previous is not None:
        previous.next = None
    return tree

class SnapshotUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module in ('embtree_core', 'embtree', 'mbtree', 'mbtree_core') and name in ('EMBTree', 'MBTree', 'Leaf', 'Inner'):
            return globals()[name]
        raise pickle.UnpicklingError(f'Unexpected snapshot class: {module}.{name}')


def record_line(key):

    return f"This is key {key}"

def record_value(key):

    return hashlib.sha256(
        record_line(key).encode("utf-8")
    ).hexdigest()

def collect_leaves(node):

    if isinstance(node, Leaf):

        yield node

    else:

        for child in node.children:
            yield from collect_leaves(child)

def collect_records(tree):

    return [
        (k, v)
        for leaf in collect_leaves(tree.root)
        for k, v in zip(leaf.keys, leaf.values)
    ]

def rewrite_jsonl(path, new_key):

    # Rewrite the complete working JSONL file.
    # Preserve strict ascending key order.

    temporary = path.with_suffix(".jsonl.tmp")

    inserted = False

    old_count = 0
    previous_key = None

    try:

        with path.open("r", encoding="utf-8") as src:

            with temporary.open(
                "x", encoding="utf-8"
            ) as dst:

                for raw in src:

                    text = json.loads(raw)

                    prefix = "This is key "

                    assert text.startswith(prefix)

                    key = int(text[len(prefix):])

                    assert text == record_line(key)

                    if previous_key is not None:
                        assert previous_key < key

                    assert key != new_key

                    if not inserted and new_key < key:

                        dst.write(
                            json.dumps(record_line(new_key))
                            + "\n"
                        )

                        inserted = True

                    dst.write(raw)

                    previous_key = key
                    old_count += 1

                # Insertion at the end of the file.

                if not inserted:

                    dst.write(
                        json.dumps(record_line(new_key))
                        + "\n"
                    )

                    inserted = True

                dst.flush()
                os.fsync(dst.fileno())

        os.replace(temporary, path)

    finally:

        if temporary.exists():
            temporary.unlink()

    return old_count, old_count + 1

def insert_with_jsonl(tree, key, file_path):

    clock = time.perf_counter_ns

    old_root = tree.root_hash
    old_size = tree.size
    old_height = tree.height

    # ==================================================
    # PHASE 1: SEARCH
    # ==================================================

    t0 = clock()

    path, leaf = tree._descend(key)

    slot = bisect_left(leaf.keys, key)

    t1 = clock()

    if slot < len(leaf.keys):
        assert leaf.keys[slot] != key

    leaf_size_before = len(leaf.keys)

    # ==================================================
    # PHASE 2: INSERT RECORD AND HANDLE NODE SPLITS
    # ==================================================

    t2 = clock()

    value = record_value(key)
    digest = record_hash(key, value)

    leaf.keys.insert(slot, key)
    leaf.values.insert(slot, value)
    leaf.hashes.insert(slot, digest)

    tree.size += 1

    changed = [leaf]
    node = leaf

    leaf_splits = 0
    internal_splits = 0

    # Use the original B+ tree splitting algorithm.

    while tree._overfull(node):

        if isinstance(node, Leaf):

            signpost, right = tree._split_leaf(node)

            leaf_splits += 1

        else:

            signpost, right = tree._split_inner(node)

            internal_splits += 1

        changed.append(right)

        if path:

            parent, j = path.pop()

            parent.keys.insert(j, signpost)

            parent.children.insert(j + 1, right)

        else:

            parent = Inner(
                [signpost],
                [node, right]
            )

            tree.root = parent

            tree.height += 1

        changed.append(parent)

        node = parent

    for node, _ in reversed(path):

        changed.append(node)

    t3 = clock()

    # ==================================================
    # PHASE 3: ACTUAL JSONL FILE UPDATE
    # ==================================================

    t4 = clock()

    lines_before, lines_after = (
        rewrite_jsonl(file_path, key) if file_path is not None
        else (old_size, old_size + 1)
    )

    t5 = clock()

    assert lines_before == old_size
    assert lines_after == old_size + 1

    # ==================================================
    # PHASE 4: RECOMPUTE AUTHENTICATION HASHES
    # ==================================================

    t6 = clock()

    for node in changed:

        # Original MB-Tree authentication function.
        # Recompute from the ordered entry hashes.

        tree._rehash(node)

    tree.root_hash = tree.root.digest

    t7 = clock()

    assert tree.root_hash != old_root

    assert tree.size == old_size + 1

    return {

        "key": key,
        "insertion_slot": slot,

        "leaf_size_before": leaf_size_before,

        "records_before": old_size,
        "records_after": tree.size,

        "file_lines_before": lines_before,
        "file_lines_after": lines_after,

        "leaf_splits": leaf_splits,
        "internal_splits": internal_splits,

        "height_before": old_height,
        "height_after": tree.height,

        "recomputed_node_hashes": len(changed),

        "search_ms": (t1 - t0) / 1e6,
        "structural_insert_ms": (t3 - t2) / 1e6,
        "file_update_ms": (t5 - t4) / 1e6 if file_path is not None else 0.0,
        "hash_recomputation_ms": (t7 - t6) / 1e6,

        "old_root": old_root.hex(),
        "new_root": tree.root_hash.hex()
    }

def range_proof_hashes(node):
    """Hashes in a range / non-membership proof (nested lists; bytes items are hashes)."""
    count = 0
    for item in node:
        if isinstance(item, bytes):
            count += 1
        elif isinstance(item, list):
            count += range_proof_hashes(item)
    return count

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def digest_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()

def file_lookup(path,key):
    # Binary search line boundaries in sorted variable-length JSONL; no full scan per READ.
    prefix='This is key '
    with path.open('rb') as f:
        lo=0; hi=f.seek(0,os.SEEK_END)
        while lo<hi:
            mid=(lo+hi)//2
            if mid>lo:
                f.seek(mid-1)
                if f.read(1)!=b'\n': f.readline()
                start=f.tell()
                if start>=hi: start=lo
            else: start=lo
            f.seek(start); raw=f.readline(); end=f.tell()
            require(raw and end<=hi,'Malformed JSONL search bounds')
            text=json.loads(raw)
            require(isinstance(text,str) and text.startswith(prefix),'Malformed JSONL record')
            k=int(text[len(prefix):]); require(text==record_line(k),'Noncanonical baseline record')
            if k==key: return text
            if k<key: lo=end
            else: hi=start
    return None

def verify_point(key,value,proof,root,fanout,height):
    a=authenticate_proof(proof,root,fanout,height)
    if a is None or not a['consecutive']: return False
    records=a['records']; inside=[r for r in records if r[0]==key]
    if inside!=([] if value is None else [(key,value)]): return False
    before=[r for r in records if r[0]<key]; after=[r for r in records if r[0]>key]
    return (len(before)==1 or (not before and a['leftmost'])) and (len(after)==1 or (not after and a['rightmost']))

def vo_bytes(proof,signature):
    # Canonical size accounting: one-byte entry tags, uint32 node arities,
    # length-prefixed records (existing encode_record), uint32 signature length.
    # Path indices derive from nesting and are not separately transmitted.
    def size(node):
        return 5+sum(1+len(x) if isinstance(x,bytes) else 1+len(encode_record(*x)) if isinstance(x,tuple) else size(x) for x in node)
    return size(proof['vo'])+4+len(signature)+(1 if 'case' in proof else 0)

def rewrite_value(source,dest,key,new_text,expected_count):
    count=0; found=0; offset=None
    with source.open('rb') as src,dest.open('xb') as dst:
        for raw in src:
            text=json.loads(raw)
            require(isinstance(text,str) and text.startswith('This is key '),'Malformed source JSONL')
            if text==record_line(key):
                found+=1; offset=dst.tell(); dst.write((json.dumps(new_text)+'\n').encode('utf-8'))
            else: dst.write(raw)
            count+=1
        dst.flush(); os.fsync(dst.fileno())
    require(count==expected_count and found==1,'JSONL update count mismatch')
    return offset

def need(ok,msg):
    if not ok: raise RuntimeError(msg)

def sha(p):
    with Path(p).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def timed(fn,*args):
    t=perf_counter_ns(); r=fn(*args); return r,(perf_counter_ns()-t)/1e6

def predecessor_verify(bench,key,value,proof,root,b,d):
    a=bench.authenticate_proof(proof,root,b,d)
    if a is None or not a['consecutive']: return False
    r=a['records']
    if len(r)==1: return a['leftmost'] and r[0]==(key,value)
    return len(r)==2 and r[1]==(key,value) and r[0][0]<key

def boundaries(tree,key,value,mode):
    before=tree._key_before(key)
    if value is not None:
        after=tree._key_after(key) if mode=='paper' else None
        return before if before is not None else key,after if after is not None else key
    after=tree._key_after(key)
    need(before is not None or after is not None,'Empty baseline')
    return before if before is not None else after, after if after is not None else before

def make_proof(bench,tree,key,value,first,last):
    p=bench.build_proof(tree,first,last)
    if value is None:
        if first==last: p['case']=1 if key<first else 4
        else:
            need(first<key<last and len(p['indices'])==2,'Invalid absent bounds')
            a,b=p['indices']; p['case']=2 if a[:-1]==b[:-1] else 3
    return p

def vo_counts(vo):
    # Counts logical node/record hash evaluations implied by the original
    # authenticate_proof recursion; not a timing estimate or primitive counter.
    nodes=1; records=0
    for x in vo:
        if isinstance(x,list):
            n,r=vo_counts(x); nodes+=n; records+=r
        elif isinstance(x,tuple): records+=1
        else: need(isinstance(x,bytes),'Unexpected VO entry')
    return nodes,records

def proof_metrics(bench,base,k,v,root,mode):
    tree=base.tree
    (first,last),boundary=timed(boundaries,tree,k,v,mode)
    p,comp=timed(make_proof,bench,tree,k,v,first,last)
    if v is None:
        verify=lambda: bench.verify_nonmembership(k,p,root,base.b,base.d)
    elif mode=='paper':
        verify=lambda: bench.verify_point(k,v,p,root,base.b,base.d)
    else:
        verify=lambda: predecessor_verify(bench,k,v,p,root,base.b,base.d)
    ok,ver=timed(verify); need(ok,f'{mode} proof failed for {k}')
    # Inspect authenticated record sequence and intended boundary identities
    # outside timing windows, without relying on unauthenticated indices.
    a=bench.authenticate_proof(p,root,base.b,base.d)
    need(a is not None and a['consecutive'],'Authentication audit failed')
    expected=([first] if first==last else [first,last]) if v is None else sorted({first,k,last})
    need([r[0] for r in a['records']]==expected,'Unexpected revealed records')
    n,r=vo_counts(p['vo']); need(r==len(expected),'VO count mismatch')
    return dict(boundary_ms=boundary,proof_compute_ms=comp,proof_verify_ms=ver,
                sibling_hashes=bench.range_proof_hashes(p['vo']),revealed_records=r,
                logical_node_hashes=n,logical_record_hashes=r,nonmembership_case=p.get('case',0)),p

def negative_tests(bench,base,k,v,root,mode,p):
    tree=base.tree
    if v is None:
        a=bench.authenticate_proof(p,root,base.b,base.d)
        neighbor=a['records'][0][0]
        need(not bench.verify_nonmembership(neighbor,p,root,base.b,base.d),'Present key accepted as absent')
    else:
        check=bench.verify_point if mode=='paper' else lambda k,v,p,r,b,d: predecessor_verify(bench,k,v,p,r,b,d)
        need(not check(k,v+' tampered',p,root,base.b,base.d),'Wrong value accepted')
        if tree._key_before(k) is not None:
            bad=bench.build_proof(tree,k,k)
            need(not check(k,v,bad,root,base.b,base.d),'Missing predecessor accepted')
        if mode=='paper' and tree._key_after(k) is not None:
            first=tree._key_before(k); bad=bench.build_proof(tree,k if first is None else first,k)
            need(not check(k,v,bad,root,base.b,base.d),'Missing successor accepted')

def local_audit(nodes,b):
    for n in nodes:
        need(len(n.small_tree)==2 and len(n.small_tree[0])==b and len(n.small_tree[1])==1,
             "Invalid equal-order embedded group dimensions")
        expected=build_small_tree(entry_hashes(n),b,b)
        need(n.small_tree==expected and n.digest==expected[-1][0],'Embedded node authentication mismatch')

def audit_mutation(tree,saved):
    # Validate every changed node and every newly allocated split node, using
    # immutable sibling digests for untouched subtrees. Outside timing windows.
    changed={id(n) for n,_ in saved}
    old_children={id(c) for _,state in saved for c in state.get('children',[])}
    def walk(n):
        if isinstance(n,Inner):
            for child in n.children:
                if id(child) in changed or id(child) not in old_children: walk(child)
        else:
            need(all(record_hash(k,v)==h for k,v,h in zip(n.keys,n.values,n.hashes)), 'Record hash mismatch')
        local_audit([n],tree.fanout)
    walk(tree.root)
    need(tree.root_hash==tree.root.digest,'Mutated root mismatch')

def capture(tree,key):
    path,leaf=tree._descend(key)
    saved=[]
    for n in [leaf]+[p for p,_ in path]:
        state={k:(v.copy() if isinstance(v,list) else v) for k,v in vars(n).items()}
        # UPDATE modifies embedded levels in place. A shallow outer copy is insufficient.
        state['small_tree']=[level.copy() for level in n.small_tree]
        saved.append((n,state))
    return (tree.root,tree.root_hash,tree.size,tree.height),saved,leaf

def restore(tree,original,saved):
    for node,state in saved:
        vars(node).clear();vars(node).update(state)
    tree.root,tree.root_hash,tree.size,tree.height=original

def verify_restored(tree,k,original,saved):
    need((tree.root,tree.root_hash,tree.size,tree.height)==original and tree.root.digest==original[1] and tree.search(k) is None,'Rollback root/size/key failure')
    for n,state in saved: need(vars(n)==state,'Rollback node failure')
    local_audit([n for n,_ in saved],tree.fanout)

# Snapshot loading and validation (outside all measurement windows).
def export_records(tree, path):
    with path.open('x', encoding='utf-8') as f:
        for leaf in collect_leaves(tree.root):
            for k,v in zip(leaf.keys,leaf.values):
                need(v==record_value(k),'Record value mismatch')
                f.write(json.dumps(record_line(k))+'\n')
        f.flush(); os.fsync(f.fileno())

class Baseline:
    def __init__(self, folder, expected_snapshot_sha256=None, expected_jsonl_sha256=None):
        self.folder=Path(folder).resolve()
        self.manifest=m=json.loads((self.folder/'manifest.json').read_text())
        self.cfg=m['configuration']; self.b,self.d=map(int,self.cfg.split('_'))
        self.capacity=self.b**self.d; self.size=self.capacity*4//5
        self.key_max=1<<self.capacity.bit_length()
        need(m['tree_type']=='embtree' and m['embedded_fanout']==self.b and m['embedded_slots']==self.b and m['fanout']==self.b and m['height']==self.d and m['capacity']==self.capacity and m['occupied']==self.size and m['key_universe_max']==self.key_max,'Manifest mismatch')
        self.snapshot=self.folder/m['snapshot_file']; self.records=self.folder/f'records_{self.cfg}.jsonl'
        self.hashes={p:sha(p) for p in (self.snapshot,self.records,self.folder/'manifest.json')}
        if expected_snapshot_sha256: need(self.hashes[self.snapshot]==expected_snapshot_sha256,'Snapshot SHA-256 mismatch')
        if expected_jsonl_sha256: need(self.hashes[self.records]==expected_jsonl_sha256,'JSONL SHA-256 mismatch')
        self.root=bytes.fromhex(m['root_hash_hex']);self.signature=bytes.fromhex(m['root_signature_hex'])
        self.public=PublicKey(int(m['rsa_public_n_hex'],16),m['rsa_public_e'])
        need(self.public.verify(self.root,self.signature),'Root signature invalid')
        self.tree=load_snapshot(self.snapshot)
        need(type(self.tree) is EMBTree and self.tree.fk==self.b and self.tree.slots==self.b and self.tree.fanout==self.b and self.tree.height==self.d and self.tree.size==self.size and self.tree.root_hash==self.root,'Snapshot dimensions/root mismatch')
        self.audit()
        print(f'FULL BASELINE AUDIT: PASS | {self.cfg} | {self.size:,} records | root={self.root.hex()}',flush=True)
    def audit(self):
        tree=self.tree;b=self.b;d=self.d;minimum=(b+1)//2
        previous=None;records=nodes=0; occupancy=Counter()
        with self.records.open(encoding='utf-8') as f:
            def walk(node,level):
                nonlocal previous,records,nodes
                nodes+=1
                if isinstance(node,Leaf):
                    need(level==d and minimum<=len(node.keys)<=b and len(node.keys)==len(node.values)==len(node.hashes),'Leaf dimensions')
                    if previous is not None: need(previous.next is node and previous.keys[-1]<node.keys[0],'Leaf links/order')
                    previous=node;occupancy[len(node.keys)]+=1
                    need(all(x<y for x,y in zip(node.keys,node.keys[1:])),'Leaf order')
                    for k,v,h in zip(node.keys,node.values,node.hashes):
                        need(1<=k<=self.key_max and v==record_value(k) and h==record_hash(k,v),'Record hash mismatch')
                        need(json.loads(f.readline())==record_line(k),'JSONL mismatch')
                        records+=1
                    local_audit([node],b)
                    return node.keys[0]
                need(isinstance(node,Inner) and level<d and (2 if level==1 else minimum)<=len(node.children)<=b and len(node.keys)==len(node.children)-1,'Inner dimensions')
                mins=[walk(x,level+1) for x in node.children]
                need(node.keys==mins[1:],'Separator mismatch'); local_audit([node],b)
                return mins[0]
            walk(tree.root,1)
            need(previous is not None and previous.next is None and f.readline()=='' and records==self.size and nodes==self.manifest['total_nodes'],'Baseline count/link mismatch')
        need(tree.root.digest==self.root,'Baseline root mismatch')
        need({str(k):v for k,v in occupancy.items()}==self.manifest['leaf_occupancy_distribution'],'Occupancy mismatch')
    def check_disk(self):
        need(all(sha(p)==h for p,h in self.hashes.items()),'Baseline files changed')
        need(self.tree.root_hash==self.root and self.tree.root.digest==self.root and self.tree.size==self.size and self.tree.height==self.d,'Baseline tree changed')

# Original production workload seeds and sequence construction.
def default_seed(base,op):
    return {'insert':3100000,'read':4100000,'update':5100000}[op]+base.b*10000+base.d*100

def workload(base,op,seed,n):
    rng=random.Random(seed); seen=set(); work=[]
    if op=='read':
        need(n%2==0,'READ requires an even trial count')
        types=[]
        for start in range(0,n,250):
            m=min(250,n-start); batch=['present']*(m//2)+['absent']*(m//2);rng.shuffle(batch);types.extend(batch)
    else: types=['present' if op=='update' else 'absent']*n
    need(types.count('present')<=base.size and types.count('absent')<=base.key_max-base.size,'Too many unique queries for baseline')
    for run,kind in enumerate(types,1):
        while True:
            key=rng.randrange(1,base.key_max+1)
            if key not in seen and (base.tree.search(key) is not None)==(kind=='present'):
                seen.add(key);work.append(dict(run=run,key=key,query_type=kind));break
    return work

def replay(base,op,path,mode):
    with Path(path).open(newline='') as f: rows=list(csv.DictReader(f))
    selected=[]
    for r in rows:
        if r.get('mode') and r['mode']!=mode and not(op=='read' and r['mode']=='common_absence'):continue
        need(r.get('configuration',base.cfg)==base.cfg,'Replay configuration mismatch')
        for field in ('proof_verified','signature_verified','new_root_validated','baseline_restored'):
            if field in r: need(str(r[field]).lower() in ('1','true'),f'Unverified replay row: {field}')
        kind=r.get('query_type') or ('absent' if op=='insert' else 'present')
        kind={'membership':'present','nonmembership':'absent'}.get(kind,kind)
        need(kind in ('present','absent') and (op=='read' or kind==('absent' if op=='insert' else 'present')),'Replay query type')
        key=int(r['key']);run=int(r['run'])
        need(1<=key<=base.key_max and (base.tree.search(key) is not None)==(kind=='present'),'Replay key mismatch')
        if r.get('old_root'):need(r['old_root']==base.root.hex(),'Replay root mismatch')
        selected.append(dict(r,run=run,key=key,query_type=kind))
    need(selected and len({r['run'] for r in selected})==len(selected) and len({r['key'] for r in selected})==len(selected),'Empty/duplicate replay')
    if op=='read': need(Counter(r['query_type'] for r in selected)=={'present':len(selected)//2,'absent':len(selected)//2},'Unbalanced READ replay')
    return sorted(selected,key=lambda r:r['run'])

def check_expected(row, actual, fields):
    for name in fields:
        if name in row and row[name]!='':need(str(actual[name])==str(row[name]),f'Run {row["run"]}: {name} differs: {actual[name]} vs {row[name]}')

def owner_for(base):
    owner=owner_key(base.manifest['seed'])
    need(owner.n==base.public.n and owner.e==base.public.e,'Owner public key mismatch')
    return owner

def sign_verify(base,owner,root):
    sig,sm=timed(owner.sign,root);ok,sv=timed(base.public.verify,root,sig);need(ok,'New signature failed');return sig,sm,sv

def proof(base,k,v,root,mode):
    return proof_metrics(sys.modules[__name__],base,k,v,root,mode)

def negative(base,k,v,root,mode,p):
    negative_tests(sys.modules[__name__],base,k,v,root,mode,p)

def proof_time(m):return sum(m[f] for f in ('boundary_ms','proof_compute_ms','proof_verify_ms'))

def row_prefix(base,r,mode):return dict(configuration=base.cfg,run=r['run'],key=r['key'],mode=mode)

def read_one(base,r,mode,file_work,tested):
    tree=base.tree;k=r['key'];kind=r['query_type'];v,search=timed(tree.search,k)
    need((v is not None)==(kind=='present'),'READ presence mismatch')
    if file_work:
        text,fm=timed(file_lookup,base.records,k);need((text is not None)==(v is not None),'File presence mismatch')
    else:text=record_line(k) if v is not None else None;fm=0.0
    if v is not None:
        digest,binding=timed(digest_text,text);need(digest==v,'Record binding mismatch')
    else:binding=0.0
    ok,sv=timed(base.public.verify,base.root,base.signature);need(ok,'READ signature failed')
    actual_mode=mode if v is not None else 'common_absence'
    m,p=proof(base,k,v,base.root,actual_mode)
    tag=(actual_mode,m['nonmembership_case'],m['revealed_records'])
    if tag not in tested:negative(base,k,v,base.root,actual_mode,p);tested.add(tag)
    core=search+binding+proof_time(m);total=core+sv
    rr=dict(row_prefix(base,r,actual_mode),query_type=kind,search_ms=search,record_binding_ms=binding,**m,signature_verify_ms=sv,file_read_ms=fm,core_ms=core,total_without_file_ms=total,derived_without_file_ms=total,total_with_file_ms=total+fm,proof_verified=1,signature_verified=1)
    check_expected(r,rr,('sibling_hashes','revealed_records','nonmembership_case','logical_node_hashes','logical_record_hashes'))
    return rr

def insert_one(base,r,owner,mode,file_work,work,tested):
    tree=base.tree;k=r['key'];original,saved,leaf=capture(tree,k)
    need(tree.root_hash==base.root and tree.search(k) is None,'Invalid INSERT baseline')
    ok,pre_sv=timed(base.public.verify,base.root,base.signature);need(ok,'Baseline signature failed')
    pm,pp=proof(base,k,None,base.root,'common_absence')
    before=tree._key_before(k);after=tree._key_after(k)
    file_path=work/'insert.jsonl' if file_work else None
    if file_path is not None:shutil.copyfile(base.records,file_path)  # untimed trial preparation
    try:
        result=insert_with_jsonl(tree,k,file_path);root=tree.root_hash;nh=tree.height
        need(tree.size==base.size+1 and root!=base.root,'INSERT root/size failure')
        value=record_value(k);need(tree.search(k)==value and tree._key_before(k)==before and tree._key_after(k)==after,'Inserted record/neighbor mismatch')
        if file_path is not None:need(file_lookup(file_path,k)==record_line(k),'Inserted JSONL mismatch')
        audit_mutation(tree,saved)
        sig,sm,post_sv=sign_verify(base,owner,root)
        updated=SimpleNamespace(tree=tree,b=base.b,d=nh)
        qm,qp=proof(updated,k,value,root,mode)
        tag=(pm['nonmembership_case'],result['leaf_splits'],qm['revealed_records'])
        if tag not in tested:
            negative(base,k,None,base.root,'common_absence',pp);negative(updated,k,value,root,mode,qp)
            need(authenticate_proof(pp,root,base.b,nh) is None and authenticate_proof(qp,base.root,base.b,base.d) is None,'Stale proof accepted');tested.add(tag)
        structural=result['search_ms']+result['structural_insert_ms']+result['hash_recomputation_ms']
        core=structural+proof_time(pm)+proof_time(qm);total=core+pre_sv+sm+post_sv
        rr=dict(row_prefix(base,r,mode),**{f:x for f,x in result.items() if f!='key'},**{'pre_'+f:x for f,x in pm.items()},**{'post_'+f:x for f,x in qm.items()},pre_signature_verify_ms=pre_sv,sign_ms=sm,post_signature_verify_ms=post_sv,core_ms=core,total_without_file_ms=total,derived_without_file_ms=total,total_with_file_ms=total+result['file_update_ms'],proof_verified=1,signature_verified=1)
        check_expected(r,rr,('old_root','new_root','leaf_splits','internal_splits','height_before','height_after','recomputed_node_hashes','pre_sibling_hashes','post_sibling_hashes','pre_revealed_records','post_revealed_records','pre_nonmembership_case','post_nonmembership_case','pre_logical_node_hashes','post_logical_node_hashes','pre_logical_record_hashes','post_logical_record_hashes'))
    finally:
        restore(tree,original,saved)
        if file_path is not None:file_path.unlink(missing_ok=True)
    verify_restored(tree,k,original,saved);rr['baseline_restored']=1;return rr

def update_one(base,r,owner,mode,file_work,work,tested):
    tree=base.tree;k=r['key'];run=r['run'];(path,leaf,i),search=timed(tree._locate,k)
    need(i is not None and tree.root_hash==base.root,'Invalid UPDATE baseline')
    old=leaf.values[i];old_hash=leaf.hashes[i];need(old==digest_text(record_line(k)),'Old record mismatch')
    ok,pre_sv=timed(base.public.verify,base.root,base.signature);need(ok,'Old signature failed')
    pm,pp=proof(base,k,old,base.root,mode)
    original,saved,_=capture(tree,k); nodes=[leaf]+[n for n,_ in reversed(path)]
    new_text=f'{record_line(k)} updated {run}'
    def apply():
        v=digest_text(new_text);leaf.values[i]=v;leaf.hashes[i]=record_hash(k,v)
        tree._update_hashes(path,leaf,i);tree.root_hash=tree.root.digest;return v
    dest=work/'update.jsonl';fm=0.0
    try:
        if file_work:offset,fm=timed(rewrite_value,base.records,dest,k,new_text,base.size)
        new,hm=timed(apply);root=tree.root_hash
        need(root!=base.root and tree.size==base.size and tree.height==base.d,'Updated root/shape mismatch')
        audit_mutation(tree,saved); need(tree.search(k)==new,'Updated lookup mismatch')
        sig,sm,post_sv=sign_verify(base,owner,root);qm,qp=proof(base,k,new,root,mode)
        if (mode,qm['revealed_records']) not in tested:
            negative(base,k,new,root,mode,qp);need(authenticate_proof(pp,root,base.b,base.d) is None and authenticate_proof(qp,base.root,base.b,base.d) is None,'Stale root proof accepted');tested.add((mode,qm['revealed_records']))
        if file_work:
            with dest.open('rb') as f:f.seek(offset);need(json.loads(f.readline())==new_text,'Updated JSONL readback failed')
        need(tree.search(k)==new,'Updated lookup mismatch')
        core=search+hm+proof_time(pm)+proof_time(qm);total=core+pre_sv+sm+post_sv
        rr=dict(row_prefix(base,r,mode),search_ms=search,**{'pre_'+f:x for f,x in pm.items()},hash_recomputation_ms=hm,record_hashes=1,node_hashes=len(nodes),**{'post_'+f:x for f,x in qm.items()},pre_signature_verify_ms=pre_sv,sign_ms=sm,post_signature_verify_ms=post_sv,file_update_ms=fm,core_ms=core,total_without_file_ms=total,derived_without_file_ms=total,total_with_file_ms=total+fm,old_root=base.root.hex(),new_root=root.hex(),proof_verified=1,signature_verified=1)
        check_expected(r,rr,('old_root','new_root','record_hashes','node_hashes','pre_sibling_hashes','post_sibling_hashes','pre_revealed_records','post_revealed_records','pre_nonmembership_case','post_nonmembership_case','pre_logical_node_hashes','post_logical_node_hashes','pre_logical_record_hashes','post_logical_record_hashes'))
    finally:
        restore(tree,original,saved)
        if file_work:dest.unlink(missing_ok=True)
    need((tree.root,tree.root_hash,tree.size,tree.height)==original and tree.root.digest==base.root and tree.search(k)==old and leaf.hashes[i]==old_hash and all(vars(n)==state for n,state in saved),'Rollback failed');local_audit([n for n,_ in saved],tree.fanout)
    rr['baseline_restored']=1;return rr

def run_operation(op):
    p=argparse.ArgumentParser(description=f'Independent EMB-tree {op.upper()} benchmark')
    p.add_argument('--source',type=Path,required=True);p.add_argument('--csv',type=Path,required=True)
    p.add_argument('--seed',type=int);p.add_argument('--runs',type=int);p.add_argument('--pilot',action='store_true')
    p.add_argument('--queries-from',type=Path);p.add_argument('--proof-mode',choices=('predecessor','paper'),default='predecessor')
    p.add_argument('--expected-snapshot-sha256');p.add_argument('--expected-jsonl-sha256')
    g=p.add_mutually_exclusive_group();g.add_argument('--skip-file-work',action='store_true');g.add_argument('--measure-file',action='store_true')
    a=p.parse_args();need(not(a.runs is not None and a.pilot),'Use --runs or --pilot, not both');need(not (a.queries_from and (a.runs or a.pilot)),'Replay uses the entire selected CSV; do not pass --runs or --pilot')
    need(not(a.runs is not None and a.runs<=0),'Trial count must be positive')
    output=a.csv.resolve();summary=output.with_suffix('.summary.json');need(not output.exists() and not summary.exists(),'Output exists; refusing overwrite')
    need(a.source.resolve() not in output.parents,'Output cannot be inside baseline snapshot')
    output.parent.mkdir(parents=True,exist_ok=True)
    base=Baseline(a.source,a.expected_snapshot_sha256,a.expected_jsonl_sha256)
    seed=a.seed if a.seed is not None else default_seed(base,op)
    queries=replay(base,op,a.queries_from,a.proof_mode) if a.queries_from else workload(base,op,seed,a.runs if a.runs is not None else (10 if a.pilot else 1000))
    replay_hash=sha(a.queries_from) if a.queries_from else None
    owner=owner_for(base) if op!='read' else None
    file_work=a.measure_file or (op!='read' and not a.skip_file_work)
    print(f'EMB-tree {op.upper()} | {base.cfg} | {len(queries)} trials | {a.proof_mode} | file work={file_work}',flush=True)
    rows=[];tested=set();gc.collect();enabled=gc.isenabled();gc.disable()
    try:
        with tempfile.TemporaryDirectory(prefix='.embtree-trials-',dir=output.parent) as tmp:
            for j,r in enumerate(queries,1):
                if op=='read':rr=read_one(base,r,a.proof_mode,file_work,tested)
                else:rr=(insert_one if op=='insert' else update_one)(base,r,owner,a.proof_mode,file_work,Path(tmp),tested)
                rows.append(rr)
                if j<=3 or j%100==0 or j==len(queries):print(f'{j}/{len(queries)} | key={r["key"]} | {rr["total_without_file_ms"]:.6f} ms | PASS',flush=True)
    finally:
        if enabled:gc.enable()
    base.check_disk();base.audit()
    if a.queries_from:need(sha(a.queries_from)==replay_hash,'Replay input changed')
    with output.open('x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    metrics={k:{'n':len(rows),'mean_ms':st.mean(r[k] for r in rows),'sd_ms':st.stdev(r[k] for r in rows) if len(rows)>1 else 0.0} for k in rows[0] if k.endswith('_ms')}
    for k in ('total_without_file_ms','total_with_file_ms','file_read_ms','file_update_ms','sign_ms'):
        if k in metrics:print(f'{k}: {metrics[k]["mean_ms"]:.6f} +/- {metrics[k]["sd_ms"]:.6f} ms (n={len(rows)})')
    report=dict(structure='EMBTree',configuration=base.cfg,external_fanout=base.b,embedded_fanout=base.b,embedded_slots=base.b,embedded_height=1,operation=op,host=socket.gethostname(),seed=seed,proof_mode=a.proof_mode,completed=len(rows),all_proofs_verified=True,all_signatures_verified=True,baseline_restored=True,snapshot_unchanged=True,independent_trials=True,file_work_measured=file_work,negative_test_groups=len(tested),replay_source=str(a.queries_from) if a.queries_from else None,replay_sha256=replay_hash,source_snapshot_sha256=base.hashes[base.snapshot],source_jsonl_sha256=base.hashes[base.records],root=base.root.hex(),timings=metrics)
    if op=='read':report['query_type_counts']=dict(Counter(r['query_type'] for r in rows));report['nonmembership_cases']=dict(Counter(r['nonmembership_case'] for r in rows if r['query_type']=='absent'))
    if op=='insert':report['leaf_split_distribution']=dict(Counter(r['leaf_splits'] for r in rows));print('Leaf split distribution:',report['leaf_split_distribution'])
    with summary.open('x') as f:json.dump(report,f,indent=2)
    print('Baseline unchanged: PASS');print(f'ALL {op.upper()} TRIALS PASSED');print('CSV:',output)
