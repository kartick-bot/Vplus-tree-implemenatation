"""READ: cached authentication paths; 500 membership + 500 nonmembership."""
import copy
import csv
import random
import socket
from collections import Counter
from contextlib import ExitStack
from time import perf_counter_ns

import merkle_core as c

TIMINGS = ['key_sampling','binary_search','membership_compute','membership_verify',
           'ordering_compute','ordering_verify','nonmembership_compute','nonmembership_verify','file_read','record_binding']
PREFIXES = ['membership','ordering','nonmembership']
META = ['iteration','configuration','structure','host','query_type','query_key','present',
        'record_rank','leaf_index','predecessor_key','predecessor_index','successor_key',
        'successor_index','nonmembership_case']
EXTRA = ['total_read_ns','total_read_ms','total_proof_compute_ns','total_proof_verify_ns',
         'total_proof_bytes','total_hash_bytes','total_sibling_hashes','hashes_recomputed_during_read',
         'all_proofs_verified'] + c.TOTAL_FIELDS
FIELDS = c.metrics_fields(PREFIXES,TIMINGS,META,EXTRA)


def trial(tree, key, present, row, pilot=False, record_file=None):
    rank, member, left, right = c.measure(row,'binary_search',c.search,tree,key)
    c.require(bool(member) == present, 'Sample class mismatch')
    row.update(record_rank=rank,leaf_index=member[0] if member else '',
               predecessor_key=left[1][0] if left else '',predecessor_index=left[0] if left else '',
               successor_key=right[1][0] if right else '',successor_index=right[0] if right else '')
    if record_file is not None:
        # Fetch only the records disclosed by the proof; absence uses both boundaries.
        selected = [(rank - 1, left)] if left else []
        if present:
            selected.append((rank, member))
        elif right:
            selected.append((rank, right))
        values = c.measure(row, 'file_read', record_file.read, [r for r, _ in selected])
        c.require(c.measure(row, 'record_binding', lambda: values == [m[1][1] for _, m in selected]),
                  'Retrieved record mismatch')
    if present:
        proof = c.measure(row,'membership_compute',c.member_proof,tree,member)
        valid = c.measure(row,'membership_verify',c.verify_member,proof,key,member[1][1],tree.root,tree)
        c.require(valid,'Membership verification failed')
        c.record_stats(row,'membership',proof)
        ordering = c.measure(row,'ordering_compute',c.ordering_proof,tree,member,left,right)
        valid = c.measure(row,'ordering_verify',c.verify_ordering,ordering,proof,key,tree.root,tree)
        c.require(valid,'Ordering verification failed')
        c.record_stats(row,'ordering',ordering)
        if pilot:
            bad = copy.deepcopy(proof); bad['line'] += ' tampered'
            c.require(not c.verify_member(bad,key,member[1][1],tree.root,tree),'Tampered member accepted')
            bad = copy.deepcopy(ordering)
            if left:
                bad['predecessor'] = None
                c.require(not c.verify_ordering(bad,proof,key,tree.root,tree),'Omitted predecessor accepted')
    else:
        proof = c.measure(row,'nonmembership_compute',c.old.nonMembershipProof,tree,left,right)
        valid = c.measure(row,'nonmembership_verify',c.verify_absence,proof,key,tree.root,tree)
        c.require(valid,'Nonmembership verification failed')
        row['nonmembership_case'] = proof['case']
        c.record_stats(row,'nonmembership',proof)
        if pilot:
            bad = copy.deepcopy(proof); bad['case'] = 1 + proof['case'] % 4
            c.require(not c.verify_absence(bad,key,tree.root,tree),'Incorrect absence case accepted')
            neighbor = left or right
            c.require(neighbor is not None and not c.verify_absence(proof,neighbor[1][0],tree.root,tree),'Present key accepted as absent')
    c.file_totals(row,TIMINGS,'total_read')
    for kind in ('compute','verify'):
        row[f'total_proof_{kind}_ns'] = sum(row.get(f'{p}_{kind}_ns',0) or 0 for p in PREFIXES)
    for metric in ('proof_bytes','hash_bytes','sibling_hashes'):
        row[f'total_{metric}'] = sum(row.get(f'{p}_{metric}',0) or 0 for p in PREFIXES)
    row.update(hashes_recomputed_during_read=0,all_proofs_verified=1)


def main():
    args = c.arguments('read')
    cfg = args.configuration
    c.source_checks()
    rng = random.Random(args.seed)
    classes = [True,False] * (5 if args.pilot else 500)
    rng.shuffle(classes)
    used = set(); cases = Counter()
    start = perf_counter_ns()
    before = c.snapshot_checks(args.source)
    with ExitStack() as stack:
        tree, jsonl = c.load(cfg,args.source,stack)
        c.require(len(tree) >= classes.count(True) and tree.key_max-len(tree) >= classes.count(False),'Insufficient distinct keys')
        record_file = c.RecordFile(jsonl, len(tree), stack)
        root = tree.root
        startup = perf_counter_ns()-start
        with args.csv.open('x',newline='',encoding='utf-8') as f:
            writer = csv.DictWriter(f,fieldnames=FIELDS); writer.writeheader(); f.flush()
            # READ never invokes server-side hash reconstruction. Proof verifiers
            # still hash the supplied authentication paths, as required.
            for i,present in enumerate(classes,1):
                row = dict(iteration=i,configuration=cfg,structure='Merkle',host=socket.gethostname(),
                           query_type='membership' if present else 'nonmembership',present=int(present))
                key = c.measure(row,'key_sampling',c.sample,tree,rng,used,present)
                row['query_key'] = key
                trial(tree,key,present,row,args.pilot,record_file)
                if not present: cases[row['nonmembership_case']] += 1
                writer.writerow(row); f.flush()
                if args.pilot or i%25==0 or i==len(classes):
                    print(f'{i}/{len(classes)} key={key} {row["query_type"]} case={row.get("nonmembership_case","-")} total={row["total_read_ms"]:.6f} ms PASS',flush=True)
        c.require(tree.root == root and tree.digest(tree.depth,0)==root,'Root changed')
    c.require(c.snapshot_checks(args.source)==before,'Baseline file changed')
    c.source_checks()
    c.summary_file(args,dict(structure='Merkle',configuration=cfg,host=socket.gethostname(),seed=args.seed,
        pilot=args.pilot,completed=len(classes),membership_count=classes.count(True),nonmembership_count=classes.count(False),
        unique_keys=len(used),nonmembership_cases=dict(cases),startup_ns=startup,root=root.hex(),
        all_proofs_verified=True,snapshot_unchanged=True,jsonl_unchanged=True,root_unchanged=True,
        hashes_recomputed_during_read=0,negative_tests_per_trial=args.pilot,source_sha256=before))
    print('READ COMPLETE: all proofs verified; baseline unchanged',flush=True)


if __name__ == "__main__":
    main()
