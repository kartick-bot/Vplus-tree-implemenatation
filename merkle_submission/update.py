"""UPDATE: independent value-only modifications with immutable baseline."""
import csv
import json
import os
import random
import socket
import tempfile
from bisect import bisect_left
from contextlib import ExitStack
from itertools import zip_longest
from time import perf_counter_ns

import merkle_core as c

TIMINGS = ['key_sampling','search','pre_membership_compute','pre_membership_verify',
           'pre_ordering_compute','pre_ordering_verify','file_update','hash_update','post_membership_compute','post_membership_verify','post_ordering_compute','post_ordering_verify']
PREFIXES = ['pre_membership','pre_ordering','post_membership','post_ordering']
META = ['iteration','configuration','structure','host','query_key','record_rank','leaf_index',
        'old_value','new_value','old_root','new_root']
EXTRA = ['hashes_recomputed','internal_hashes_recomputed','audit_ns','restore_ns','total_update_ns',
         'total_update_ms','all_proofs_verified','jsonl_verified','baseline_restored','structure_unchanged','full_tree_audit'] + c.TOTAL_FIELDS
FIELDS = c.metrics_fields(PREFIXES,TIMINGS,META,EXTRA)


class ValueOverlay(c.old.UpdatedTree):
    def __init__(self, baseline, rank, index, key, line):
        super().__init__(baseline, False)
        self.rank, self.index, self.key, self.line = rank,index,key,line
        self.key_max = baseline.key_max
        self.count = len(baseline)
        self.changes[0][index] = c.gen.hashLeaf((key,line))
        pos = index
        for height in range(1,self.depth+1):
            pos //= self.factor
            start = pos*self.factor
            self.changes[height][pos] = c.gen.hashChildren(self.digest(height-1,j) for j in range(start,start+self.factor))
        self.root = self.digest(self.depth,0)

    def __len__(self):
        return self.count

    def record(self, rank):
        return (self.index,(self.key,self.line)) if rank == self.rank else self.snapshot.record(rank)


def rewrite(source, target, rank, old_value, new_value, count):
    pending = target.with_suffix('.tmp')
    seen = 0
    with source.open('rb') as src, pending.open('xb') as dst:
        for i, raw in enumerate(src):
            value = json.loads(raw)
            c.require(isinstance(value,str),'Non-string JSONL record')
            if i == rank:
                c.require(value == old_value,'Original value mismatch')
                raw = (json.dumps(new_value)+'\n').encode('utf-8')
            dst.write(raw)
            seen += 1
        c.require(seen == count and 0 <= rank < seen,'JSONL row count mismatch')
        dst.flush(); os.fsync(dst.fileno())
    os.replace(pending,target)


def audit_jsonl(source,target,rank,old_value,new_value,count):
    seen = 0
    with source.open('rb') as a,target.open('rb') as b:
        for i,(left,right) in enumerate(zip_longest(a,b)):
            c.require(left is not None and right is not None,'JSONL length changed')
            if i == rank:
                c.require(json.loads(left)==old_value and json.loads(right)==new_value and left!=right,'Target value mismatch')
            else:
                c.require(left==right,'Unrelated record modified')
            seen += 1
    c.require(seen==count,'Record count mismatch')


def audit_overlay(tree,updated,rank,index,key,new_value,pre_proof):
    c.require(updated.depth==tree.depth and updated.capacity==tree.capacity and len(updated)==len(tree),'Structure changed')
    pos = index
    for height, changes in enumerate(updated.changes):
        c.require(set(changes)=={pos},'Unexpected affected nodes')
        pos //= tree.factor
    c.require(updated.record(rank)==(index,(key,new_value)),'Updated record mismatch')
    # Independent path reconstruction from the ORIGINAL sibling digests.
    c.require(c.old.verifyPath(c.gen.hashLeaf((key,new_value)), index,0,pre_proof['siblings'],updated.root,tree.depth,tree.factor),'Independent root reconstruction failed')
    c.require(updated.root!=tree.root,'Root did not change')


def trial(tree,jsonl,key,row,work,pilot):
    rank, member, left, _ = c.measure(row,'search',c.search,tree,key)
    c.require(member is not None,'Selected key absent')
    index, (_,old_value) = member
    new_value = old_value+' | updated'
    root = tree.root
    row.update(record_rank=rank,leaf_index=index,old_value=old_value,new_value=new_value,old_root=root.hex())
    pre = c.measure(row,'pre_membership_compute',c.member_proof,tree,member)
    c.require(c.measure(row,'pre_membership_verify',c.verify_member,pre,key,old_value,root,tree),'Pre-membership failed')
    c.record_stats(row,'pre_membership',pre)
    pre_order = c.measure(row,'pre_ordering_compute',c.ordering_proof,tree,member,left)
    c.require(c.measure(row,'pre_ordering_verify',c.verify_ordering,pre_order,pre,key,root,tree),'Pre-ordering failed')
    c.record_stats(row,'pre_ordering',pre_order)
    target = work/'updated.jsonl'
    c.measure(row,'file_update',rewrite,jsonl,target,rank,old_value,new_value,len(tree))
    updated = c.measure(row,'hash_update',ValueOverlay,tree,rank,index,key,new_value)
    row.update(new_root=updated.root.hex(),hashes_recomputed=tree.depth+1,internal_hashes_recomputed=tree.depth)
    post = c.measure(row,'post_membership_compute',c.member_proof,updated,(index,(key,new_value)))
    c.require(c.measure(row,'post_membership_verify',c.verify_member,post,key,new_value,updated.root,tree),'Post-membership failed')
    c.record_stats(row,'post_membership',post)
    post_order = c.measure(row,'post_ordering_compute',c.ordering_proof,updated,(index,(key,new_value)),left)
    c.require(c.measure(row,'post_ordering_verify',c.verify_ordering,post_order,post,key,updated.root,updated),'Post-ordering failed')
    c.record_stats(row,'post_ordering',post_order)
    start = perf_counter_ns()
    audit_jsonl(jsonl,target,rank,old_value,new_value,len(tree))
    audit_overlay(tree,updated,rank,index,key,new_value,pre)
    if pilot:
        c.require(not c.verify_member(post,key,new_value,root,tree),'Updated proof accepted against original root')
        c.require(not c.verify_member(pre,key,old_value,updated.root,tree),'Original proof accepted against updated root')
        c.require(not c.verify_member(post,key,old_value,updated.root,tree),'Incorrect updated value accepted')
        c.check_tree(updated,target,label='pilot updated tree')
    row['audit_ns'] = perf_counter_ns()-start
    start = perf_counter_ns()
    del updated
    target.unlink()
    c.require(tree.root==root and tree.digest(tree.depth,0)==root and tree.record(rank)==member,'Baseline restoration failed')
    row['restore_ns'] = perf_counter_ns()-start
    row.update(all_proofs_verified=1,jsonl_verified=1,baseline_restored=1,structure_unchanged=1,full_tree_audit=int(pilot))
    c.file_totals(row,TIMINGS,'total_update')


def main():
    args = c.arguments('update')
    cfg = args.configuration; c.source_checks()
    rng = random.Random(args.seed)
    used = set()
    count = 10 if args.pilot else (250 if args.batch else 1000)
    offset = (args.batch - 1) * 250 if args.batch else 0
    start = perf_counter_ns(); before=c.snapshot_checks(args.source)
    with ExitStack() as stack:
        tree,jsonl=c.load(cfg,args.source,stack)
        c.require(len(tree)>=offset+count,
                  'Insufficient distinct existing keys')
        for _ in range(offset):
            c.sample(tree, rng, used, True)
        root=tree.root; startup=perf_counter_ns()-start
        from pathlib import Path
        with tempfile.TemporaryDirectory(prefix='merkle_update_',dir=args.csv.parent) as tmp, args.csv.open('x',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader();f.flush()
            for i in range(offset+1,offset+count+1):
                row=dict(iteration=i,configuration=cfg,structure='Merkle',host=socket.gethostname())
                key=c.measure(row,'key_sampling',c.sample,tree,rng,used,True);row['query_key']=key
                trial(tree,jsonl,key,row,Path(tmp),args.pilot)
                writer.writerow(row);f.flush()
                if args.pilot or i%25==0 or i==offset+count:
                    print(f'{i}/{count} key={key} hashes={row["hashes_recomputed"]} total={row["total_update_ms"]:.6f} ms PASS',flush=True)
        c.require(tree.root==root and tree.digest(tree.depth,0)==root,'Baseline root changed')
    c.require(c.snapshot_checks(args.source)==before,'Baseline file changed');c.source_checks()
    c.summary_file(args,dict(structure='Merkle',configuration=cfg,host=socket.gethostname(),seed=args.seed,pilot=args.pilot,
        completed=count,unique_keys=len(used)-offset,batch=args.batch,startup_ns=startup,root=root.hex(),all_proofs_verified=True,snapshot_unchanged=True,
        jsonl_unchanged=True,root_unchanged_after_rollback=True,independent_trials=True,full_tree_audit_per_trial=args.pilot,
        negative_tests_per_trial=args.pilot,source_sha256=before))
    print('UPDATE COMPLETE: all proofs verified; baseline unchanged',flush=True)


if __name__ == "__main__":
    main()
