#!/usr/bin/env python3
"""Verkle tree INSERT operations."""

import json
import os
import gc

from pathlib import Path
from time import perf_counter_ns

import verkle_core as vk

def check(condition, message):
    if not condition:
        raise AssertionError(message)

def timed(fn, *args, **kwargs):
    t = perf_counter_ns()
    result = fn(*args, **kwargs)
    return result, (perf_counter_ns()-t)/1e6

class Slots:
    def __init__(self, baseline, changes):
        self.baseline, self.changes = baseline, changes
    def __len__(self):
        return len(self.baseline)
    def __getitem__(self, i):
        if i in self.changes:
            key = self.changes[i]
        else:
            slot = self.baseline[i]
            key = None if slot == 0 else slot['key']
        return 0 if key is None else {'key':key,'jsonl_line':i}

class States:
    def __init__(self, slots, vk):
        self.slots, self.vk = slots, vk
    def __getitem__(self, i):
        return self.vk.state_line(self.slots[i]['key'], i)

class Nodes:
    def __init__(self, baseline):
        self.baseline, self.changed = baseline, {}
    def __len__(self):
        return len(self.baseline)
    def __getitem__(self, i):
        if isinstance(i, slice):
            return [self[j] for j in range(*i.indices(len(self)))]
        return self.changed[i] if i in self.changed else self.baseline[i]

def local_layout(source, key, plan, vk):
    check(not plan['expand'], 'This function requires a non-expanding insertion')
    changes = {new:k for old,new,k in plan['shifts']}
    changes[plan['target']] = key
    touched = set(changes)
    for old,new,k in plan['shifts']:
        check(old in touched and source['layout']['slots'][old]['key']==k, 'Shift mismatch')
    slots = Slots(source['layout']['slots'], changes)
    layout = {'capacity':source['layout']['capacity'], 'depth':source['layout']['depth'], 'slots':slots}
    return layout, States(slots,vk), touched

def local_commitments(source, layout, states, touched, vk):
    b = vk.FANOUT
    levels = [Nodes(level) for level in source['levels']]
    groups = {i//b for i in touched}
    affected = []
    for level,nodes in enumerate(levels):
        affected.append(sorted(groups))
        for group in sorted(groups):
            start = group*b
            if level == 0:
                children = None
                ys = []
                for i in range(start,start+b):
                    slot = layout['slots'][i]
                    ys.append(0 if slot==0 else vk.record_to_field(slot['key'],states[i]))
            else:
                children = levels[level-1][start:start+b]
                ys = [vk.commitment_to_field(n['commitment']) for n in children]
            nodes.changed[group] = vk.make_node(level,group,ys,source['srs'],children)
        groups = {g//b for g in groups}
    root = {'fanout':b,'depth':layout['depth'],'root_type':'ordered_child_commitments',
            'children':[levels[-1][i]['commitment'].hex() for i in range(len(levels[-1]))]}
    return levels,root,affected

def local_post(vk, layout, states, levels, key, target, ctx, pred):
    return vk.build_predecessor_bundle(layout, states, levels, target, pred, ctx)

def stream_insert(vk, source, plan, key, original, dest):
    # Preserve all unchanged record bytes. Rewrite changed physical-index
    # state strings for shifted records, then insert the new state at rank.
    rank = plan['rank']; count = len(source['keys']); n=0
    shifted = {old:new for old,new,k in plan['shifts']}
    new_line = (json.dumps(vk.state_line(key,plan['target']),ensure_ascii=False)+'\n').encode('utf-8')
    temp = dest.with_suffix('.tmp')
    with original.open('rb') as src, temp.open('xb') as dst:
        for i,raw in enumerate(src):
            value=json.loads(raw)
            if i==rank: dst.write(new_line)
            physical,slot=source['occupied'][i]
            if physical in shifted:
                check(value==vk.state_line(slot['key'],physical),'Shift state mismatch')
                dst.write((json.dumps(vk.state_line(slot['key'],shifted[physical]),ensure_ascii=False)+'\n').encode('utf-8'))
            else: dst.write(raw)
            n+=1
        if rank==n: dst.write(new_line)
        check(n==count,'Wrong baseline record count')
        dst.flush(); os.fsync(dst.fileno())
    os.replace(temp,dest)


def insert_once(source, key, ctx, scratch, *, measure_file=True):
    """
    Perform one independent INSERT against an immutable baseline.

    scratch must be a new, empty working directory outside
    the original snapshot.

    Returns the updated layout, commitments, proofs, root,
    and individually measured operation times.
    """

    scratch = Path(scratch).resolve()
    baseline = Path(source["source"]).resolve()

    check(
        not scratch.is_relative_to(baseline),
        "Scratch directory must be outside baseline"
    )

    check(
        scratch.is_dir() and not any(scratch.iterdir()),
        "Scratch directory must exist and be empty"
    )

    old_root = source["root"]
    check(1 <= key <= vk.KEY_MAX, "Query outside key universe")

    # 1. Search and insertion planning.

    plan_timing = {}

    plan, planning_total_ms = timed(
        vk.plan_insert,
        source,
        key,
        timing=plan_timing,
    )

    check(plan["rank"] == len(source["keys"]) or source["keys"][plan["rank"]] != key, "INSERT requires absent key")
    search_ms = plan_timing["binary_search_ns"] / 1e6

    placement_ms = max(
        0.0,
        planning_total_ms - search_ms,
    )

    # 2. Pre-insertion non-membership proof.

    pre, pre_compute_ms = timed(
        vk.build_nonmembership,
        source,
        key,
        plan,
        ctx,
    )

    pre_counts, pre_verify_ms = timed(
        vk.verify_nonmembership,
        pre,
        old_root,
        ctx,
    )

    check(pre["query_key"] == key, "Nonmembership query mismatch")
    expanded = bool(plan["expand"])
    file_update_ms = 0.0

    expansion_profile = {}
    extra_serialization_ms = 0.0

    if not expanded:

        # 3. Modify affected physical slots only.

        (layout, states, touched), layout_ms = timed(
            local_layout,
            source,
            key,
            plan,
            vk,
        )

        # 4. Locate the immutable source JSONL; optional file work occurs after core timing.

        cfg = (
            f'{vk.FANOUT}_'
            f'{source["layout"]["depth"]}'
        )

        original = baseline / f"leaf_values_{cfg}.jsonl"

        # 5. Recompute affected commitments only.

        (levels, new_root, affected), commitment_ms = timed(
            local_commitments,
            source,
            layout,
            states,
            touched,
            vk,
        )

        target = plan["target"]

        # 6. Localized membership and ordering proofs.

        post, post_compute_ms = timed(
            local_post,
            vk,
            layout,
            states,
            levels,
            key,
            target,
            ctx,
            source["occupied"][plan["rank"]-1][0] if plan["rank"] else None,
        )

    else:

        # Genuine expansion retains necessary reconstruction.

        result, layout_ms = timed(
            vk.apply_insert,
            source,
            key,
            plan,
        )

        layout, states, touched, actual_expansion = result

        check(actual_expansion, "Expected tree expansion")

        (levels, new_root, affected), commitment_ms = timed(
            vk.update_tree,
            source,
            layout,
            states,
            touched,
            True,
            audit=False,
        )

        target = layout["key_to_index"][str(key)]

        post, post_compute_ms = timed(
            vk.build_predecessor_bundle,
            layout,
            states,
            levels,
            target,
            layout["key_to_index"][str(source["keys"][plan["rank"]-1])] if plan["rank"] else None,
            ctx,
        )

    # 7. Verify post-insertion proofs using real pairings.

    post_counts, post_verify_ms = timed(
        vk.verify_post_proofs,
        post,
        new_root,
        ctx,
        key=key, index=target,
    )

    if measure_file:
        if expanded:
            _, file_update_ms = timed(vk.write_trial_json, scratch, layout, states)
            _, extra_serialization_ms = timed(vk.write_expansion_node_files, scratch, levels, new_root)
        else:
            _, file_update_ms = timed(stream_insert, vk, source, plan, key, original, scratch / "leaf_values.jsonl")

    # Correctness checks outside operation timers.

    audit_start = perf_counter_ns()

    check(new_root != old_root, "Root did not change")

    check(
        layout["slots"][target]["key"] == key,
        "Inserted key missing"
    )

    check(
        source["root"] == old_root,
        "Baseline root changed"
    )

    if expanded:
        vk.validate_levels(
            layout,
            states,
            levels,
            source["srs"],
            new_root,
        )
    else:
        before = sum(
            source["layout"]["slots"][i] != 0
            for i in touched
        )

        after = sum(
            layout["slots"][i] != 0
            for i in touched
        )

        check(
            after == before + 1,
            "Incorrect occupancy change"
        )

        expected = {i // vk.FANOUT for i in touched}
        for level, groups in enumerate(affected):
            check(set(groups) == expected, "Wrong affected groups")
            for group in groups:
                start = group * vk.FANOUT
                if level == 0:
                    children = None
                    ys = [0 if layout["slots"][i] == 0 else vk.record_to_field(layout["slots"][i]["key"], states[i]) for i in range(start,start+vk.FANOUT)]
                else:
                    children = levels[level-1][start:start+vk.FANOUT]
                    ys = [vk.commitment_to_field(n["commitment"]) for n in children]
                check(vk.make_node(level, group, ys, source["srs"], children)["commitment"] == levels[level][group]["commitment"], "Affected commitment mismatch")
            expected = {g // vk.FANOUT for g in expected}
        for old, new, k in plan["shifts"]:
            check(source["layout"]["slots"][old]["key"] == k and layout["slots"][new]["key"] == k, "Shift mismatch")
    check(new_root["children"] == [n["commitment"].hex() for n in levels[-1]], "Root vector mismatch")
    member, pred, gaps = post
    check(member["key"] == key and member["index"] == target, "Wrong member")
    if plan["rank"]:
        check(pred is not None and pred["key"] == source["keys"][plan["rank"]-1], "Wrong predecessor")
    else:
        check(pred is None, "Unexpected predecessor")
    audit_ms = (perf_counter_ns() - audit_start) / 1e6

    timings = {
        "search_ms": search_ms,
        "physical_slot_planning_ms": placement_ms,
        "nonmembership_compute_ms": pre_compute_ms,
        "nonmembership_verify_ms": pre_verify_ms,
        "layout_update_ms": layout_ms,
        "file_update_ms": file_update_ms,
        "commitment_update_ms": commitment_ms,
        "membership_ordering_compute_ms": post_compute_ms,
        "membership_ordering_verify_ms": post_verify_ms,
        "extra_serialization_ms": extra_serialization_ms,
        "audit_ms": audit_ms,
    }

    timings["total_without_file_ms"] = sum(
        timings[name]
        for name in (
            "search_ms",
            "physical_slot_planning_ms",
            "nonmembership_compute_ms",
            "nonmembership_verify_ms",
            "layout_update_ms",
            "commitment_update_ms",
            "membership_ordering_compute_ms",
            "membership_ordering_verify_ms",
        )
    )

    timings["total_with_file_ms"] = (
        timings["total_without_file_ms"]
        + file_update_ms
        + extra_serialization_ms
    )

    return {
        "key": key,
        "target": target,
        "expanded": expanded,
        "right_shifts": len(plan["shifts"]),
        "affected_commitments": sum(map(len, affected)),
        "layout": layout,
        "states": states,
        "levels": levels,
        "root": new_root,
        "pre_proof": pre,
        "post_proof": post,
        "pre_counts": pre_counts,
        "post_counts": post_counts,
        "expansion_profile": expansion_profile,
        "timings": timings,
    }


def verify_baseline(source):
    """Verify persisted baseline integrity outside operation timers."""

    for name, expected in source["source_hashes"].items():

        actual = vk.digest(
            Path(source["source"]) / name
        )

        check(
            actual == expected,
            f"Baseline file changed: {name}"
        )

    return True



def main():
    import argparse
    import copy
    import csv
    import random
    import sys
    import tempfile

    from importlib.metadata import version

    parser = argparse.ArgumentParser(
        description="Verkle Tree INSERT benchmark"
    )

    parser.add_argument(
        "--source", type=Path, required=True
    )

    parser.add_argument(
        "--csv", type=Path, required=True
    )

    parser.add_argument(
        "--seed", type=int, required=True
    )

    parser.add_argument(
        "--runs", type=int, default=1000
    )

    parser.add_argument(
        "--run-start", type=int, default=1
    )

    parser.add_argument("--queries-from", type=Path, help="Replay run/sampled_key from archived CSV instead of sampling")
    parser.add_argument("--skip-file-work", action="store_true", help="Measure only computational work, as in plotted replay")
    parser.add_argument("--skip-full-audit", action="store_true", help="Only for previously fully audited trusted disk snapshots")
    parser.add_argument("--allow-small-test", action="store_true")
    parser.add_argument("--snapshot-manifest", type=Path, help="Archived source_sha256 JSON for exact snapshot verification")
    args = parser.parse_args()

    check(sys.flags.optimize == 0,
          "Do not run Python with -O")

    check(version("py-arkworks-bls12381") == "0.5.0",
          "Incorrect cryptographic backend version")

    check(args.runs > 0 and args.run_start > 0,
          "Invalid trial count or starting index")

    baseline = args.source.resolve()
    output = args.csv.resolve()

    check(not output.exists() and not output.with_suffix(".summary.json").exists(),
          "Output CSV or summary already exists")

    check(not output.is_relative_to(baseline),
          "Output must be outside baseline")

    output.parent.mkdir(parents=True, exist_ok=True)

    # Load and validate the original snapshot.
    # Startup work is outside operation timers.

    source = vk.load_source(baseline, full_audit=not args.skip_full_audit)
    vk.check_snapshot_manifest(source, args.snapshot_manifest)

    old_root = copy.deepcopy(source["root"])

    old_capacity = source["layout"]["capacity"]
    old_depth = source["layout"]["depth"]
    old_occupied = source["layout"]["occupied_count"]

    configuration = f"{vk.FANOUT}_{old_depth}"

    check(
        args.allow_small_test or configuration in (
            "5_6", "6_6", "7_6",
            "5_9", "6_9", "7_9"
        ),
        "Unsupported configuration"
    )

    check(
        old_occupied == (4 * old_capacity) // 5,
        "Invalid baseline occupancy"
    )

    ctx = vk.pairing_context(
        source["srs_g1"],
        source["srs_g2"]
    )

    original_keys = frozenset(source["keys"])

    rng = random.Random(args.seed)
    selected = set()

    replay = vk.read_query_csv(args.queries_from, "sampled_key", "run") if args.queries_from else None
    if replay is not None:
        check(all(r["configuration"] == configuration for r in replay), "Replay configuration mismatch")
        args.runs = len(replay)
        args.run_start = 1
    required = args.run_start - 1 + args.runs

    check(
        required <= vk.KEY_MAX - len(original_keys),
        "Insufficient distinct absent keys"
    )

    def sample_key():
        while True:
            key = rng.randint(1, vk.KEY_MAX)

            if key in original_keys or key in selected:
                continue

            selected.add(key)
            return key

    # Reconstruct preceding random selections for
    # independent parallel worker partitions.

    for _ in range(args.run_start - 1):
        sample_key()

    expansions = 0
    completed = 0

    print("Configuration:", configuration)
    print("Capacity:", old_capacity)
    print("Occupied:", old_occupied)
    print("Trials:", args.runs)
    print("Starting trial:", args.run_start)

    gc.disable()  # matched computational replay policy; process exits after trials
    with output.open("x", newline="") as f:

        writer = None

        for run in range(
            args.run_start,
            args.run_start + args.runs
        ):

            if replay is None:
                key, sampling_ms = timed(sample_key)
                original_run = run
            else:
                original_run = int(replay[run-1]["run"])
                key = int(replay[run-1]["sampled_key"])
                check(key not in original_keys and key not in selected, "Invalid replay key")
                selected.add(key)
                sampling_ms = 0.0

            with tempfile.TemporaryDirectory(
                prefix="verkle_insert_",
                dir=output.parent
            ) as scratch:

                result = insert_once(
                    source,
                    key,
                    ctx,
                    scratch, measure_file=not args.skip_file_work
                )

                timings = result["timings"]

                row = {
                    "run": original_run,
                    "file_work_measured": int(not args.skip_file_work),
                    "repeat_full_crypto_audit": int(not args.skip_full_audit),
                    "configuration": configuration,
                    "sampled_key": key,
                    "nonmembership_case":
                        result["pre_proof"]["case"],
                    "new_physical_index":
                        result["target"],
                    "right_shifts":
                        result["right_shifts"],
                    "tree_expansion":
                        int(result["expanded"]),
                    "old_capacity": old_capacity,
                    "new_capacity":
                        result["layout"]["capacity"],
                    "old_depth": old_depth,
                    "new_depth":
                        result["layout"]["depth"],
                    "before_occupied": old_occupied,
                    "after_occupied": old_occupied + 1,
                    "commitments_recomputed":
                        result["affected_commitments"],
                    "nonmembership_proof_bytes":
                        vk.benchmark_json_bytes(
                            result["pre_proof"]
                        ),
                    "membership_ordering_proof_bytes":
                        vk.benchmark_json_bytes(
                            result["post_proof"]
                        ),
                    "nonmembership_kzg_checks":
                        result["pre_counts"]["pairing_checks"],
                    "membership_ordering_kzg_checks":
                        result["post_counts"]["pairing_checks"],
                    "key_sampling_ms": sampling_ms,
                    "nonmembership_paths": result["pre_counts"]["paths"],
                    "post_membership_paths": result["post_counts"]["paths"],
                    "nonmembership_witness_bytes": 48 * result["pre_counts"]["pairing_checks"],
                    "post_membership_witness_bytes": 48 * result["post_counts"]["pairing_checks"],
                }

                row.update(timings)

                row["derived_without_file_ms"] = timings["total_without_file_ms"]
                row["total_without_file_ms"] += sampling_ms
                row["total_with_file_ms"] += sampling_ms
                if args.skip_file_work:
                    row["total_with_file_ms"] = None
                if replay:
                    vk.check_replay_fields(replay[run-1], row, ("tree_expansion", "right_shifts", "old_depth", "new_depth", "commitments_recomputed", "nonmembership_case", "nonmembership_paths", "nonmembership_kzg_checks", "post_membership_paths"))
                    if replay[run-1].get("post_membership_kzg_checks") not in (None, ""):
                        check(int(replay[run-1]["post_membership_kzg_checks"]) == row["membership_ordering_kzg_checks"], "Replay post-proof opening count mismatch")
                if completed == 0:
                    try:
                        vk.verify_post_proofs(result["post_proof"], old_root, ctx, key=key, index=result["target"])
                    except (AssertionError, ValueError):
                        pass
                    else:
                        raise AssertionError("Wrong-root proof accepted")

                row["verification_status"] = "PASS"

                check(
                    source["root"] == old_root,
                    "Original root changed"
                )

                expansions += int(result["expanded"])

                if writer is None:
                    writer = csv.DictWriter(
                        f, fieldnames=list(row)
                    )
                    writer.writeheader()

                writer.writerow(row)
                f.flush()

                del result

            completed += 1

            if (
                completed <= 3
                or completed % 25 == 0
                or completed == args.runs
            ):
                print(
                    f"{completed}/{args.runs} | "
                    f"key={key} | "
                    f"shifts={row['right_shifts']} | "
                    f"expanded={row['tree_expansion']} | "
                    f"total={row['total_without_file_ms']:.6f} ms | "
                    f"PASS",
                    flush=True
                )

    check(completed == args.runs,
          "Incomplete experiment")

    check(len(selected) == required,
          "Duplicate sampled keys")

    check(selected.isdisjoint(original_keys),
          "Existing key sampled")

    verify_baseline(source)

    print("Completed trials:", completed)
    print("Tree expansions:", expansions)
    print("Baseline unchanged: PASS")
    print("CSV:", output)
    stats = vk.summarize_csv(output, ("derived_without_file_ms", "total_without_file_ms", "total_with_file_ms", "file_update_ms"))
    with output.with_suffix(".summary.json").open("x") as f:
        json.dump(dict(configuration=configuration, completed=completed, seed=args.seed, expansions=expansions,
                       independent_trials=True, all_proofs_verified=True, snapshot_unchanged=True,
                       file_work_measured=not args.skip_file_work, repeat_full_crypto_audit=not args.skip_full_audit,
                       replay_source=str(args.queries_from) if args.queries_from else None,
                       source_sha256=source["source_hashes"], timings=stats), f, indent=2)
    print("ALL INSERT TRIALS PASSED")


if __name__ == "__main__":
    main()
