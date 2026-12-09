# EMB-tree benchmark (equal-order, zero-padded)

## Setup

Use Python 3.13 and NumPy 2.2.2. To create a separate environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Use the existing environment on the benchmark host for matched timings. The deterministic 1024-bit RSA keys are for benchmarking only. Load only trusted local snapshots. Do not run with `python -O`.

## Generate a snapshot

```bash
python3 -B -u generate_snapshot.py --fanout 5 --depth 6 --seed 2027 --output-root snapshots
```

The snapshot contains one embedded group per external B+ node: external fanout = embedded fanout = b, and unused slots contain 32 zero bytes (not dummy records). This is the equal-order experimental variant of SIGMOD Sections 3.3 and 4.3; the paper permits discarding the single-node embedded tree. Binary or other unequal-fanout snapshots are not accepted.

The snapshot, JSONL records, and manifest are stored in `snapshots/5_6`. Supported configurations: `5_6`, `6_6`, `7_6`, `5_9`, `6_9`, `7_9`. Change `--fanout` and `--depth` for each configuration. For a small correctness test use `--depth 3 --allow-small-test`. Existing snapshots are never overwritten. Allow sufficient memory and storage for depth 9.

## Correctness pilot

```bash
mkdir -p results
SOURCE="$PWD/snapshots/5_6"
python3 -B -u insert.py --source "$SOURCE" --pilot --measure-file --csv results/pilot_insert_5_6.csv
python3 -B -u read.py --source "$SOURCE" --pilot --measure-file --csv results/pilot_read_5_6.csv
python3 -B -u update.py --source "$SOURCE" --pilot --measure-file --csv results/pilot_update_5_6.csv
```

`--pilot` runs 10 trials (READ: 5 present, 5 absent). Every mutation is independent; rollback restores the original snapshot's tree state. File work operates on temporary files, never the baseline. File times are measured separately from the core operation. Snapshot auditing and negative-proof tests are outside the operation timers.

## Reproduce the computational timings

```bash
python3 -B -u insert.py --source "$SOURCE" --runs 1000 --skip-file-work --csv results/insert_5_6.csv
python3 -B -u read.py --source "$SOURCE" --runs 1000 --skip-file-work --csv results/read_5_6.csv
python3 -B -u update.py --source "$SOURCE" --runs 1000 --skip-file-work --csv results/update_5_6.csv
```

Default operation seeds are `3100000 + b*10000 + d*100` (INSERT), `4100000 + b*10000 + d*100` (READ), and `5100000 + b*10000 + d*100` (UPDATE), for branching factor `b` and depth `d`. Use `--seed` to override. READ uses an equal mixture of present and absent identifiers. For comparison with the computational graphs, use `derived_without_file_ms` (identical to `total_without_file_ms` here). RSA signing and signature verification are included where applicable. `--measure-file` enables actual file measurements; INSERT and UPDATE measure file work by default unless `--skip-file-work` is passed. READ skips file work by default. Use fresh output names for repeated runs.

The default `--proof-mode predecessor` authenticates the immediate predecessor along with the queried record. For the SIGMOD Section 3.2 two-sided point-query mode, pass `--proof-mode paper`. Both modes authenticate both boundary records for internal non-membership and the appropriate extremal record for boundary non-membership. The in-memory implementation uses SHA-256, digest-valued records, domain separation, and RSA signatures; it does not measure database-page I/O. The `sibling_hashes` fields count all transmitted hash entries, including explicit zero padding, not a serialized proof or signature.

## Replay recorded workloads

Generate the equal-order snapshot above with seed 2027, then use the final equal-order recorded CSVs:

```bash
BASE=/path/to/MB_EMB_80_20
SOURCE="$PWD/snapshots/5_6"
python3 -B -u insert.py --source "$SOURCE" --queries-from "$BASE/embtree_equal_order_20261208/5_6/insert.csv" --skip-file-work --csv results/replay_insert_5_6.csv
python3 -B -u read.py --source "$SOURCE" --queries-from "$BASE/embtree_equal_order_20261208/5_6/read.csv" --skip-file-work --csv results/replay_read_5_6.csv
python3 -B -u update.py --source "$SOURCE" --queries-from "$BASE/embtree_equal_order_20261208/5_6/update.csv" --skip-file-work --csv results/replay_update_5_6.csv
```

The replay selects the requested proof mode (and common absence rows for READ), checks query identities, and validates recorded roots, splits and proof counts where available. Do not pass `--runs` or `--pilot` with replay. Optional `--expected-snapshot-sha256` and `--expected-jsonl-sha256` arguments check external fingerprints. The regenerated equal-order root must match the recorded mutation roots. The older binary embedded snapshots have different roots and are not valid replay sources.

Each run writes the specified CSV and an adjacent `.summary.json` with measured means, sample standard deviations, source hashes, and correctness status. Compare timing means only on comparable hardware and software, with the same workload and proof mode.
