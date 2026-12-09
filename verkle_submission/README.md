# Verkle tree

## Install

Use Python 3.13 on Linux or macOS. Keep assertions enabled (do not use `-O`).

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Generate snapshot

```bash
B=5
D=6
CFG=${B}_${D}
mkdir -p "snapshots/$CFG"
python -B generate_snapshot.py --fanout "$B" --depth "$D" \
    --seed 2027 --output-root snapshots
SOURCE="snapshots/$CFG/snapshot_${CFG}_001"
```

Set `B` to 5, 6 or 7 and `D` to 6 or 9 for the six configurations.
The snapshot has capacity `B**D`, floor(0.8 * capacity) occupied slots,
and a key universe `[1, 2**(capacity.bit_length())]`. Occupied slots and
keys are sampled without replacement. Use `--resume` for an interrupted
snapshot generation. Load only trusted local snapshots (node files use pickle).
The SRS is generated locally with fresh randomness; use an existing snapshot
for exact root and query replay. Fresh snapshots reproduce the workload
construction but not the original SRS bytes.

## INSERT

```bash
python -B insert.py --source "$SOURCE" \
    --seed "$((3100000+B*10000+D*100))" --runs 1000 \
    --csv "results/insert_$CFG.csv"
```

For four disjoint worker partitions, run `--runs 250` with `--run-start`
1, 251, 501 and 751, the same seed, and separate CSV paths.
Each insertion starts from the original snapshot; expansions are not discarded.

## READ

```bash
python -B read.py --source "$SOURCE" \
    --seed "$((4100000+B*10000+D*100))" \
    --csv "results/read_$CFG.csv"
```

The default workload is 500 present and 500 absent distinct queries.
Use `--measure-file` to additionally time JSONL record retrieval.

## UPDATE

```bash
python -B update.py --source "$SOURCE" \
    --seed "$((5100000+B*10000+D*100))" --runs 1000 \
    --csv "results/update_$CFG.csv"
```

Each update is rolled back before the next trial. The new value is the
original record with ` | updated` appended.

## Small test

```bash
mkdir -p snapshots/5_3
python -B generate_snapshot.py --fanout 5 --depth 3 --seed 2027 \
    --output-root snapshots --allow-small-test
S=snapshots/5_3/snapshot_5_3_001
python -B insert.py --source "$S" --seed 2027 --runs 10 \
    --allow-small-test --csv results/smoke_insert.csv
python -B read.py --source "$S" --seed 2027 --pilot --measure-file \
    --csv results/smoke_read.csv
python -B update.py --source "$S" --seed 2027 --pilot \
    --csv results/smoke_update.csv
```

## Replay archived experimental queries

Use the original production snapshot and the exact trial CSVs. Set `ARCHIVE`
to the absolute path of the archived results directory, and set `SOURCE`
to the matching original snapshot. INSERT and UPDATE replay their selected
100 trial IDs when given the 100-row corrected CSV; READ replays the
original 1,000 queries (500 present, 500 absent). No random query selection
or CSV timing replacement takes place during replay.

```bash
ARCHIVE=/path/to/final-results-plots-code
I="$ARCHIVE/processed_results/verkle_insert_unrestricted_20261207/corrected_$CFG.csv"
U="$ARCHIVE/processed_results/verkle_update_pilot_20261207/corrected_$CFG.csv"
R="$ARCHIVE/raw_results/Verkle/$CFG/read/results.csv"
python -B insert.py --source "$SOURCE" --seed 2027 --queries-from "$I" \
    --skip-file-work --csv "results/replay_insert_$CFG.csv"
python -B read.py --source "$SOURCE" --seed 2027 --queries-from "$R" \
    --csv "results/replay_read_$CFG.csv"
python -B update.py --source "$SOURCE" --seed 2027 --queries-from "$U" \
    --skip-file-work --csv "results/replay_update_$CFG.csv"
```

If original READ CSVs are partitioned, supply a single combined CSV with
unique iteration IDs and query keys. The CSV determines the trial count and
keys in replay mode; `--seed` is then unused for query selection. For archived
snapshot fingerprints, supply `--snapshot-manifest` with the matching JSON
summary containing `source_sha256`. Full commitment audits are enabled by
default; `--skip-full-audit` skips the repeated full cryptographic audit of a
previously fully audited, trusted disk snapshot only. File and node consistency
checks and per-query proof checks still execute. Use the same machine,
worker concurrency and dependency versions as the reference run for timing
comparisons. Large configurations and expansions can require substantial RAM.

## Results

Use fresh output paths. Each operation writes trial CSVs and a JSON summary.

- `total_without_file_ms`: measured computational phases, including random
  sampling when it was executed; excludes file retrieval/rewriting, startup,
  correctness audits and rollback.
- `total_with_file_ms`: includes separately measured file work; blank when
  file work was not measured. Zero file timers in that mode are placeholders,
  not measured zero costs (`file_work_measured=0`).
- `derived_without_file_ms`: INSERT core without sampling (as in the selected
  replay); READ and UPDATE fresh core plus archived sampling time if supplied
  by the replay CSV. The archived sampling time is also retained separately.
- `*_kzg_checks`: actual opening count; 48 bytes per opening witness.
  Serialized proof bytes include the other transmitted fields as well.

Compare the selected replay's `derived_without_file_ms` with the corresponding
archived computational totals. READ's derived value remeasures all proof and
search phases, so it is not an exact replacement of the archived component
sum. Timing values vary between runs. Snapshot files are never overwritten.
