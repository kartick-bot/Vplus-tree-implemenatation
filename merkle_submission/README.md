# Merkle tree

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Generate snapshot

```bash
B=5
D=6
CFG=${B}_${D}
python -B generate_snapshot.py --branching-factor "$B" --depth "$D" --seed 2027 --output "snapshots/snapshot_$CFG"
SOURCE="snapshots/snapshot_${CFG}_001"
```

Use the generated directory printed by the command if its suffix differs. Set `B` to 5, 6 or 7 and `D` to 6 or 9 for the six configurations.

## INSERT

```bash
python -B insert.py --original "$SOURCE/merkle_tree_$CFG.pkl" --seed "$((3100000+B*10000+D*100))" --iterations 1000 --output "results/insert_$CFG"
```

## READ

```bash
python -B read.py --fanout "$B" --depth "$D" --source "$SOURCE" --csv "results/read_$CFG.csv"
```

## UPDATE

```bash
python -B update.py --fanout "$B" --depth "$D" --source "$SOURCE" --csv "results/update_$CFG.csv"
```

Use `--pilot` for ten READ or UPDATE trials, or `--iterations 10` for INSERT. For a small test, set `D=3`. Use fresh output paths for repeated runs. Load only trusted snapshot files.

Results are CSV files. `total_without_file_ms` excludes separately timed file retrieval or rewriting; `total_with_file_ms` includes it. File timings are retained.
