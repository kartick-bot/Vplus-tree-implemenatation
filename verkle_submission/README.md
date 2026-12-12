# Verkle tree

## Setup

Use Python 3.13 on Linux or macOS.

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Generate a snapshot

```bash
B=5
D=6
CFG=${B}_${D}
mkdir -p "snapshots/$CFG"
python -B generate_snapshot.py --fanout "$B" --depth "$D" \
    --seed 2027 --output-root snapshots
SOURCE="snapshots/$CFG/snapshot_${CFG}_001"
```

Set `B` to 5, 6 or 7 and `D` to 6 or 9 for the six configurations. Use `--resume` to continue an interrupted generation.

## INSERT

```bash
python -B insert.py --source "$SOURCE" \
    --seed "$((3100000+B*10000+D*100))" --runs 1000 \
    --csv "results/insert_$CFG.csv"
```

## READ

```bash
python -B read.py --source "$SOURCE" \
    --seed "$((4100000+B*10000+D*100))" \
    --csv "results/read_$CFG.csv"
```

## UPDATE

```bash
python -B update.py --source "$SOURCE" \
    --seed "$((5100000+B*10000+D*100))" --runs 1000 \
    --csv "results/update_$CFG.csv"
```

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
