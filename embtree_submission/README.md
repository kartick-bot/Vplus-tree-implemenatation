# EMB-tree

## Setup

Use Python 3.13.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Generate a snapshot

```bash
python3 -B -u generate_snapshot.py --fanout 5 --depth 6 --seed 2027 --output-root snapshots
```

The snapshot is stored in `snapshots/5_6`. Supported configurations: `5_6`, `6_6`, `7_6`, `5_9`, `6_9`, `7_9`. Change `--fanout` and `--depth` for each configuration. For a small test use `--depth 3 --allow-small-test`.

## Correctness pilot

```bash
mkdir -p results
SOURCE="$PWD/snapshots/5_6"
python3 -B -u insert.py --source "$SOURCE" --pilot --measure-file --csv results/pilot_insert_5_6.csv
python3 -B -u read.py --source "$SOURCE" --pilot --measure-file --csv results/pilot_read_5_6.csv
python3 -B -u update.py --source "$SOURCE" --pilot --measure-file --csv results/pilot_update_5_6.csv
```

`--pilot` runs 10 trials.

## Reproduce the computational timings

```bash
python3 -B -u insert.py --source "$SOURCE" --runs 1000 --skip-file-work --csv results/insert_5_6.csv
python3 -B -u read.py --source "$SOURCE" --runs 1000 --skip-file-work --csv results/read_5_6.csv
python3 -B -u update.py --source "$SOURCE" --runs 1000 --skip-file-work --csv results/update_5_6.csv
```

Use `--seed` to override the default operation seed. Pass `--proof-mode paper` for the two-sided point-query mode.
