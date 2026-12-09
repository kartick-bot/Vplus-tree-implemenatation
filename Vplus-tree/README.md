# V+ Tree

## Install dependencies

```bash
python3 -m pip install -r requirements.txt
```

## Generate a snapshot

```bash
python3 generate_snapshot.py --fanout 5 --depth 6 --output snapshots/5_6 --seed 2026 --workers 1
```

Supported fanouts: 5, 6, 7.

Supported depths: 6, 9.

## Execute INSERT

```bash
python3 insert.py --snapshot snapshots/5_6 --trials 1000 --output results/insert_5_6.csv
```

## Execute READ

```bash
python3 read.py --snapshot snapshots/5_6 --trials 1000 --output results/read_5_6.csv
```

## Execute UPDATE

```bash
python3 update.py --snapshot snapshots/5_6 --trials 1000 --output results/update_5_6.csv
```

## Replay recorded queries

```bash
python3 read.py --snapshot snapshots/5_6 --query-csv reference_read.csv --output results/read_replay.csv
```

The reference CSV must contain a `query_key` column.

Results are saved to the specified CSV files.
