#!/usr/bin/env python3

import argparse
from pathlib import Path
from vplus_core import GenerateSnapshot


def main():

    parser = argparse.ArgumentParser(
        description="Generate a V+ Tree snapshot"
    )

    parser.add_argument(
        "--fanout", type=int,
        choices=[5, 6, 7], required=True
    )

    parser.add_argument(
        "--depth", type=int,
        choices=[6, 9], required=True
    )

    parser.add_argument(
        "--output", type=Path, required=True
    )

    parser.add_argument(
        "--seed", type=int, default=2026
    )

    parser.add_argument(
        "--workers", type=int, default=1
    )

    parser.add_argument(
        "--source", type=Path, default=None
    )

    args = parser.parse_args()

    if args.workers < 1:
        parser.error("Workers must be positive")

    GenerateSnapshot(
        args.fanout,
        args.depth,
        args.output,
        seed=args.seed,
        workers=args.workers,
        source=args.source
    )


if __name__ == "__main__":
    main()
