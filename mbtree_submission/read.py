#!/usr/bin/env python3
"""Independent MB-tree read benchmark."""
from mbtree_core import run_operation

if __name__ == "__main__":
    run_operation("read")
