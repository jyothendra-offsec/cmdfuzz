#!/usr/bin/env python3
"""Standalone launcher so you can run cmdfuzz without installing it:

    ./cmdfuzz.py -r n=1-10 'echo {{n}}'
"""
from cmdfuzz.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
