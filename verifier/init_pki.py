#!/usr/bin/env python3
"""Offline initialization: place root key outside the runtime state directory."""
import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from khata.pki import initialize_pki


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--root-key", required=True)
    args = parser.parse_args()
    password = getpass.getpass("PKI encryption password (12+ bytes): ").encode()
    if password != getpass.getpass("Confirm password: ").encode():
        parser.error("passwords differ")
    initialize_pki(args.state_dir, args.root_key, password)
    print("Initialized. Move encrypted root key offline; do not mount it into runtime.")


if __name__ == "__main__":
    main()
