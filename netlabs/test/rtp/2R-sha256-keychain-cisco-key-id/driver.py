#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Standalone two-Cisco SHA256 keychain qualification scenario."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'common'))
from cisco_sha256_keychain_cases import main
if __name__ == '__main__':
    sys.exit(main())
