#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Exercise Cisco SHA256 header-only RTP ACK admission in real C ingress."""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / "eigrp" / "code").is_dir())
CODE = ROOT / "eigrp" / "code"


def test_cisco_sha256_header_only_ack_ingress():
    parent = Path(__file__).parent
    source = parent / "md5_ack.c"
    fixtures = [parent / "fixtures" / name for name in
                ("cisco-md5-ack-eot.bin", "cisco-sha256-ack-eot.bin")]
    flags = ["-std=gnu11", "-O2", "-D_POSIX_C_SOURCE=200809L",
             "-DEIGRP_DISABLE_SNMP", "-pthread", "-ffunction-sections",
             "-fdata-sections", f"-I{CODE}"]
    gc = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "sha256_ack"
        subprocess.run(["cc", *flags, str(source), gc, "-o", str(binary)], check=True)
        subprocess.run([str(binary), *(str(item) for item in fixtures)], check=True)


if __name__ == "__main__":
    test_cisco_sha256_header_only_ack_ingress()
