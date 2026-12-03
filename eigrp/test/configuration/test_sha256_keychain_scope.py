#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Exercise SHA256 keychain configuration on the existing UUT interface."""

from pathlib import Path
import subprocess
import sys
import tempfile

import yaml


ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / "eigrp" / "code").is_dir())
SCENARIO = (ROOT / "eigrp" / "test" / "uut" / "auth-lifecycle" /
            "ipv4-sha256-keychain-recovery.yaml")
TOPOLOGY = SCENARIO.with_name("ipv4-sha256-keychain-topology.yaml")
RUNNER = ROOT / "eigrp" / "test" / "uut" / "run.py"


def test_sha256_keychain_config_scope():
    """The scenario must apply SHA256 to the MD5-bootstrapped interfaces."""
    scenario = yaml.safe_load(SCENARIO.read_text())
    setup = []
    for step in scenario["steps"]:
        if "clear-neighbors" in step:
            break
        setup.append(step)

    steps = setup + [
        {"validate-interface": {"uut": router, "interface": "eth0",
                                "config": True, "auth_mode": 3,
                                "auth_material": True}}
        for router in ("r1", "r2")
    ] + [{"stop": "all"}]

    with tempfile.TemporaryDirectory(prefix="oe05-keychain-scope-") as folder:
        test_file = Path(folder) / "scope.yaml"
        test_file.write_text(yaml.safe_dump({
            "schema": "eigrp-uut-test/v1",
            "name": "sha256-keychain-config-scope",
            "topology": TOPOLOGY.name,
            "steps": steps,
        }))
        result = subprocess.run([sys.executable, str(RUNNER), str(TOPOLOGY),
                                 str(test_file)], cwd=ROOT, text=True,
                                capture_output=True, timeout=90)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "PASS: sha256-keychain-config-scope" in result.stdout
