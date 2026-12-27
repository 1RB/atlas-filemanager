"""Unit tests for scripts/generate-sbom.py against legal/dependency-inventory.json."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "generate-sbom.py"
INVENTORY_PATH = REPO_ROOT / "legal" / "dependency-inventory.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("generate_sbom", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sbom_mod = _load_module()


class TestGenerateSbom(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with INVENTORY_PATH.open("r", encoding="utf-8") as fh:
            cls.inventory = json.load(fh)

    def test_spdx_expression_validation(self) -> None:
        self.assertTrue(sbom_mod.is_valid_spdx_expression("MIT"))
        self.assertTrue(sbom_mod.is_valid_spdx_expression("MIT OR Apache-2.0"))
        self.assertTrue(sbom_mod.is_valid_spdx_expression("(Apache-2.0 OR MIT) AND BSD-3-Clause"))
        self.assertTrue(
            sbom_mod.is_valid_spdx_expression("GPL-3.0-only WITH LicenseRef-WinFsp-FLOSS-exception")
        )
        self.assertTrue(sbom_mod.is_valid_spdx_expression("AGPL-3.0-or-later"))

        self.assertFalse(sbom_mod.is_valid_spdx_expression("MIT/Apache-2.0"))
        self.assertFalse(sbom_mod.is_valid_spdx_expression("Apache-2.0 / MIT"))
        self.assertFalse(
            sbom_mod.is_valid_spdx_expression("SEE LICENSE AT https://gsap.com/standard-license")
        )
        self.assertFalse(sbom_mod.is_valid_spdx_expression(""))
        self.assertFalse(sbom_mod.is_valid_spdx_expression("(MIT OR Apache-2.0"))

    def test_cyclonedx_schema_fields_desktop(self) -> None:
        bom = sbom_mod.generate_sbom(
            self.inventory,
            version="0.4.0",
            scope="desktop",
            timestamp="2026-12-23T00:00:00Z",
        )

        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertEqual(bom["version"], 1)
        self.assertRegex(
            bom["serialNumber"],
            r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )

        metadata = bom["metadata"]
        self.assertEqual(metadata["timestamp"], "2026-12-23T00:00:00Z")
        self.assertIn("tools", metadata)
        self.assertGreater(len(metadata["tools"]["components"]), 0)

        root_comp = metadata["component"]
        self.assertEqual(root_comp["name"], "Atlas File Manager")
        self.assertEqual(root_comp["version"], "0.4.0")
        self.assertEqual(root_comp["type"], "application")
        self.assertEqual(root_comp["licenses"], [{"expression": "AGPL-3.0-or-later"}])

        components = bom["components"]
        self.assertGreater(len(components), 0)

        # Ensure unique bom-refs and valid properties/purl/scope/licenses on every component.
        seen_refs: set[str] = set()
        cargo_purls = 0
        for comp in components:
            self.assertEqual(comp["type"], "library")
            self.assertTrue(comp["name"])
            self.assertTrue(comp["version"])
            self.assertIn(comp["scope"], ("required", "optional"))
            self.assertNotIn(comp["bom-ref"], seen_refs)
            seen_refs.add(comp["bom-ref"])

            props = {p["name"]: p["value"] for p in comp["properties"]}
            self.assertIn("atlas:ecosystem", props)
            self.assertIn("atlas:scope", props)
            self.assertFalse(props["atlas:scope"].startswith("web-"))
            self.assertNotIn(props["atlas:ecosystem"], ("website", "website-edge"))

            if props["atlas:ecosystem"] == "cargo":
                self.assertTrue(comp["purl"].startswith("pkg:cargo/"), comp["purl"])
                self.assertTrue(
                    comp["purl"].endswith(f"@{sbom_mod.urllib.parse.quote(comp['version'], safe='-._~')}"),
                    comp["purl"],
                )
                cargo_purls += 1
            else:
                self.assertTrue(comp["purl"].startswith("pkg:generic/"), comp["purl"])

            self.assertIsInstance(comp["licenses"], list)
            self.assertGreater(len(comp["licenses"]), 0)
            lic_entry = comp["licenses"][0]
            self.assertTrue("expression" in lic_entry or "license" in lic_entry)

        self.assertGreater(cargo_purls, 500)

    def test_scope_desktop_vs_all_filtering(self) -> None:
        desktop_bom = sbom_mod.generate_sbom(self.inventory, version="0.4.0", scope="desktop")
        all_bom = sbom_mod.generate_sbom(self.inventory, version="0.4.0", scope="all")

        self.assertEqual(len(all_bom["components"]), len(self.inventory["packages"]))
        self.assertLess(len(desktop_bom["components"]), len(all_bom["components"]))

        all_ecosystems = {
            next(p["value"] for p in c["properties"] if p["name"] == "atlas:ecosystem")
            for c in all_bom["components"]
        }
        self.assertIn("cargo", all_ecosystems)
        self.assertIn("website", all_ecosystems)

        npm_purls = [c["purl"] for c in all_bom["components"] if c["purl"].startswith("pkg:npm/")]
        self.assertGreater(len(npm_purls), 0)
        # Verify scoped npm package purls encode '@' as '%40'.
        scoped_npm = [p for p in npm_purls if "%40" in p]
        self.assertGreater(len(scoped_npm), 0)

        # Deterministic components SHA-256 across invocations.
        sha1 = sbom_mod.deterministic_components_sha256(desktop_bom)
        desktop_bom_2 = sbom_mod.generate_sbom(self.inventory, version="0.4.0", scope="desktop")
        sha2 = sbom_mod.deterministic_components_sha256(desktop_bom_2)
        self.assertEqual(sha1, sha2)
        self.assertRegex(sha1, r"^[0-9a-f]{64}$")

    def test_cli_round_trip_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "atlas-sbom.cdx.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--version",
                    "0.4.0",
                    "--output",
                    str(out_path),
                    "--scope",
                    "desktop",
                    "--inventory",
                    str(INVENTORY_PATH),
                    "--timestamp",
                    "2026-12-23T12:00:00Z",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("CycloneDX 1.5 SBOM", proc.stdout)
            self.assertIn("components_sha256=", proc.stdout)
            self.assertTrue(out_path.is_file())

            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["bomFormat"], "CycloneDX")
            self.assertEqual(parsed["specVersion"], "1.5")
            self.assertEqual(parsed["metadata"]["component"]["version"], "0.4.0")
            self.assertGreater(len(parsed["components"]), 0)

            # Verify valid pkg:cargo/ purl format in round-tripped JSON.
            cargo_components = [c for c in parsed["components"] if c["purl"].startswith("pkg:cargo/")]
            self.assertGreater(len(cargo_components), 0)
            for comp in cargo_components[:25]:
                self.assertRegex(comp["purl"], r"^pkg:cargo/[^@]+@[^@]+$")


if __name__ == "__main__":
    unittest.main()
