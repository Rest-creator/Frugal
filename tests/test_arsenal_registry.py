"""Unit tests for Phase 2: Active Probing Arsenal Registry."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from arsenal import registry  # noqa: E402


class TestArsenalRegistry(unittest.TestCase):
    def test_live_seeding_preserves_defaults_and_detects_upgrades(self):
        with tempfile.TemporaryDirectory() as tmp:
            live_dir = Path(tmp) / "live"

            items = registry.list_arsenal(default_dir=config.ARSENAL_DEFAULT_DIR, live_dir=live_dir)
            ids = {i["id"] for i in items}
            self.assertIn("web-baseline-headers", ids)
            self.assertIn("web-auth-surface-low-and-slow", ids)
            self.assertIn("repo-secret-and-sast-sweep", ids)
            self.assertIn("http_endpoint_enum", ids)
            self.assertIn("web-recon-to-header-audit", ids)
            self.assertTrue(all(i["source"] == "default" for i in items))

            # Simulate a promoted upgrade in live/profiles/ — re-seeding must NOT overwrite it (ADR-008)
            live_prof = live_dir / "profiles" / "web-baseline-headers.json"
            upgraded = json.loads(live_prof.read_text())
            upgraded["version"] = "1.1.0"
            live_prof.write_text(json.dumps(upgraded, indent=2) + "\n")

            registry.ensure_live_arsenal(default_dir=config.ARSENAL_DEFAULT_DIR, live_dir=live_dir)
            refetched = registry.get_arsenal_item(
                "web-baseline-headers", default_dir=config.ARSENAL_DEFAULT_DIR, live_dir=live_dir
            )
            self.assertIsNotNone(refetched)
            self.assertEqual(refetched["version"], "1.1.0")
            self.assertEqual(refetched["source"], "upgraded")

            # Pristine default file must remain untouched at 1.0.0
            default_data = json.loads((config.ARSENAL_DEFAULT_DIR / "profiles" / "web-baseline-headers.json").read_text())
            self.assertEqual(default_data["version"], "1.0.0")

    def test_filter_by_kind_and_chain_schema_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            live_dir = Path(tmp) / "live"
            chains = registry.list_arsenal(kind="chain", default_dir=config.ARSENAL_DEFAULT_DIR, live_dir=live_dir)
            chain_ids = [c["id"] for c in chains]
            self.assertEqual(chain_ids, ["web-katana-to-nuclei", "web-recon-to-header-audit"])
            for chain in chains:
                self.assertEqual(registry.validate_chain_schema(chain["data"]), [])

            # Invalid chain schema should return errors
            errs = registry.validate_chain_schema({"id": "bad", "kind": "profile", "steps": []})
            self.assertGreaterEqual(len(errs), 2)


if __name__ == "__main__":
    unittest.main()
