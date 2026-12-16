from pathlib import Path
import sys
import unittest


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import check_recovery_workers as gate


class RecoveryWorkerGateTests(unittest.TestCase):
    def test_selected_packages_are_real_single_worker_packages(self):
        root = SCRIPT_DIR.parents[2]
        identifiers = set()
        programs = set()
        for directory in gate.RECOVERY_PACKAGES:
            package = root / "techniques" / directory
            self.assertTrue((package / "Cargo.toml").is_file(), directory)
            self.assertTrue((package / "Cargo.lock").is_file(), directory)
            identifier, program = gate.load_worker(package)
            self.assertNotIn(identifier.casefold(), identifiers)
            self.assertNotIn(program.casefold(), programs)
            identifiers.add(identifier.casefold())
            programs.add(program.casefold())
        self.assertIn("org.martyrdom.chat.electron-secrets", identifiers)
        self.assertIn("org.martyrdom.windows.efs-recovery", identifiers)
        self.assertIn("org.martyrdom.ios.backup-recovery", identifiers)

    def test_external_backend_workers_are_not_claimed_portable(self):
        selected = set(gate.RECOVERY_PACKAGES)
        self.assertNotIn("volatility", selected)
        self.assertNotIn("windows-mft", selected)
        self.assertFalse(any("bitlocker" in name for name in selected))


if __name__ == "__main__":
    unittest.main()
