import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'dependency_inventory', Path(__file__).parent / 'tests/dependency_inventory.py')
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


class DependencyInventoryTests(unittest.TestCase):
    def test_actual_installed_versions_keep_debian_epoch_and_multiarch_names(self):
        packages = inventory.parse_packages(
            'dnsutils\t1:9.18.39-0ubuntu0.24.04.9\tall\tinstalled\n'
            'libexample:amd64\t2.1-3\tamd64\tinstalled\n'
            'old-package\t1.0\tamd64\tconfig-files\n')
        self.assertEqual(packages, [
            {'name': 'dnsutils', 'version': '1:9.18.39-0ubuntu0.24.04.9', 'architecture': 'all'},
            {'name': 'libexample:amd64', 'version': '2.1-3', 'architecture': 'amd64'},
        ])

    def test_exact_inventory_has_no_newer_system_packages(self):
        lock = {'packages': {'common': {'python3': '3.12.3-0ubuntu2.1'},
                             'host': {'ufw': '0.36.2-6'}, 'engine': {'sing-box': '1.14.4'}}}
        packages = inventory.parse_packages(
            'python3\t3.12.3-0ubuntu2.1\tamd64\tinstalled\n'
            'ufw\t0.36.2-6\tall\tinstalled\n'
            'sing-box\t1.14.4\tamd64\tinstalled\n')
        direct = inventory.direct_inventory(lock, packages)
        self.assertEqual(direct['sing-box'],
                         {'version': '1.14.4', 'architecture': 'amd64'})
        self.assertEqual(inventory.newer_system_packages(lock, direct), {})
        for changed in (packages[:-1], [dict(item, version='9.9') for item in packages]):
            with self.subTest(packages=changed), self.assertRaisesRegex(ValueError, 'disagrees with lock'):
                inventory.direct_inventory(lock, changed)

    def test_inventory_records_newer_packages_and_their_tested_baselines(self):
        lock = {'packages': {'common': {'ca-certificates': '20260816ubuntu0.24.04.2'},
                             'host': {'ufw': '0.36.2-6'}, 'engine': {'sing-box': '1.14.4'}}}
        packages = inventory.parse_packages(
            'ca-certificates\t20261130ubuntu0.24.04.1\tall\tinstalled\n'
            'ufw\t0.36.2-7\tall\tinstalled\n'
            'sing-box\t1.14.4\tamd64\tinstalled\n')
        direct = inventory.direct_inventory(lock, packages)
        self.assertEqual(direct['ca-certificates']['version'], '20261130ubuntu0.24.04.1')
        self.assertEqual(inventory.newer_system_packages(lock, direct), {
            'ca-certificates': {'tested_version': '20260816ubuntu0.24.04.2',
                                'installed_version': '20261130ubuntu0.24.04.1'},
            'ufw': {'tested_version': '0.36.2-6', 'installed_version': '0.36.2-7'},
        })

    def test_inventory_uses_debian_version_order_and_rejects_older_packages(self):
        for expected, actual, accepted in (
            ('1:2.0-1', '2:1.0-1', True),
            ('2.0~rc1-1', '2.0-1', True),
            ('2.0-1', '2.0~rc1-1', False),
            ('2:1.0-1', '1:9.9-1', False),
        ):
            lock = {'packages': {'common': {'example': expected}, 'host': {}, 'engine': {}}}
            packages = [{'name': 'example', 'version': actual, 'architecture': 'all'}]
            with self.subTest(expected=expected, actual=actual):
                if accepted:
                    self.assertEqual(inventory.direct_inventory(lock, packages)['example']['version'], actual)
                else:
                    with self.assertRaisesRegex(ValueError, 'disagrees with lock'):
                        inventory.direct_inventory(lock, packages)

    def test_inventory_rejects_missing_system_packages_and_any_engine_mismatch(self):
        lock = {'packages': {'common': {'example': '1.0'}, 'host': {}, 'engine': {'sing-box': '1.14.4'}}}
        for package_versions in ({'sing-box': '1.14.4'},
                                 {'example': '1.0', 'sing-box': '1.14.3'},
                                 {'example': '1.0', 'sing-box': '1.14.5'}):
            packages = [{'name': name, 'version': version, 'architecture': 'amd64'}
                        for name, version in package_versions.items()]
            with self.subTest(versions=package_versions), self.assertRaisesRegex(ValueError, 'disagrees with lock'):
                inventory.direct_inventory(lock, packages)

    def test_inventory_comparison_error_is_not_accepted_as_a_newer_version(self):
        lock = {'packages': {'common': {'example': '1.0'}, 'host': {}, 'engine': {}}}
        packages = [{'name': 'example', 'version': '2.0', 'architecture': 'all'}]
        with patch.object(inventory.subprocess, 'run', return_value=subprocess.CompletedProcess([], 2)), \
                self.assertRaisesRegex(ValueError, 'Cannot compare inventory versions'):
            inventory.direct_inventory(lock, packages)

    def test_os_release_quoted_fields_are_recorded_without_shell_evaluation(self):
        self.assertEqual(inventory.parse_os_release(
            '# comment\nID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'
            'VARIANT="$(must-not-run)"\n'),
            {'ID': 'ubuntu', 'VERSION_ID': '24.04', 'PRETTY_NAME': 'Ubuntu 24.04 LTS',
             'VARIANT': '$(must-not-run)'})


if __name__ == '__main__':
    unittest.main()
