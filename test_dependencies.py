import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import dependencies


class FakePackages:
    """Package inspection is fake; only read-only Debian version comparisons run."""
    def __init__(self, versions):
        self.versions = dict(versions)
        self.available = {name: [version] for name, version in versions.items()}
        self.candidates = dict(versions)
        self.status = {}
        self.architecture = 'amd64'
        self.owner = 'sing-box: /usr/bin/sing-box\n'
        self.runtime = 'sing-box version 1.14.4\nEnvironment: test\n'
        self.calls = []
        self.failures = {}

    def __call__(self, arguments, **kwargs):
        self.calls.append(arguments)
        key = tuple(arguments)
        if key in self.failures:
            return subprocess.CompletedProcess(arguments, self.failures[key], '', 'simulated error')
        if arguments[:2] == ['apt-cache', 'madison']:
            name = arguments[2]
            output = ''.join(f'{name:>10} | {version} | file:/repo ./ Packages\n'
                             for version in self.available.get(name, []))
            return subprocess.CompletedProcess(arguments, 0, output)
        if arguments[:2] == ['apt-cache', 'policy']:
            name = arguments[2]
            output = f"{name}:\n  Candidate: {self.candidates.get(name, '(none)')}\n"
            return subprocess.CompletedProcess(arguments, 0, output)
        if arguments == ['dpkg', '--print-architecture']:
            return subprocess.CompletedProcess(arguments, 0, self.architecture + '\n')
        if arguments[:2] == ['dpkg-query', '--show']:
            name = arguments[-1]
            if name not in self.versions:
                return subprocess.CompletedProcess(arguments, 1, '', 'no packages found')
            output = f'{self.status.get(name, "installed")}\t{self.versions[name]}\n'
            return subprocess.CompletedProcess(arguments, 0, output)
        if arguments == ['dpkg-query', '--search', '/usr/bin/sing-box']:
            return subprocess.CompletedProcess(arguments, 0, self.owner)
        if arguments[:2] == ['dpkg', '--compare-versions']:
            return subprocess.run(arguments, **kwargs)
        if arguments[0].endswith('/usr/bin/sing-box') and arguments[1:] == ['version']:
            return subprocess.CompletedProcess(arguments, 0, self.runtime)
        raise AssertionError(f'Unexpected command, possibly a mutation: {arguments}')


class DependencyLockTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.project = self.base / 'project'
        self.project.mkdir()
        self.system = self.base / 'system'
        (self.system / 'etc').mkdir(parents=True)
        (self.system / 'etc/os-release').write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        self.metadata = {
            'schema': 1,
            'os': {'id': 'ubuntu', 'version_id': '24.04'}, 'architectures': ['amd64'],
            'packages': {
                'common': {name: '1.0-1' for name in ('curl', 'ca-certificates', 'openssl', 'python3',
                            'dnsutils', 'iproute2', 'unbound', 'dns-root-data', 'qrencode')},
                'host': {'ufw': '1.0-1', 'fail2ban': '1.0-1'},
                'engine': {'sing-box': '1.14.4'},
            },
            'engine_version': '1.14.4', 'provenance': {'run': 'verified-test-fixture'},
        }
        self.save_metadata()
        versions = {name: version for group in self.metadata['packages'].values() for name, version in group.items()}
        self.packages = FakePackages(versions)
        self.binary = self.system / 'usr/bin/sing-box'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text('packaged test binary; never executed')
        self.binary.chmod(0o755)
        self.chosen_binary = str(self.binary)

    def save_metadata(self):
        (self.project / 'dependencies.lock.json').write_text(json.dumps(self.metadata))

    def manager(self):
        return dependencies.DependencyLock(self.project, self.system, self.packages, lambda name: self.chosen_binary)

    def test_installed_exact_specs_and_engine_lookup_use_locked_versions(self):
        manager = self.manager()
        self.assertEqual(manager.specs(), [f'{name}={version}' for name, version in {
            **self.metadata['packages']['common'], **self.metadata['packages']['host']}.items()])
        self.assertNotIn('sing-box=1.14.4', manager.specs())
        self.assertNotIn('ufw=1.0-1', manager.specs(container=True))
        self.assertEqual(manager.package('sing-box'), 'sing-box=1.14.4')
        self.assertEqual(manager.package('iproute2'), 'iproute2=1.0-1')
        calls_before_lookup = list(self.packages.calls)
        with self.assertRaisesRegex(ValueError, 'not pinned'):
            manager.package('unlisted-package')
        self.assertEqual(self.packages.calls, calls_before_lookup)

    def test_prerequisite_package_lookup_preserves_newer_iproute2(self):
        manager = self.manager()
        # The installer requests this package separately when ss is unavailable.
        for installed, target in (('1.1-1', '1.1-1'), ('1.0-1', '1.0-1'),
                                  ('0.9-1', '1.0-1'), (None, '1.0-1')):
            if installed is None:
                self.packages.versions.pop('iproute2', None)
            else:
                self.packages.versions['iproute2'] = installed
            with self.subTest(installed=installed):
                self.assertEqual(manager.package('iproute2'), f'iproute2={target}')

    def test_engine_package_lookup_remains_the_lock_target_without_inspection(self):
        manager = self.manager()
        self.packages.versions['sing-box'] = '1.15.0'
        with patch.object(manager, 'which', side_effect=AssertionError('Engine PATH must not be inspected')):
            self.assertEqual(manager.package('sing-box'), 'sing-box=1.14.4')
            self.packages.versions.pop('sing-box')
            self.assertEqual(manager.package('sing-box'), 'sing-box=1.14.4')
        self.assertFalse(self.packages.calls)

    def test_malformed_metadata_and_nonexact_pins_are_rejected(self):
        original = copy.deepcopy(self.metadata)
        changes = [
            lambda data: data.update(schema=True),
            lambda data: data.update(schema=2),
            lambda data: data.update(os={'id': 'ubuntu'}),
            lambda data: data.update(architectures=[]),
            lambda data: data.update(architectures=['amd64', 'amd64']),
            lambda data: data.update(provenance={}),
            lambda data: data.update(engine_version='latest'),
            lambda data: data['packages']['common'].update(curl='latest'),
            lambda data: data['packages']['common'].update(curl='1.*'),
            lambda data: data['packages']['common'].update(curl='1.0\n--allow-downgrades'),
            lambda data: data['packages']['host'].update(curl='1.0-1'),
            lambda data: data['packages'].update(engine={'other-engine': '1.0'}),
        ]
        for change in changes:
            with self.subTest(change=changes.index(change)):
                self.metadata = copy.deepcopy(original)
                change(self.metadata)
                self.save_metadata()
                with self.assertRaises(ValueError):
                    self.manager()
        self.assertFalse(self.packages.calls)

    def test_missing_lock_cannot_use_defaults(self):
        (self.project / 'dependencies.lock.json').unlink()
        with self.assertRaises(FileNotFoundError):
            self.manager()

    def test_unsupported_platform_or_architecture_refuses_before_package_inspection(self):
        manager = self.manager()
        (self.system / 'etc/os-release').write_text('ID=ubuntu\nVERSION_ID=22.04\n')
        with self.assertRaisesRegex(ValueError, 'operating system'):
            manager.preflight()
        self.assertFalse(self.packages.calls)
        (self.system / 'etc/os-release').write_text('ID=ubuntu\nVERSION_ID=24.04\n')
        self.packages.architecture = 'arm64'
        with self.assertRaisesRegex(ValueError, 'architecture'):
            manager.preflight()
        self.assertEqual(self.packages.calls, [['dpkg', '--print-architecture']])

    def test_newer_ubuntu_warns_and_continues_dependency_checks(self):
        manager = self.manager()
        with contextlib.redirect_stderr(io.StringIO()) as warning:
            manager.preflight()
        self.assertEqual(warning.getvalue(), '')
        for release in ('24.10', '26.04'):
            (self.system / 'etc/os-release').write_text(f'ID=ubuntu\nVERSION_ID="{release}"\n')
            for action in (manager.preflight, manager.verify):
                with (self.subTest(release=release, action=action.__name__),
                      contextlib.redirect_stderr(io.StringIO()) as warning):
                    action()
                    self.assertIn(f'[WARN] Ubuntu {release} is newer than the tested Ubuntu 24.04',
                                  warning.getvalue())
        self.packages.versions['curl'] = '1.1-1'
        for action in (manager.preflight, manager.verify):
            with self.subTest(action=action.__name__), contextlib.redirect_stderr(io.StringIO()) as warning:
                action()
                self.assertIn('[WARN] Ubuntu 26.04', warning.getvalue())
                self.assertIn('curl', warning.getvalue())
                self.assertIn('1.1-1', warning.getvalue())
                self.assertIn('1.0-1', warning.getvalue())

    def test_unrecognized_os_does_not_qualify_for_newer_ubuntu_warning(self):
        for fields in ('ID=debian\nVERSION_ID=26.04', 'ID=ubuntu\nVERSION_ID=rolling', 'ID=ubuntu'):
            (self.system / 'etc/os-release').write_text(fields)
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, 'operating system'):
                self.manager().preflight()
        self.assertFalse(self.packages.calls)

    def test_missing_dependencies_are_allowed_only_in_preflight(self):
        self.packages.versions.clear()
        self.binary.unlink()
        self.chosen_binary = None
        manager = self.manager()
        manager.preflight()
        with self.assertRaisesRegex(ValueError, 'not installed'):
            manager.verify()

    def test_missing_and_older_system_dependencies_keep_the_tested_apt_target(self):
        self.packages.versions['curl'] = '0.9-1'
        del self.packages.versions['qrencode']
        manager = self.manager()
        with contextlib.redirect_stderr(io.StringIO()) as warning:
            manager.preflight()
            specs = manager.specs()
        self.assertEqual(warning.getvalue(), '')
        self.assertIn('curl=1.0-1', specs)
        self.assertIn('qrencode=1.0-1', specs)
        with self.assertRaisesRegex(ValueError, 'curl=1.0-1'):
            manager.verify()

    def test_prefer_available_baseline_even_if_policy_candidate_is_newer(self):
        name = 'ca-certificates'
        del self.packages.versions[name]
        self.packages.available[name] = ['2.0', '1.0-1']
        self.packages.candidates[name] = '2.0'
        self.assertEqual(self.manager().package(name), f'{name}=1.0-1')

    def test_withdrawn_baseline_uses_exact_newer_apt_candidate(self):
        name = 'ca-certificates'
        self.packages.available[name] = ['2:1.0', '1:1.0']
        self.packages.candidates[name] = '1:1.0'
        for installed in ('0.9', None):
            if installed is None:
                del self.packages.versions[name]
            else:
                self.packages.versions[name] = installed
            with self.subTest(installed=installed), contextlib.redirect_stderr(io.StringIO()) as warnings:
                self.assertIn(f'{name}=1:1.0', self.manager().specs(container=True))
                self.assertIn(f'{name}=1:1.0', warnings.getvalue())
                self.assertIn(f'{name}=1.0-1', warnings.getvalue())

    def test_withdrawn_baseline_requires_newer_downloadable_candidate(self):
        name = 'iproute2'
        del self.packages.versions[name]
        self.packages.available[name] = ['0.9', '2.0']
        for candidate in ['(none)', '0.9', '3.0']:
            self.packages.candidates[name] = candidate
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, 'no newer installable'):
                self.manager().package(name)

    def test_newer_ca_certificates_warns_is_preserved_in_apt_and_passes_verification(self):
        tested = '20260816ubuntu0.24.04.2'
        actual = '20261130ubuntu0.24.04.1'
        self.metadata['packages']['common']['ca-certificates'] = tested
        self.save_metadata()
        self.packages.versions['ca-certificates'] = actual
        manager = self.manager()
        for action in (manager.preflight, manager.verify):
            with self.subTest(action=action.__name__), contextlib.redirect_stderr(io.StringIO()) as warning:
                action()
                self.assertIn('[WARN]', warning.getvalue())
                self.assertIn('ca-certificates', warning.getvalue())
                self.assertIn(tested, warning.getvalue())
                self.assertIn(actual, warning.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            specs = manager.specs()
        self.assertIn(f'ca-certificates={actual}', specs)
        self.assertNotIn(f'ca-certificates={tested}', specs)
        self.assertIn('curl=1.0-1', specs)

    def test_newer_system_versions_use_debian_epoch_and_prerelease_ordering(self):
        # Both cases would be reversed by comparing version strings alphabetically.
        for tested, actual in (('9.0-1', '1:1.0-1'), ('1.0~rc1-1', '1.0-1')):
            self.metadata['packages']['common']['curl'] = tested
            self.save_metadata()
            self.packages.versions['curl'] = actual
            manager = self.manager()
            with self.subTest(tested=tested, actual=actual), contextlib.redirect_stderr(io.StringIO()) as warning:
                manager.preflight()
                manager.verify()
                self.assertIn(f'curl={actual}', manager.specs())
                self.assertIn('[WARN]', warning.getvalue())
                self.assertIn(tested, warning.getvalue())
                self.assertIn(actual, warning.getvalue())

    def test_older_debian_prerelease_is_not_misclassified_as_newer(self):
        self.metadata['packages']['common']['curl'] = '1.0-1'
        self.save_metadata()
        self.packages.versions['curl'] = '1.0~rc1-1'
        manager = self.manager()
        with contextlib.redirect_stderr(io.StringIO()) as warning:
            manager.preflight()
            self.assertIn('curl=1.0-1', manager.specs())
        self.assertEqual(warning.getvalue(), '')
        with self.assertRaisesRegex(ValueError, 'curl=1.0-1'):
            manager.verify()

    def test_container_does_not_require_or_inspect_host_only_packages(self):
        self.packages.versions['ufw'] = '1.1-1'
        del self.packages.versions['fail2ban']
        manager = self.manager()
        with contextlib.redirect_stderr(io.StringIO()) as warning:
            manager.preflight(container=True)
            manager.verify(container=True)
            specs = manager.specs(container=True)
        self.assertEqual(warning.getvalue(), '')
        self.assertFalse(any(spec.startswith(('ufw=', 'fail2ban=')) for spec in specs))
        queried = [command[-1] for command in self.packages.calls if command[:2] == ['dpkg-query', '--show']]
        self.assertNotIn('ufw', queried)
        self.assertNotIn('fail2ban', queried)
        with contextlib.redirect_stderr(io.StringIO()) as warning:
            manager.preflight()
            self.assertIn('ufw', warning.getvalue())
            self.assertIn('1.1-1', warning.getvalue())
            self.assertIn('ufw=1.1-1', manager.specs())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, 'fail2ban=.*missing'):
            manager.verify()

    def test_newer_host_dependency_warns_and_passes_final_verification(self):
        self.packages.versions['fail2ban'] = '1.1-1'
        manager = self.manager()
        for action in (manager.preflight, manager.verify):
            with self.subTest(action=action.__name__), contextlib.redirect_stderr(io.StringIO()) as warning:
                action()
                self.assertIn('[WARN]', warning.getvalue())
                self.assertIn('fail2ban', warning.getvalue())
                self.assertIn('1.1-1', warning.getvalue())
                self.assertIn('1.0-1', warning.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIn('fail2ban=1.1-1', manager.specs())

    def test_engine_never_automatically_changes_even_from_an_older_version(self):
        for version in ('1.13.0', '1.15.0'):
            with self.subTest(version=version):
                self.packages.versions['sing-box'] = version
                for action in (self.manager().preflight, self.manager().verify):
                    self.packages.calls.clear()
                    with self.assertRaisesRegex(ValueError, 'no automatic engine upgrade or downgrade'):
                        action()
                    self.assertFalse(any(command[0] == str(self.binary) for command in self.packages.calls))

    def test_manual_engine_is_rejected_before_executing_it(self):
        del self.packages.versions['sing-box']
        with self.assertRaisesRegex(ValueError, 'manual'):
            self.manager().preflight()
        self.assertFalse(any(command[0] == str(self.binary) for command in self.packages.calls))

    def test_path_shadow_is_rejected_even_with_the_exact_package_version(self):
        shadow = self.system / 'usr/local/bin/sing-box'
        shadow.parent.mkdir(parents=True)
        shadow.write_text('must not execute')
        self.chosen_binary = str(shadow)
        with self.assertRaisesRegex(ValueError, 'shadowed'):
            self.manager().preflight()
        self.assertFalse(any(command[0].endswith('/sing-box') for command in self.packages.calls))

    def test_symlink_replacement_of_packaged_binary_is_rejected(self):
        target = self.base / 'manual-engine'
        target.write_text('must not execute')
        self.binary.unlink()
        self.binary.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'shadowed'):
            self.manager().preflight()

    def test_unowned_engine_or_changed_runtime_version_is_rejected(self):
        self.packages.owner = 'unrelated-package: /usr/bin/sing-box\n'
        with self.assertRaisesRegex(ValueError, 'belongs'):
            self.manager().preflight()
        self.packages.owner = 'sing-box:amd64: /usr/bin/sing-box\n'
        self.packages.runtime = 'sing-box version 1.15.0\n'
        with self.assertRaisesRegex(ValueError, 'does not report'):
            self.manager().preflight()

    def test_incomplete_package_status_and_query_errors_fail_closed(self):
        self.packages.versions['curl'] = '1.1-1'
        self.packages.status['curl'] = 'half-installed'
        manager = self.manager()
        for action in (manager.preflight, manager.specs, manager.verify):
            with self.subTest(action=action.__name__), self.assertRaisesRegex(ValueError, 'not fully installed'):
                action()
        self.packages.status.clear()
        key = ('dpkg-query', '--show', '--showformat=${db:Status-Status}\t${Version}\n', 'curl')
        self.packages.failures[key] = 2
        for action in (manager.preflight, manager.specs, manager.verify):
            with self.subTest(action=action.__name__), self.assertRaisesRegex(ValueError, 'Cannot inspect'):
                action()

    def test_failed_version_comparison_cannot_accept_a_newer_package(self):
        self.packages.versions['curl'] = '1.1-1'
        for operator in ('lt', 'gt'):
            self.packages.failures[('dpkg', '--compare-versions', '1.1-1', operator, '1.0-1')] = 2
        manager = self.manager()
        for action in (manager.preflight, manager.specs, manager.verify):
            with self.subTest(action=action.__name__), self.assertRaisesRegex(ValueError, 'Cannot compare'):
                action()

    def test_verify_requires_all_dependencies_to_be_installed(self):
        manager = self.manager()
        manager.verify()
        del self.packages.versions['qrencode']
        with self.assertRaisesRegex(ValueError, 'qrencode=1.0-1.*missing'):
            manager.verify()

    def test_cli_outputs_only_requested_values_and_readonly_checks_are_silent(self):
        manager = self.manager()
        cases = [('package', ['sing-box'], 'sing-box=1.14.4\n'), ('preflight', [], ''), ('verify', [], '')]
        for action, extra, expected in cases:
            with self.subTest(action=action), patch.object(dependencies, 'DependencyLock', return_value=manager), \
                    patch.object(sys, 'argv', ['dependencies.py', action, *extra]), \
                    contextlib.redirect_stdout(io.StringIO()) as output, \
                    contextlib.redirect_stderr(io.StringIO()) as warning:
                dependencies.main()
                self.assertEqual(output.getvalue(), expected)
                self.assertEqual(warning.getvalue(), '')

    def test_cli_newer_package_warning_does_not_pollute_the_apt_specs(self):
        self.packages.versions['curl'] = '1.1-1'
        manager = self.manager()
        for action in ('preflight', 'specs', 'verify'):
            with (self.subTest(action=action),
                  patch.object(dependencies, 'DependencyLock', return_value=manager),
                  patch.object(sys, 'argv', ['dependencies.py', action]),
                  contextlib.redirect_stdout(io.StringIO()) as output,
                  contextlib.redirect_stderr(io.StringIO()) as warning):
                dependencies.main()
                if action == 'specs':
                    expected = {**self.metadata['packages']['common'], **self.metadata['packages']['host']}
                    expected['curl'] = '1.1-1'
                    self.assertEqual(output.getvalue().splitlines(),
                                     [f'{name}={version}' for name, version in expected.items()])
                else:
                    self.assertEqual(output.getvalue(), '')
                    self.assertIn('[WARN]', warning.getvalue())


if __name__ == '__main__':
    unittest.main()
