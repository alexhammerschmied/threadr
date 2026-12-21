#!/usr/bin/env python3
"""Run from the checkout root with Python 3.11+. Use --self-test for offline tests.

The secret scan is a heuristic for recognizable formats, not proof that the
checkout contains no secrets.
"""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock


MANIFEST_PATH = Path('Cargo.toml')
LOCK_PATH = Path('Cargo.lock')
LICENSE_PATH = Path('LICENSE')
CONTRACT_PATHS = {MANIFEST_PATH, LOCK_PATH, LICENSE_PATH}

# SHA-256 of the baseline LICENSE after collapsing whitespace and encoding as UTF-8.
BASELINE_LICENSE_SHA256 = '0ffddef9e48f8a09aed5caf2d44f7ba1c1be2d9b8e0a6f693b1635b2d5566645'

# Share ASCII token boundaries across content scanning, path scanning, and redaction.
SECRET_PATTERNS = tuple(
    (label, re.compile(pattern, re.ASCII))
    for label, pattern in (
        ('private-key header', r'-{4,5}BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-{4,5}'),
        ('GitHub token', r'\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b'),
        ('AWS access-key ID', r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
        ('GitLab token', r'\bglpat-[A-Za-z0-9_-]{20,}'),
        ('Slack token', r'\b(?:xox[aboprs]|xapp)-[A-Za-z0-9-]{15,}'),
        ('Stripe live secret or restricted key', r'\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b'),
        ('Google API key', r'\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])'),
        ('npm token', r'\bnpm_[A-Za-z0-9]{36,}\b'),
        ('PyPI token', r'\bpypi-[A-Za-z0-9_-]{30,}'),
    )
)


class PolicyError(Exception):
    pass


def display_path(path):
    text = path.as_posix()
    spans = sorted(
        match.span()
        for _, pattern in SECRET_PATTERNS
        for match in pattern.finditer(text)
    )
    safe = []
    end = 0
    for start, stop in spans:
        if start >= end:
            safe.extend((text[end:start], '[redacted]'))
        end = max(end, stop)
    safe.append(text[end:])
    return ascii(''.join(safe))


def git(root, *args, env=None):
    try:
        return subprocess.run(
            ['git', '-C', str(root), *args], check=True, capture_output=True, env=env,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        raise PolicyError(f'Git {args[0]} failed') from None


def tracked_paths(root):
    if git(root, 'rev-parse', '--show-prefix') != b'\n':
        raise PolicyError('run the policy check from the checkout root')
    result = set()
    # The index selects paths, not contents. Ignore rules do not exclude tracked paths.
    for entry in git(root, 'ls-files', '--cached', '-z').split(b'\0'):
        if entry:
            path = Path(os.fsdecode(entry))
            if path.is_absolute() or '..' in path.parts:
                raise PolicyError('invalid tracked path')
            result.add(path)
    return result


def read_candidate(root, relative):
    path = root / relative
    try:
        if path.resolve(strict=True) != path or not path.is_file():
            raise PolicyError(f'expected a regular checkout file at {display_path(relative)}')
        return path.read_bytes()
    except (OSError, RuntimeError):
        raise PolicyError(f'cannot read checkout file {display_path(relative)}') from None


def decode_source(data):
    if data.startswith((b'\xff\xfe\0\0', b'\0\0\xfe\xff')):
        return data.decode('utf-32', errors='replace')
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16', errors='replace')
    return data.decode('utf-8-sig', errors='replace')


def scan(relative, data):
    # A BOM selects the Unicode view but does not rule out raw ASCII elsewhere.
    for text in (decode_source(data), data.decode('ascii', errors='replace')):
        for label, pattern in SECRET_PATTERNS:
            match = pattern.search(text)
            if match:
                number = text.count('\n', 0, match.start()) + 1
                raise PolicyError(f'{display_path(relative)}:{number}: possible {label}')


def parse_toml(data, relative):
    try:
        return tomllib.loads(data.decode('utf-8'))
    except (UnicodeError, tomllib.TOMLDecodeError):
        raise PolicyError(f'invalid TOML in {display_path(relative)}') from None


def check_cargo(manifest, lock):
    package = manifest.get('package')
    if not isinstance(package, dict) or package.get('license') != 'Apache-2.0':
        raise PolicyError('Cargo package must declare license = "Apache-2.0"')
    if 'license-file' in package:
        reference = package['license-file']
        if not isinstance(reference, str) or Path(reference) != LICENSE_PATH:
            raise PolicyError('Cargo package license-file must refer to the checkout LICENSE')

    if 'workspace' in package or any(
        manifest.get(key, {}) != {} for key in (
            'dependencies', 'dev-dependencies', 'build-dependencies',
            'dev_dependencies', 'build_dependencies', 'target', 'workspace', 'patch', 'replace',
        )
    ):
        raise PolicyError('dependency, target, workspace, or registry changes require policy review')

    identity = {key: package.get(key) for key in ('name', 'version')}
    version = lock.get('version')
    if (not all(isinstance(value, str) and value for value in identity.values())
            or set(lock) != {'version', 'package'}
            or type(version) is not int or version not in (3, 4)
            or lock['package'] != [identity]):
        raise PolicyError('Cargo.lock must contain only the matching local package, with no extra fields')


def check_license(data):
    normalized = ' '.join(decode_source(data).split()).encode('utf-8')
    if hashlib.sha256(normalized).hexdigest() != BASELINE_LICENSE_SHA256:
        raise PolicyError('LICENSE does not match the normalized Apache-2.0 baseline')


def check_tree(root):
    paths = tracked_paths(root)
    contract = {}
    for path in sorted(paths):
        path_text = path.as_posix()
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(path_text):
                raise PolicyError(f'tracked path: possible {label}')
        data = read_candidate(root, path)
        scan(path, data)
        if path in CONTRACT_PATHS:
            contract[path] = data

    if set(contract) != CONTRACT_PATHS:
        raise PolicyError('expected tracked root Cargo.toml, Cargo.lock, and LICENSE')
    if any(path.parent.name == '.cargo' and path.name in ('config', 'config.toml') for path in paths):
        raise PolicyError('tracked Cargo configuration requires policy review')

    check_cargo(parse_toml(contract[MANIFEST_PATH], MANIFEST_PATH),
                parse_toml(contract[LOCK_PATH], LOCK_PATH))
    check_license(contract[LICENSE_PATH])


class PolicyTests(unittest.TestCase):
    MANIFEST = b'[package]\nname="example"\nversion="0.1.0"\nlicense="Apache-2.0"\n[dependencies]\n'
    LOCK = b'version=4\n[[package]]\nname="example"\nversion="0.1.0"\n'

    def test_dependency_free_lock(self):
        manifest = parse_toml(self.MANIFEST, MANIFEST_PATH)
        lock = parse_toml(self.LOCK, LOCK_PATH)
        check_cargo(manifest, lock)
        for extra in (b'dependencies=[]\n', b'dependencies=["other"]\n',
                      b'source="registry+example"\n', b'checksum="example"\n',
                      b'[[package]]\nname="other"\nversion="1.0.0"\n', b'[metadata]\n'):
            with self.subTest(extra=extra), self.assertRaises(PolicyError):
                check_cargo(manifest, parse_toml(self.LOCK + extra, LOCK_PATH))
        with self.assertRaises(PolicyError):
            parse_toml(b'[[package]', LOCK_PATH)
        for section in ('dependencies', 'dev-dependencies', 'build-dependencies', 'patch', 'replace'):
            with self.subTest(section=section), self.assertRaises(PolicyError):
                check_cargo({**manifest, section: {'other': '1'}}, lock)

    def test_license_mismatch(self):
        for text in (b'MIT License', b'Apache License\nVersion 2.0, January 2004\n'):
            with self.assertRaises(PolicyError):
                check_license(text)
        package = {'name': 'example', 'version': '0.1.0'}
        lock = {'version': 4, 'package': [package]}
        check_cargo({'package': {**package, 'license': 'Apache-2.0', 'license-file': './LICENSE'}}, lock)
        for declaration in ({'license': 'MIT'}, {'license': 'Apache-2.0', 'license-file': 'OTHER'}):
            with self.subTest(declaration=declaration), self.assertRaises(PolicyError):
                check_cargo({'package': {**package, **declaration}}, lock)

    def test_secret_diagnostics(self):
        # Construct synthetic examples at runtime so this source does not match itself.
        samples = ('-----' + 'BEGIN OPENSSH ' + 'PRIVATE KEY' + '-----', 'gh' + 'p_' + 'Z' * 36)
        for sample in samples:
            with self.assertRaisesRegex(PolicyError, r':2: possible') as caught:
                scan(Path('source.txt'), ('first line\n' + sample).encode())
            self.assertFalse(sample in str(caught.exception))

    def test_bom_secret_diagnostics(self):
        sample = 'gh' + 'p_' + 'Z' * 36
        relative = Path('fixtures') / ('\xe9' + sample + '.txt')
        text = 'first line\n' + sample
        cases = (
            ('UTF-16 BOM plus raw ASCII', b'\xff\xfe' + text.encode('ascii')),
            ('UTF-32 BOM plus raw ASCII', b'\0\0\xfe\xff' + text.encode('ascii')),
            ('valid UTF-16', text.encode('utf-16')),
            ('valid UTF-32', text.encode('utf-32')),
        )
        for description, data in cases:
            with self.subTest(description=description):
                with self.assertRaises(PolicyError) as caught:
                    scan(relative, data)
                self.assertEqual(str(caught.exception),
                                 "'fixtures/\\xe9[redacted].txt':2: possible GitHub token")

    def test_ascii_token_boundaries_in_decoded_text(self):
        sample = 'gh' + 'p_' + 'Z' * 36
        relative = Path('source.txt')
        for encoding in ('utf-8', 'utf-8-sig', 'utf-16', 'utf-32'):
            with self.subTest(encoding=encoding):
                with self.assertRaisesRegex(PolicyError, r':2: possible GitHub token$'):
                    scan(relative, ('first line\n\xe9' + sample + '\u754c').encode(encoding))
                scan(relative, ('\xe9x' + sample + '\u754c').encode(encoding))
                scan(relative, ('\xe9' + sample + '_\u754c').encode(encoding))

    def test_tracked_target_scanned_and_untracked_output_ignored(self):
        env = {**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            git(root, 'init', '-q', '--template=', env=env)
            (root / MANIFEST_PATH).write_bytes(self.MANIFEST)
            (root / LOCK_PATH).write_bytes(self.LOCK)
            (root / LICENSE_PATH).write_bytes(b'fixture\r\n  license\n')
            (root / '.gitignore').write_bytes(b'/target/\n')
            git(root, 'add', '--', 'Cargo.toml', 'Cargo.lock', 'LICENSE', '.gitignore', env=env)

            (root / 'target').mkdir()
            token = ('AK' + 'IA' + 'Z' * 16).encode('ascii')
            output = root / 'target' / 'output.txt'
            output.write_bytes(token)
            (root / 'target' / 'untracked.txt').write_bytes(token)
            fixture_digest = hashlib.sha256(b'fixture license').hexdigest()
            with mock.patch.object(sys.modules[__name__], 'BASELINE_LICENSE_SHA256', fixture_digest):
                check_tree(root)  # Both generated files are untracked.
                git(root, 'add', '-f', '--', 'target/output.txt', env=env)
                with self.assertRaisesRegex(PolicyError, r"target/output\.txt':1: possible AWS access-key ID"):
                    check_tree(root)
                output.write_bytes(b'clean checkout content\n')
                check_tree(root)  # The staged blob and untracked file still contain the sample.

                sample = token.decode('ascii')
                marker_name = '\xe9' + sample + '\u754c.txt'
                (root / marker_name).write_bytes(b'innocent content\n')
                check_tree(root)  # An untracked name is not scanned.
                git(root, 'add', '--', marker_name, env=env)
                with self.assertRaises(PolicyError) as caught:
                    check_tree(root)
                diagnostic = str(caught.exception)
                self.assertFalse(sample in diagnostic)
                self.assertEqual(diagnostic, 'tracked path: possible AWS access-key ID')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true', help='run offline policy behavior tests')
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(PolicyTests)
        return 0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1
    try:
        check_tree(Path.cwd().resolve())
    except PolicyError as error:
        print(f'public-tree policy: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
