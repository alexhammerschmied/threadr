#!/usr/bin/env python3
"""Check the HEAD tree from the checkout root with Python 3.11+.

Use --self-test for offline tests. The secret scan is a heuristic for
recognizable formats, not proof that the committed tree contains no secrets.
"""

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock


MANIFEST_PATH = PurePosixPath('Cargo.toml')
LOCK_PATH = PurePosixPath('Cargo.lock')
LICENSE_PATH = PurePosixPath('LICENSE')
CONTRACT_PATHS = {MANIFEST_PATH, LOCK_PATH, LICENSE_PATH}

# Identity from the approved Cargo.toml and Cargo.lock baseline.
BASELINE_PACKAGE_NAME = 'threadr-adapter-contract'
BASELINE_PACKAGE_VERSION = '0.1.0'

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


def git(root, *args, env=None, data=None):
    environment = dict(os.environ if env is None else env)
    environment.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='')
    try:
        return subprocess.run(
            ['git', '--no-replace-objects', '-C', str(root), *args],
            check=True, capture_output=True, input=data, env=environment,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        raise PolicyError(f'Git {args[0]} failed') from None


def resolve_object_id(root, revision, env):
    result = git(root, 'rev-parse', '--verify', '--end-of-options', revision, env=env)
    if not re.fullmatch(rb'(?:[0-9a-f]{40}|[0-9a-f]{64})\n', result):
        raise PolicyError('invalid Git object ID result')
    return result[:-1]


def read_object(root, oid, kind, env):
    # Batch mode reports the actual type and returns the raw object bytes.
    result = git(root, 'cat-file', '--batch', env=env, data=oid + b'\n')
    header, separator, body = result.partition(b'\n')
    if separator and header == oid + b' missing' and not body:
        raise PolicyError('required Git object is unavailable')
    fields = header.split(b' ')
    if (not separator or len(fields) != 3 or fields[0] != oid
            or not body.endswith(b'\n')
            or fields[2] != str(len(body) - 1).encode('ascii')):
        raise PolicyError('invalid Git object result')
    if fields[1] != kind:
        raise PolicyError('unexpected Git object type')
    return body[:-1]


def tree_entries(data, oid_bytes):
    # Raw trees preserve the stored modes. Each entry is mode SP name NUL raw ID.
    offset = 0
    seen = set()
    while offset < len(data):
        end = data.find(b'\0', offset)
        if end < 0 or end + 1 + oid_bytes > len(data):
            raise PolicyError('invalid Git tree entry')
        mode, separator, name = data[offset:end].partition(b' ')
        if not separator:
            raise PolicyError('invalid Git tree entry')
        if not name or name in (b'.', b'..') or b'/' in name or name in seen:
            raise PolicyError('invalid tracked path')
        seen.add(name)
        offset = end + 1 + oid_bytes
        yield mode, os.fsdecode(name), data[end + 1:offset].hex().encode('ascii')


def tracked_blobs(root, env):
    if git(root, 'rev-parse', '--is-inside-work-tree', '--show-prefix', env=env) != b'true\n\n':
        raise PolicyError('run the policy check from the checkout root')
    commit = resolve_object_id(root, 'HEAD^{commit}', env)
    tree = resolve_object_id(root, commit.decode('ascii') + '^{tree}', env)
    if len(tree) != len(commit):
        raise PolicyError('invalid Git object ID result')

    oid_bytes = len(tree) // 2
    pending = [(PurePosixPath(), tree)]
    blobs = {}
    while pending:
        parent, tree = pending.pop()
        for mode, name, oid in tree_entries(read_object(root, tree, b'tree', env), oid_bytes):
            path = parent / name
            path_text = path.as_posix()
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(path_text):
                    raise PolicyError(f'tracked path: possible {label}')
            if mode == b'40000':
                pending.append((path, oid))
            elif mode in (b'100644', b'100755'):
                blobs[path] = oid
            else:
                raise PolicyError(f'expected a regular committed file at {display_path(path)}')
    return blobs


def source_views(data):
    # Keep the most specific BOM first for license normalization. Match BOMs
    # independently because the UTF-32LE BOM starts with the UTF-16LE BOM.
    if data.startswith((b'\xff\xfe\0\0', b'\0\0\xfe\xff')):
        yield data.decode('utf-32', errors='replace')
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        yield data.decode('utf-16', errors='replace')
    yield data.decode('utf-8-sig', errors='replace')
    yield data.decode('ascii', errors='replace')


def decode_source(data):
    return next(source_views(data))


def scan(relative, data):
    for text in source_views(data):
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
        raise PolicyError('Cargo package must not declare license-file')

    if 'workspace' in package or any(
        manifest.get(key, {}) != {} for key in (
            'dependencies', 'dev-dependencies', 'build-dependencies',
            'dev_dependencies', 'build_dependencies', 'target', 'workspace', 'patch', 'replace',
        )
    ):
        raise PolicyError('dependency, target, workspace, or registry changes require policy review')

    identity = {'name': BASELINE_PACKAGE_NAME, 'version': BASELINE_PACKAGE_VERSION}
    if any(package.get(key) != value for key, value in identity.items()):
        raise PolicyError('Cargo package identity does not match the approved baseline')
    version = lock.get('version')
    if type(version) is not int or version != 4:
        raise PolicyError('Cargo.lock format version must be 4')
    if set(lock) != {'version', 'package'} or lock['package'] != [identity]:
        raise PolicyError('Cargo.lock must contain only the matching local package, with no extra fields')


def check_license(data):
    normalized = ' '.join(decode_source(data).split()).encode('utf-8')
    if hashlib.sha256(normalized).hexdigest() != BASELINE_LICENSE_SHA256:
        raise PolicyError('LICENSE does not match the normalized Apache-2.0 baseline')


def check_tree(root, *, env=None):
    blobs = tracked_blobs(root, env)
    contract = {}
    for path, oid in sorted(blobs.items()):
        data = read_object(root, oid, b'blob', env)
        scan(path, data)
        if path in CONTRACT_PATHS:
            contract[path] = data

    if set(contract) != CONTRACT_PATHS:
        raise PolicyError('expected tracked root Cargo.toml, Cargo.lock, and LICENSE')
    if any(path.parent.name == '.cargo' and path.name in ('config', 'config.toml') for path in blobs):
        raise PolicyError('tracked Cargo configuration requires policy review')

    check_cargo(parse_toml(contract[MANIFEST_PATH], MANIFEST_PATH),
                parse_toml(contract[LOCK_PATH], LOCK_PATH))
    check_license(contract[LICENSE_PATH])


class PolicyTests(unittest.TestCase):
    MANIFEST = (b'[package]\nname="threadr-adapter-contract"\nversion="0.1.0"\n'
                b'license="Apache-2.0"\n[dependencies]\n')
    LOCK = b'version=4\n[[package]]\nname="threadr-adapter-contract"\nversion="0.1.0"\n'
    LICENSE = b'fixture\r\n  license\n'
    SAMPLE = 'AK' + 'IA' + 'Z' * 16
    SOURCE_VIEW_TEXT = '\u96e8\n'  # Rain.
    # Each case specifies the encoding, the prefix, and the exact ordered views.
    SOURCE_CASES = (
        ('utf-8', b'', (SOURCE_VIEW_TEXT, '\ufffd\ufffd\ufffd\n')),
        ('utf-8-sig', b'', (SOURCE_VIEW_TEXT, '\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\n')),
        ('utf-16-le', b'\xff\xfe',
         (SOURCE_VIEW_TEXT, '\ufffd\ufffd\ufffd\n\0', '\ufffd\ufffd\ufffd\ufffd\n\0')),
        ('utf-16-be', b'\xfe\xff',
         (SOURCE_VIEW_TEXT, '\ufffd\ufffd\ufffd\ufffd\0\n', '\ufffd\ufffd\ufffd\ufffd\0\n')),
        ('utf-32-le', b'\xff\xfe\0\0',
         (SOURCE_VIEW_TEXT, '\0\u96e8\0\n\0', '\ufffd\ufffd\0\0\ufffd\0\0\n\0\0\0',
          '\ufffd\ufffd\0\0\ufffd\ufffd\0\0\n\0\0\0')),
        ('utf-32-be', b'\0\0\xfe\xff',
         (SOURCE_VIEW_TEXT, '\0\0\ufffd\ufffd\0\0\ufffd\ufffd\0\0\0\n',
          '\0\0\ufffd\ufffd\0\0\ufffd\ufffd\0\0\0\n')),
    )

    @staticmethod
    def commit_fixture(root, env):
        git(root, 'commit', '-q', '--no-gpg-sign', '-m', 'fixture', env=env)

    def fixture(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        env = {
            'PATH': os.environ.get('PATH', os.defpath),
            'HOME': str(root),
            'XDG_CONFIG_HOME': str(root),
            'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_ATTR_NOSYSTEM': '1',
            'GIT_AUTHOR_NAME': 'Fixture',
            'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
            'GIT_COMMITTER_NAME': 'Fixture',
            'GIT_COMMITTER_EMAIL': 'fixture@example.invalid',
        }
        git(root, 'init', '-q', '--template=', env=env)
        (root / MANIFEST_PATH).write_bytes(self.MANIFEST)
        (root / LOCK_PATH).write_bytes(self.LOCK)
        (root / LICENSE_PATH).write_bytes(self.LICENSE)
        (root / '.gitignore').write_bytes(b'/target/\n')
        git(root, 'add', '--', 'Cargo.toml', 'Cargo.lock', 'LICENSE', '.gitignore', env=env)
        self.commit_fixture(root, env)
        fixture_digest = hashlib.sha256(b'fixture license').hexdigest()
        self.enterContext(mock.patch.object(sys.modules[__name__], 'BASELINE_LICENSE_SHA256', fixture_digest))
        return root, env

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
        package = parse_toml(self.MANIFEST, MANIFEST_PATH)['package']
        lock = parse_toml(self.LOCK, LOCK_PATH)
        check_cargo({'package': package}, lock)
        for declaration in ({'license': 'MIT'}, {'license-file': './LICENSE'}, {'license-file': 'OTHER'}):
            with self.subTest(declaration=declaration), self.assertRaises(PolicyError):
                check_cargo({'package': {**package, **declaration}}, lock)

    def test_secret_diagnostics(self):
        # Construct synthetic examples at runtime so this source does not match itself.
        samples = (
            ('-----' + 'BEGIN OPENSSH ' + 'PRIVATE KEY' + '-----', 'private-key header'),
            ('gh' + 'p_' + 'Z' * 36, 'GitHub token'),
        )
        for sample, label in samples:
            with self.subTest(label=label):
                with self.assertRaises(PolicyError) as caught:
                    scan(Path('source.txt'), ('first line\n' + sample).encode())
                self.assertTrue(
                    str(caught.exception) == f"'source.txt':2: possible {label}",
                    'expected a label-only finding on line 2',
                )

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
                self.assertTrue(
                    str(caught.exception) == "'fixtures/\\xe9[redacted].txt':2: possible GitHub token",
                    'expected a redacted path and a label-only finding',
                )

    def test_scan_checks_all_source_views(self):
        for encoding, bom, expected in self.SOURCE_CASES:
            with self.subTest(encoding=encoding):
                data = bom + self.SOURCE_VIEW_TEXT.encode(encoding)
                self.assertEqual(tuple(source_views(data)), expected)
                self.assertEqual(decode_source(data), self.SOURCE_VIEW_TEXT)

                probe = mock.Mock()
                probe.search.return_value = None
                with mock.patch.object(sys.modules[__name__], 'SECRET_PATTERNS', (('probe', probe),)):
                    scan(Path('source.txt'), data)
                self.assertEqual(probe.search.call_args_list, [mock.call(view) for view in expected])

    def test_ascii_token_boundaries_in_decoded_text(self):
        sample = 'gh' + 'p_' + 'Z' * 36
        relative = Path('source.txt')
        for encoding, bom, _ in self.SOURCE_CASES:
            with self.subTest(encoding=encoding):
                with self.assertRaises(PolicyError) as caught:
                    scan(relative, bom + ('first line\n\xe9' + sample + '\u754c').encode(encoding))
                self.assertTrue(
                    str(caught.exception) == "'source.txt':2: possible GitHub token",
                    'expected a label-only finding on line 2',
                )
                scan(relative, bom + ('\xe9x' + sample + '\u754c').encode(encoding))
                scan(relative, bom + ('\xe9' + sample + '_\u754c').encode(encoding))

    def test_committed_unicode_blob_diagnostics_are_redacted(self):
        root, env = self.fixture()
        source = root / 'source.txt'
        text = 'first line\n\xe9' + self.SAMPLE + '\u754c\n'
        for encoding, bom, _ in self.SOURCE_CASES:
            with self.subTest(encoding=encoding):
                source.write_bytes(bom + text.encode(encoding))
                git(root, 'add', '--', 'source.txt', env=env)
                self.commit_fixture(root, env)

                source.write_bytes(b'clean checkout content\n')
                git(root, 'add', '--', 'source.txt', env=env)
                with self.assertRaises(PolicyError) as caught:
                    check_tree(root, env=env)
                self.assertTrue(
                    str(caught.exception) == "'source.txt':2: possible AWS access-key ID",
                    'expected a label-only finding from the committed blob',
                )

    def test_clean_committed_blob_ignores_checkout_index_and_untracked_output(self):
        root, env = self.fixture()
        source = root / 'source.txt'
        source.write_bytes(b'clean committed content\n')
        git(root, 'add', '--', 'source.txt', env=env)
        self.commit_fixture(root, env)

        token = self.SAMPLE.encode('ascii')
        source.write_bytes(token)
        (root / MANIFEST_PATH).write_bytes(b'invalid manifest\n')
        (root / 'target').mkdir()
        (root / 'target' / 'output.txt').write_bytes(token)
        (root / 'target' / 'untracked.txt').write_bytes(token)
        check_tree(root, env=env)

        git(root, 'add', '--', 'source.txt', 'Cargo.toml', env=env)
        git(root, 'add', '-f', '--', 'target/output.txt', env=env)
        check_tree(root, env=env)

    def test_committed_target_is_scanned_despite_dirty_checkout_and_index(self):
        root, env = self.fixture()
        (root / 'target').mkdir()
        output = root / 'target' / 'output.txt'
        output.write_bytes(self.SAMPLE.encode('ascii'))
        git(root, 'add', '-f', '--', 'target/output.txt', env=env)
        self.commit_fixture(root, env)

        def assert_committed_finding():
            with self.assertRaises(PolicyError) as caught:
                check_tree(root, env=env)
            self.assertTrue(
                str(caught.exception) == "'target/output.txt':1: possible AWS access-key ID",
                'expected a label-only finding from the committed target file',
            )

        assert_committed_finding()
        output.write_bytes(b'clean checkout content\n')
        assert_committed_finding()
        git(root, 'add', '-f', '--', 'target/output.txt', env=env)
        assert_committed_finding()

    def test_committed_path_diagnostic_is_redacted(self):
        root, env = self.fixture()
        marker_name = '\xe9' + self.SAMPLE + '\u754c.txt'
        (root / marker_name).write_bytes(b'innocent content\n')
        check_tree(root, env=env)
        git(root, 'add', '--', marker_name, env=env)
        check_tree(root, env=env)
        self.commit_fixture(root, env)
        with self.assertRaises(PolicyError) as caught:
            check_tree(root, env=env)
        diagnostic = str(caught.exception)
        self.assertFalse(self.SAMPLE in diagnostic)
        self.assertEqual(diagnostic, 'tracked path: possible AWS access-key ID')

    def test_committed_empty_directory_path_diagnostic_is_redacted(self):
        root, env = self.fixture()
        empty_tree = git(root, 'mktree', env=env, data=b'').strip()
        entries = git(root, 'ls-tree', '-z', 'HEAD', env=env)
        entry = b'040000 tree ' + empty_tree + b'\t' + self.SAMPLE.encode('ascii') + b'\0'
        tree = git(root, 'mktree', '-z', env=env, data=entries + entry).decode('ascii').strip()
        commit = git(root, 'commit-tree', tree, '-p', 'HEAD', '--no-gpg-sign',
                     '-m', 'empty directory fixture', env=env).decode('ascii').strip()
        git(root, 'update-ref', 'HEAD', commit, env=env)
        with self.assertRaises(PolicyError) as caught:
            check_tree(root, env=env)
        diagnostic = str(caught.exception)
        self.assertFalse(self.SAMPLE in diagnostic)
        self.assertEqual(diagnostic, 'tracked path: possible AWS access-key ID')

    def test_committed_lock_rejects_format_only_change(self):
        root, env = self.fixture()
        check_tree(root, env=env)
        (root / LOCK_PATH).write_bytes(self.LOCK.replace(b'version=4\n', b'version=3\n', 1))
        git(root, 'add', '--', 'Cargo.lock', env=env)
        self.commit_fixture(root, env)
        with self.assertRaisesRegex(PolicyError, r'^Cargo\.lock format version must be 4$'):
            check_tree(root, env=env)

    def test_committed_manifest_rejects_license_file(self):
        root, env = self.fixture()
        check_tree(root, env=env)
        (root / MANIFEST_PATH).write_bytes(self.MANIFEST.replace(
            b'[dependencies]\n', b'license-file="./LICENSE"\n[dependencies]\n', 1,
        ))
        git(root, 'add', '--', 'Cargo.toml', env=env)
        self.commit_fixture(root, env)
        with self.assertRaisesRegex(PolicyError, r'^Cargo package must not declare license-file$'):
            check_tree(root, env=env)

    def test_committed_manifest_and_lock_reject_matching_altered_identity(self):
        root, env = self.fixture()
        check_tree(root, env=env)
        for path, data in ((MANIFEST_PATH, self.MANIFEST), (LOCK_PATH, self.LOCK)):
            altered = data.replace(b'name="threadr-adapter-contract"', b'name="other"', 1)
            (root / path).write_bytes(altered.replace(b'version="0.1.0"', b'version="0.2.0"', 1))
        git(root, 'add', '--', 'Cargo.toml', 'Cargo.lock', env=env)
        self.commit_fixture(root, env)
        with self.assertRaisesRegex(PolicyError, r'^Cargo package identity does not match the approved baseline$'):
            check_tree(root, env=env)

    def test_committed_identity_rejects_each_field_change(self):
        files = (
            (MANIFEST_PATH, self.MANIFEST,
             'Cargo package identity does not match the approved baseline'),
            (LOCK_PATH, self.LOCK,
             'Cargo.lock must contain only the matching local package, with no extra fields'),
        )
        changes = (
            ('name', b'name="threadr-adapter-contract"', b'name="other"'),
            ('version', b'version="0.1.0"', b'version="0.2.0"'),
        )
        for path, data, diagnostic in files:
            for field, original, replacement in changes:
                with self.subTest(path=path.as_posix(), field=field):
                    root, env = self.fixture()
                    (root / path).write_bytes(data.replace(original, replacement, 1))
                    git(root, 'add', '--', path.as_posix(), env=env)
                    self.commit_fixture(root, env)
                    with self.assertRaises(PolicyError) as caught:
                        check_tree(root, env=env)
                    self.assertTrue(
                        str(caught.exception) == diagnostic,
                        'expected only the diagnostic for the changed file',
                    )

    def assert_fixture_bytes(self, root, env, path, *, head, index, worktree):
        name = path.as_posix()
        self.assertTrue(
            git(root, 'cat-file', 'blob', f'HEAD:{name}', env=env) == head,
            'HEAD bytes do not match the intended fixture',
        )
        self.assertTrue(
            git(root, 'cat-file', 'blob', f':{name}', env=env) == index,
            'index bytes do not match the intended fixture',
        )
        self.assertTrue(
            (root / path).read_bytes() == worktree,
            'worktree bytes do not match the intended fixture',
        )

    def test_lock_and_license_checks_use_committed_content(self):
        cases = (
            (LOCK_PATH, self.LOCK, self.LOCK.replace(b'version=4\n', b'version=3\n', 1),
             'Cargo.lock format version must be 4'),
            (LICENSE_PATH, self.LICENSE, b'altered fixture license\n',
             'LICENSE does not match the normalized Apache-2.0 baseline'),
        )
        for path, valid, invalid, diagnostic in cases:
            with self.subTest(path=path.as_posix()):
                root, env = self.fixture()
                fixture_path = root / path

                fixture_path.write_bytes(invalid)
                self.assert_fixture_bytes(root, env, path, head=valid, index=valid, worktree=invalid)
                check_tree(root, env=env)
                git(root, 'add', '--', path.as_posix(), env=env)
                self.assert_fixture_bytes(root, env, path, head=valid, index=invalid, worktree=invalid)
                check_tree(root, env=env)

                self.commit_fixture(root, env)
                fixture_path.write_bytes(valid)
                git(root, 'add', '--', path.as_posix(), env=env)
                self.assert_fixture_bytes(root, env, path, head=invalid, index=valid, worktree=valid)
                with self.assertRaises(PolicyError) as caught:
                    check_tree(root, env=env)
                self.assertTrue(
                    str(caught.exception) == diagnostic,
                    'expected only the diagnostic for the invalid committed file',
                )

    def test_committed_symlink_is_rejected(self):
        root, env = self.fixture()
        (root / 'link.txt').symlink_to('Cargo.toml')
        git(root, 'add', '--', 'link.txt', env=env)
        self.commit_fixture(root, env)
        with self.assertRaisesRegex(PolicyError, r"^expected a regular committed file at 'link\.txt'$"):
            check_tree(root, env=env)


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
