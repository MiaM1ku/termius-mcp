# -*- coding: utf-8 -*-
"""Tests for Termius Cloud KnownHost verification and local known_hosts sync."""
import base64
import hashlib
import hmac
import os
import tempfile
import unittest

import paramiko

from termius.core.models.terminal import KnownHost
from termius.core.ssh_host_keys import (
    HostKeyError, TermiusHostKeyPolicy, fingerprint_key_bytes,
    hostname_matches, normalize_hostname, parse_openssh_key,
    read_local_known_hosts, write_local_known_hosts,
)


def _make_ed25519_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from io import StringIO
    priv = ed25519.Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('ascii')
    return paramiko.Ed25519Key.from_private_key(StringIO(pem))


class SshHostKeysTest(unittest.TestCase):
    def setUp(self):
        self.key1 = _make_ed25519_key()
        self.key2 = _make_ed25519_key()
        self.pub1 = '{} {}'.format(self.key1.get_name(), self.key1.get_base64())
        self.pub2 = '{} {}'.format(self.key2.get_name(), self.key2.get_base64())
        self.fp1 = fingerprint_key_bytes(self.key1.asbytes())
        self.fp2 = fingerprint_key_bytes(self.key2.asbytes())

    def test_normalize_and_parse_key(self):
        self.assertEqual(normalize_hostname('10.0.0.1', 22), '10.0.0.1')
        self.assertEqual(normalize_hostname('10.0.0.1', 2222), '[10.0.0.1]:2222')
        ktype, b64, fp, norm = parse_openssh_key(self.pub1 + ' user@host')
        self.assertEqual(ktype, 'ssh-ed25519')
        self.assertEqual(fp, self.fp1)
        self.assertEqual(norm, self.pub1)
        with self.assertRaises(ValueError):
            parse_openssh_key('not-a-valid-key')

    def test_hostname_matches_patterns_ports_negation_and_hashed(self):
        self.assertTrue(hostname_matches('example.com', 'example.com', 22))
        self.assertTrue(hostname_matches('[example.com]:22', 'example.com', 22))
        self.assertFalse(hostname_matches('example.com', 'example.com', 2222))
        self.assertTrue(hostname_matches('[example.com]:2222', 'example.com', 2222))
        self.assertTrue(hostname_matches('a.com,*.prod.io', 'web.prod.io', 22))
        self.assertFalse(hostname_matches('*.prod.io,!bad.prod.io', 'bad.prod.io', 22))

        salt = b'01234567890123456789'
        digest = hmac.new(salt, b'hashed.internal', hashlib.sha1).digest()
        hashed = '|1|{}|{}'.format(
            base64.b64encode(salt).decode('ascii'),
            base64.b64encode(digest).decode('ascii'),
        )
        self.assertTrue(hostname_matches(hashed, 'hashed.internal', 22))
        self.assertFalse(hostname_matches(hashed, 'other.internal', 22))

    def test_policy_strict_trusted_unknown_changed_revoked(self):
        kh1 = KnownHost(hostnames='10.0.0.1', key=self.pub1)
        policy = TermiusHostKeyPolicy('10.0.0.1', 22, [kh1], mode='strict')
        # Trusted key passes without error.
        policy.missing_host_key(None, '10.0.0.1', self.key1)

        # Different key raises ssh_host_key_changed.
        with self.assertRaises(HostKeyError) as caught:
            policy.missing_host_key(None, '10.0.0.1', self.key2)
        self.assertEqual(caught.exception.code, 'ssh_host_key_changed')
        self.assertEqual(caught.exception.details['presented_fingerprint'], self.fp2)
        self.assertEqual(caught.exception.details['recorded_fingerprints'], [self.fp1])

        # Unknown host raises ssh_host_key_unknown.
        empty_policy = TermiusHostKeyPolicy('10.0.0.2', 22, [], mode='strict')
        with self.assertRaises(HostKeyError) as caught:
            empty_policy.missing_host_key(None, '10.0.0.2', self.key1)
        self.assertEqual(caught.exception.code, 'ssh_host_key_unknown')

        # Revoked key raises ssh_host_key_revoked even if also listed.
        revoked = KnownHost(hostnames='10.0.0.1', key=self.pub1, marker='@revoked')
        rev_policy = TermiusHostKeyPolicy('10.0.0.1', 22, [kh1, revoked], mode='strict')
        with self.assertRaises(HostKeyError) as caught:
            rev_policy.missing_host_key(None, '10.0.0.1', self.key1)
        self.assertEqual(caught.exception.code, 'ssh_host_key_revoked')

    def test_policy_tofu_discovers_new_but_rejects_changed(self):
        tofu = TermiusHostKeyPolicy('10.0.0.9', 2222, [], mode='tofu')
        tofu.missing_host_key(None, '[10.0.0.9]:2222', self.key1)
        self.assertIsNotNone(tofu.discovered_key)
        self.assertEqual(tofu.discovered_key['endpoint'], '[10.0.0.9]:2222')
        self.assertEqual(tofu.discovered_key['fingerprint'], self.fp1)

        # Already pinned with key1 -> key2 MUST still fail in tofu mode!
        kh1 = KnownHost(hostnames='[10.0.0.9]:2222', key=self.pub1)
        tofu_pinned = TermiusHostKeyPolicy('10.0.0.9', 2222, [kh1], mode='tofu')
        with self.assertRaises(HostKeyError) as caught:
            tofu_pinned.missing_host_key(None, '[10.0.0.9]:2222', self.key2)
        self.assertEqual(caught.exception.code, 'ssh_host_key_changed')

    def test_local_known_hosts_export_and_read_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'known_hosts')
            with open(path, 'w') as fh:
                fh.write('# comment\n10.0.0.1 {}\n'.format(self.pub1))

            kh1 = KnownHost(hostnames='10.0.0.1', key=self.pub1)
            kh2 = KnownHost(hostnames='[10.0.0.2]:2222', key=self.pub2)
            out_path, added, total = write_local_known_hosts([kh1, kh2], path=path)
            self.assertEqual(out_path, path)
            self.assertEqual(added, 1)
            self.assertEqual(total, 2)

            entries = read_local_known_hosts(path)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0]['hostnames'], '10.0.0.1')
            self.assertEqual(entries[1]['hostnames'], '[10.0.0.2]:2222')
            self.assertEqual(entries[1]['fingerprint'], self.fp2)
