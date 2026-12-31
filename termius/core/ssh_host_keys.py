# -*- coding: utf-8 -*-
"""Termius Cloud known_hosts verification, live probing, and local sync."""
from __future__ import unicode_literals

import base64
import hashlib
import hmac
import os
from pathlib import Path
import re
import socket

import paramiko

from .exceptions import TermiusException
from .models.terminal import KnownHost


class HostKeyError(TermiusException):
    """SSH host key verification failed."""

    def __init__(self, code, message, details=None):
        super(HostKeyError, self).__init__(message)
        self.code = code
        self.details = details or {}


def fingerprint_key_bytes(key_bytes):
    """Return OpenSSH SHA256:... fingerprint for raw public key wire bytes."""
    digest = hashlib.sha256(key_bytes).digest()
    return 'SHA256:' + base64.b64encode(digest).decode('ascii').rstrip('=')


def parse_openssh_key(key_text):
    """Parse ``'<key_type> <base64_blob>[ comment]'`` into components.

    Returns ``(key_type, key_b64, fingerprint, normalized_key)``.
    """
    if not key_text or not isinstance(key_text, str):
        raise ValueError('SSH public key must be a non-empty string')
    parts = key_text.strip().split()
    if len(parts) < 2:
        raise ValueError(
            'SSH public key must be "<key_type> <base64>" '
            '(e.g. "ssh-ed25519 AAAA...")'
        )
    key_type, key_b64 = parts[0], parts[1]
    try:
        raw = base64.b64decode(key_b64, validate=True)
    except Exception as exc:
        raise ValueError('Invalid base64 SSH public key blob') from exc
    if not raw:
        raise ValueError('Empty SSH public key blob')
    fp = fingerprint_key_bytes(raw)
    return key_type, key_b64, fp, '{} {}'.format(key_type, key_b64)


def normalize_hostname(address, port=22):
    """Format host endpoint as Termius / OpenSSH known_hosts hostnames."""
    return KnownHost.build_hostname(address, port)


def _hashed_hostname_matches(pattern, endpoint):
    """Match OpenSSH ``|1|<salt_b64>|<hash_b64>`` hashed hostname entries."""
    parts = pattern.split('|')
    if len(parts) != 4 or parts[0] != '' or parts[1] != '1':
        return False
    try:
        salt = base64.b64decode(parts[2])
        expected = base64.b64decode(parts[3])
    except Exception:
        return False
    digest = hmac.new(salt, endpoint.encode('utf-8'), hashlib.sha1).digest()
    return hmac.compare_digest(digest, expected)


def _openssh_wildcard_match(candidate, pattern):
    """Match OpenSSH hostname wildcards (* and ? only; [] are literal)."""
    regex = (
        '^'
        + re.escape(pattern).replace(r'\*', '.*').replace(r'\?', '.')
        + '$'
    )
    return re.match(regex, candidate) is not None


def hostname_matches(hostnames_pattern, address, port=22):
    """Return True if ``(address, port)`` matches an OpenSSH hostnames field."""
    if not hostnames_pattern or not address:
        return False
    port = int(port or 22)
    endpoint = normalize_hostname(address, port)
    candidates = [endpoint.lower()]
    if port == 22:
        candidates.append('[{}]:22'.format(address).lower())

    matched = False
    for raw_token in str(hostnames_pattern).split(','):
        token = raw_token.strip()
        if not token:
            continue
        negated = token.startswith('!')
        pattern = token[1:] if negated else token
        if pattern.startswith('|1|'):
            hit = any(
                _hashed_hostname_matches(pattern, cand) for cand in candidates
            )
        else:
            pat_lower = pattern.lower()
            hit = any(
                _openssh_wildcard_match(cand, pat_lower) for cand in candidates
            )
        if hit:
            if negated:
                return False
            matched = True
    return matched


def matching_known_hosts(known_hosts, address, port=22):
    """Return all KnownHost entries matching ``(address, port)``."""
    return [
        kh for kh in known_hosts
        if hostname_matches(kh.hostnames, address, port)
    ]


def collect_host_fingerprints(known_hosts, address, port=22):
    """Return ``(trusted_dict, revoked_set)`` for ``(address, port)``.

    ``trusted_dict`` maps ``SHA256:...`` fingerprint -> key type string.
    """
    trusted = {}
    revoked = set()
    for kh in matching_known_hosts(known_hosts, address, port):
        marker = (kh.marker or '').strip().lower()
        if marker == '@cert-authority':
            continue
        try:
            key_type, _, fp, _ = parse_openssh_key(kh.key)
        except ValueError:
            continue
        if marker == '@revoked':
            revoked.add(fp)
        else:
            trusted[fp] = key_type
    for fp in revoked:
        trusted.pop(fp, None)
    return trusted, revoked


def probe_host_key(address, port=22, timeout=15):
    """Fetch the live SSH server host public key without authenticating."""
    port = int(port or 22)
    endpoint = normalize_hostname(address, port)
    sock = None
    transport = None
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
        sock.settimeout(timeout)
        transport = paramiko.Transport(sock)
        transport.banner_timeout = timeout
        transport.handshake_timeout = timeout
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        if key is None:
            raise HostKeyError(
                'ssh_probe_failed',
                'SSH server {} did not present a host key.'.format(endpoint),
                {'endpoint': endpoint},
            )
        key_type = key.get_name()
        key_b64 = key.get_base64()
        fp = fingerprint_key_bytes(key.asbytes())
        return {
            'endpoint': endpoint,
            'address': address,
            'port': port,
            'key_type': key_type,
            'key': '{} {}'.format(key_type, key_b64),
            'fingerprint': fp,
        }
    except HostKeyError:
        raise
    except Exception as exc:
        raise HostKeyError(
            'ssh_probe_failed',
            'Failed to probe SSH host key for {}: {}'.format(endpoint, exc),
            {'endpoint': endpoint},
        ) from exc
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


class TermiusHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Verify SSH server keys against Termius Cloud ``knownhost_set``.

    Modes:
    - ``'strict'``: allow only keys already trusted in ``knownhost_set``.
    - ``'tofu'``: trust on first use (recording ``discovered_key`` for cloud
      sync), while rejecting changed or revoked keys.
    - ``'off'``: accept any host key (AutoAddPolicy semantics).
    """

    def __init__(self, address, port=22, known_hosts=(), mode='strict'):
        self.address = address
        self.port = int(port or 22)
        self.endpoint = normalize_hostname(address, self.port)
        self.mode = mode
        self.trusted, self.revoked = collect_host_fingerprints(
            known_hosts, address, self.port,
        )
        self.discovered_key = None

    def transport(self, *args, **kwargs):
        """Prefer an already-trusted host key algorithm during KEX."""
        transport = paramiko.Transport(*args, **kwargs)
        if self.trusted:
            options = transport.get_security_options()
            preferred = set(self.trusted.values())
            if 'ssh-rsa' in preferred:
                preferred.update(('rsa-sha2-256', 'rsa-sha2-512'))
            options.key_types = sorted(
                options.key_types, key=lambda name: name not in preferred
            )
        return transport

    def missing_host_key(self, client, hostname, key):
        if self.mode == 'off':
            return
        offered_fp = fingerprint_key_bytes(key.asbytes())
        offered_pub = '{} {}'.format(key.get_name(), key.get_base64())
        if offered_fp in self.revoked:
            raise HostKeyError(
                'ssh_host_key_revoked',
                'SSH host key for {} is revoked ({}). '
                'Authentication was blocked.'.format(
                    self.endpoint, offered_fp
                ),
                {
                    'endpoint': self.endpoint,
                    'key_type': key.get_name(),
                    'presented_public_key': offered_pub,
                    'presented_fingerprint': offered_fp,
                    'recorded_fingerprints': list(self.trusted),
                },
            )
        if offered_fp in self.trusted:
            return
        if self.trusted:
            raise HostKeyError(
                'ssh_host_key_changed',
                'SSH host fingerprint for {} has changed! '
                'Presented: {} ({}). Recorded: {}. '
                'Verify the new fingerprint out-of-band, then call '
                'known_hosts(action="trust", replace=true) to update '
                'Termius Cloud.'.format(
                    self.endpoint, offered_fp, key.get_name(),
                    ', '.join(sorted(self.trusted)),
                ),
                {
                    'endpoint': self.endpoint,
                    'key_type': key.get_name(),
                    'presented_public_key': offered_pub,
                    'presented_fingerprint': offered_fp,
                    'recorded_fingerprints': sorted(self.trusted),
                },
            )
        if self.mode == 'tofu':
            self.discovered_key = {
                'endpoint': self.endpoint,
                'key_type': key.get_name(),
                'key': offered_pub,
                'fingerprint': offered_fp,
            }
            return
        raise HostKeyError(
            'ssh_host_key_unknown',
            'Unknown SSH host fingerprint for {}. '
            'Presented: {} ({}). '
            'Verify the fingerprint, then call known_hosts(action="trust") '
            'to record it in Termius Cloud.'.format(
                self.endpoint, offered_fp, key.get_name(),
            ),
            {
                'endpoint': self.endpoint,
                'key_type': key.get_name(),
                'presented_public_key': offered_pub,
                'presented_fingerprint': offered_fp,
                'recorded_fingerprints': [],
            },
        )


def default_known_hosts_path():
    """Return ``~/.ssh/known_hosts``."""
    return Path.home() / '.ssh' / 'known_hosts'


def read_local_known_hosts(path=None):
    """Parse an OpenSSH ``known_hosts`` file into entry dicts."""
    target = Path(path).expanduser() if path else default_known_hosts_path()
    if not target.is_file():
        return []
    entries = []
    with open(str(target), 'r', encoding='utf-8', errors='replace') as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            marker = ''
            if parts and parts[0].startswith('@'):
                marker = parts.pop(0)
            if len(parts) < 3:
                continue
            hostnames = parts[0]
            key_type = parts[1]
            key_b64 = parts[2]
            comment = ' '.join(parts[3:]) if len(parts) > 3 else ''
            try:
                _, _, fp, normalized_key = parse_openssh_key(
                    '{} {}'.format(key_type, key_b64)
                )
            except ValueError:
                continue
            entries.append({
                'marker': marker,
                'hostnames': hostnames,
                'key': normalized_key,
                'comment': comment,
                'fingerprint': fp,
            })
    return entries


def write_local_known_hosts(known_hosts, path=None):
    """Merge Termius ``KnownHost`` entries into an OpenSSH ``known_hosts`` file.

    Preserves existing local lines and appends only missing ``(hostnames, key)``
    entries. Returns ``(path_str, added_count, total_exported)``.
    """
    target = Path(path).expanduser() if path else default_known_hosts_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(target.parent), 0o700)
    except OSError:
        pass

    existing_lines = []
    existing_pairs = set()
    if target.is_file():
        with open(str(target), 'r', encoding='utf-8', errors='replace') as handle:
            existing_lines = handle.read().splitlines()
        for entry in read_local_known_hosts(target):
            existing_pairs.add((entry['hostnames'], entry['key']))

    added = 0
    total = 0
    for kh in known_hosts:
        if not kh.hostnames or not kh.key:
            continue
        try:
            _, _, _, normalized_key = parse_openssh_key(kh.key)
        except ValueError:
            continue
        total += 1
        pair = (kh.hostnames.strip(), normalized_key)
        if pair in existing_pairs:
            continue
        existing_pairs.add(pair)
        line = kh.to_openssh_format()
        if line:
            existing_lines.append(line)
            added += 1

    content = '\n'.join(existing_lines) + ('\n' if existing_lines else '')
    with open(str(target), 'w', encoding='utf-8') as handle:
        handle.write(content)
    try:
        os.chmod(str(target), 0o600)
    except OSError:
        pass
    return str(target), added, total
