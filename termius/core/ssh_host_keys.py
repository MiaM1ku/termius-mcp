"""Verify the negotiated SSH server key before Paramiko authenticates."""
import base64
import hashlib
from pathlib import Path
import subprocess

import paramiko

from .exceptions import TermiusException


class HostKeyError(TermiusException):
    def __init__(self, code, message, details):
        super().__init__(message)
        self.code = code
        self.details = details


def _fingerprint(key_bytes):
    digest = hashlib.sha256(key_bytes).digest()
    return 'SHA256:' + base64.b64encode(digest).decode('ascii').rstrip('=')


def _matching_keys(endpoint, path):
    """Use OpenSSH's matching rules for hashed names, patterns and ports."""
    try:
        path.stat()
    except FileNotFoundError:
        return {}, set()
    try:
        result = subprocess.run(
            ['ssh-keygen', '-F', endpoint, '-f', str(path)],
            capture_output=True, check=False,
        )
    except FileNotFoundError as exc:
        raise ValueError('OpenSSH ssh-keygen is required to verify SSH host keys.') from exc
    if result.returncode == 1 and not result.stderr and not result.stdout:
        return {}, set()
    if result.returncode:
        raise ValueError('ssh-keygen could not look up the SSH host key in {}'.format(path))

    trusted = {}
    revoked = set()
    for line in result.stdout.splitlines():
        if not line.strip() or line.startswith(b'#'):
            continue
        fields = line.split()
        marker = fields.pop(0) if fields[0].startswith(b'@') else None
        if marker == b'@cert-authority':
            continue  # A CA key is not a pin for a raw server key.
        if len(fields) < 3 or marker not in (None, b'@revoked'):
            raise ValueError('Unsupported SSH host key record in {}'.format(path))
        fingerprint = _fingerprint(base64.b64decode(fields[2], validate=True))
        if marker == b'@revoked':
            revoked.add(fingerprint)
        else:
            trusted[fingerprint] = fields[1].decode('ascii')
    for fingerprint in revoked:
        trusted.pop(fingerprint, None)
    return trusted, revoked


class VerifyHostKey(paramiko.MissingHostKeyPolicy):
    """Look up fresh pins for each connection, then check the negotiated key."""

    def __init__(self, address, port):
        endpoint = address if port == 22 else '[{}]:{}'.format(address, port)
        self.trusted, self.revoked = _matching_keys(endpoint, Path.home() / '.ssh' / 'known_hosts')

    def transport(self, *args, **kwargs):
        """Prefer an already trusted algorithm when the server offers several."""
        transport = paramiko.Transport(*args, **kwargs)
        options = transport.get_security_options()
        preferred = set(self.trusted.values())
        if 'ssh-rsa' in preferred:
            preferred.update(('rsa-sha2-256', 'rsa-sha2-512'))
        options.key_types = sorted(options.key_types, key=lambda name: name not in preferred)
        return transport

    def missing_host_key(self, client, hostname, key):
        offered = _fingerprint(key.asbytes())
        if offered in self.revoked:
            code = 'ssh_host_key_revoked'
            message = 'SSH host key is revoked. Stop and contact the server administrator.'
        elif offered in self.trusted:
            return
        elif self.trusted:
            code = 'ssh_host_key_changed'
            message = 'SSH host fingerprint has changed. Possible man-in-the-middle attack!'
        else:
            code = 'ssh_host_key_unknown'
            message = 'Unknown SSH host fingerprint. The server identity is unverified.'

        message += ' Endpoint: {}. Presented: {} ({}).'.format(hostname, offered, key.get_name())
        if self.trusted:
            message += ' Recorded: {}.'.format(', '.join(self.trusted))
        message += ' SSH authentication was blocked.'
        if offered not in self.revoked:
            message += (
                ' Ask the user to verify the presented fingerprint independently, e.g. via'
                ' the provider console. Only the user should update the matching entry in'
                ' ~/.ssh/known_hosts after verification, then retry.'
            )
        raise HostKeyError(code, message, {
            'endpoint': hostname,
            'key_type': key.get_name(),
            'presented_public_key': '{} {}'.format(key.get_name(), key.get_base64()),
            'presented_fingerprint': offered,
            'recorded_fingerprints': list(self.trusted),
        })
