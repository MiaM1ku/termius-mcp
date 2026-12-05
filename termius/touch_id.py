"""Unlock one process-local credentials key using the Mac's Secure Enclave."""
from configparser import ConfigParser
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

from cryptography.fernet import Fernet, InvalidToken
from keyring.errors import KeyringError

from .keychain import (
    FileSecretStore, KDF_TOUCH_ID, LEGACY_KEYRING_NAMES, SECRETS_FILENAME,
    STORAGE_KEY, SecretStoreError, create_secret_store, write_store_backend,
)


def _run(command, *args, data=None):
    # GUI clients often start without Homebrew in PATH.
    search = os.pathsep.join((os.environ.get('PATH', ''), '/opt/homebrew/bin', '/usr/local/bin'))
    program = shutil.which(command, path=search)
    if not program:
        raise SecretStoreError('Touch ID requires age and age-plugin-se. Install both via Homebrew.')
    result = subprocess.run(
        [program, *map(str, args)], input=data or b'', capture_output=True,
        env=dict(os.environ, PATH=search),
    )
    if result.returncode:
        raise SecretStoreError(
            '{} failed. {}'.format(command, result.stderr.decode('utf-8', 'replace').strip())
        )
    return result.stdout.strip()


def _unlock(directory):
    return _run('age', '--decrypt', '-i', directory / 'identity', directory / 'key.age')


def open_store(profile):
    directory = Path(profile) / KDF_TOUCH_ID
    if not (directory / SECRETS_FILENAME).is_file():
        raise SecretStoreError('The Touch ID credentials file is missing.')
    return FileSecretStore(directory, touch_id_key=_unlock(directory))


def enable_touch_id(profile):
    if sys.platform != 'darwin':
        raise SecretStoreError('Touch ID requires a Mac with a Secure Enclave.')
    profile = Path(profile)
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = profile / KDF_TOUCH_ID
    if destination.is_dir():
        return
    config = ConfigParser()
    config.read(profile / 'config')
    with tempfile.TemporaryDirectory(dir=profile, prefix='.enroll-') as temporary:
        stage = Path(temporary) / KDF_TOUCH_ID
        stage.mkdir(mode=0o700)
        identity = stage / 'identity'
        _run('age-plugin-se', 'keygen', '--access-control=current-biometry',
             '--recipient-type=tag', '-o', identity)
        recipient = _run('age-plugin-se', 'recipients', '--recipient-type=tag',
                         '-i', identity).decode('ascii')
        key = Fernet.generate_key()
        _run('age', '--encrypt', '-r', recipient, '-o', stage / 'key.age', data=key)
        print('Use Touch ID to verify your new credentials key.', file=sys.stderr, flush=True)
        if _unlock(stage) != key:
            raise SecretStoreError('The biometric key could not be verified.')

        source = create_secret_store(profile)
        print('Allow macOS to read the previous Termius credentials for migration.',
              file=sys.stderr, flush=True)
        try:
            values = {name: source.get(name) for name in LEGACY_KEYRING_NAMES}
        except KeyringError as exc:
            raise SecretStoreError('Keychain access was not granted. The original login is still active.') from exc
        if config.get('User', 'username', fallback='') and not values['User.apikey']:
            raise SecretStoreError('The current login has no device token. Migration stopped.')
        inventory = profile / 'storage'
        if not values[STORAGE_KEY]:
            if inventory.exists():
                raise SecretStoreError('Missing the key for the existing inventory. Migration stopped.')
            values[STORAGE_KEY] = Fernet.generate_key().decode('ascii')
        if inventory.exists():
            ciphertext = inventory.read_bytes()
            if ciphertext.startswith(b'gAAAA'):
                try:
                    Fernet(values[STORAGE_KEY]).decrypt(ciphertext)
                except InvalidToken as exc:
                    raise SecretStoreError('The previous key did not unlock the inventory. Migration stopped.') from exc
        target = FileSecretStore(stage, touch_id_key=key)
        for name, value in values.items():
            if value is not None:
                target.set(name, value)
        reopened = FileSecretStore(stage, touch_id_key=key)
        if any(reopened.get(name) != value for name, value in values.items()):
            raise SecretStoreError('The migrated credentials did not match the originals.')
        stage.rename(destination)
    write_store_backend(profile, KDF_TOUCH_ID)
