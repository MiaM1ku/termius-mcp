# -*- coding: utf-8 -*-
"""Module for sync api controller."""
import base64
import json
from logging import getLogger
from .transformers.many import BulkTransformer
from .transformers.single import SettingsTransformer
from .cryptor import CryptorException
from .keyring import _encrypted_with_id
from ...core.api import API
from ...core.utils import to_str
from ...account.managers import AccountManager
from ...core.exceptions import ApiError


class CryptoController(object):
    """Controller for encrypting/decrypting data."""

    def __init__(self, cryptor):
        """Construct new crypto Controller."""
        self.cryptor = cryptor
        self.bad_encrypted_exception = cryptor.bad_encrypted_exception

    # pylint: disable=no-self-use
    def _mutate_fields(self, model, mutator):
        for i in model.crypto_fields:
            crypto_field = getattr(model, i)
            if crypto_field:
                setattr(model, i, mutator(crypto_field))
        return model

    def _decrypt_value(self, cryptor, value):
        if value is None or value == '' or cryptor is None:
            return value
        if cryptor is self.cryptor:
            return cryptor.decrypt(value)
        from ...core.utils import to_bytes
        raw = value
        if isinstance(value, str):
            raw = base64.b64decode(to_bytes(value))
        return cryptor.decrypt(raw)

    def _resolve_v5_cryptor(self, model):
        """Pick the SodiumSecretCryptor for personal or shared-vault push."""
        remote = getattr(model, 'remote_instance', None)
        encrypted_with = (
            _encrypted_with_id(getattr(remote, 'encrypted_with', None))
            if remote else None
        )
        is_shared = bool(getattr(remote, 'is_shared', False)) if remote else False
        if encrypted_with is not None or is_shared:
            keyring = getattr(self.cryptor, 'keyring', None)
            vault = None
            if keyring and encrypted_with is not None:
                vault = (
                    keyring.vaults.get(encrypted_with)
                    or keyring.vaults.get(str(encrypted_with))
                )
            if vault is None:
                raise CryptorException(
                    'Missing vault encryption key for shared entity '
                    '(encrypted_with={})'.format(encrypted_with)
                )
            return vault, encrypted_with, True
        sodium = getattr(self.cryptor, 'sodium', None)
        if sodium is None:
            raise CryptorException('Sodium cryptor is not available for v5')
        return sodium, None, False

    def encrypt_v5_payload(self, model, relations):
        """Build a Termius 10.4.1 v5 push payload with encrypted ``content``."""
        model_cls = type(model)
        sodium, encrypted_with, is_shared = self._resolve_v5_cryptor(model)
        remote = getattr(model, 'remote_instance', None)
        blob = {'version': getattr(model_cls, 'v5_version', 1)}
        raw_content = getattr(remote, 'raw_content', None) if remote else None
        if isinstance(raw_content, dict):
            blob.update(raw_content)

        content_fields = (
            set(getattr(model_cls, 'crypto_fields', ()) or ())
            | set(getattr(model_cls, 'sodium_crypto_fields', ()) or ())
            | set(getattr(model_cls, 'plain_fields', ()) or ())
        )
        for field in content_fields:
            if field in model:
                blob[field] = model.get(field)

        encoded_json = json.dumps(blob, separators=(',', ':'))
        encrypted_content = to_str(
            base64.b64encode(sodium.encrypt(encoded_json))
        )

        payload = {}
        if remote and remote.id is not None:
            payload['id'] = remote.id
            if remote.updated_at is not None:
                payload['updated_at'] = remote.updated_at
        else:
            payload['local_id'] = model.id

        if encrypted_with is not None:
            payload['encrypted_with'] = encrypted_with
        else:
            payload['is_shared'] = bool(is_shared)

        for extra_field in getattr(model_cls, 'common_extra_fields', ()) or ():
            if extra_field in model and model.get(extra_field) is not None:
                payload[extra_field] = model.get(extra_field)

        payload['content'] = encrypted_content
        payload.update(relations)
        return payload

    def decrypt_payload(self, payload, crypto_fields=None):
        """Decrypt a raw sync payload, including v5 ``content`` blobs."""
        if not isinstance(payload, dict):
            return payload
        resolver = getattr(self.cryptor, 'resolve', None)
        cryptor = resolver(payload) if resolver else self.cryptor
        if cryptor is None:
            payload = dict(payload)
            payload['_undecryptable'] = True
            return payload
        content = payload.get('content')
        if isinstance(content, str) and content:
            try:
                plain = self._decrypt_value(cryptor, content)
            except Exception:
                payload = dict(payload)
                payload['_undecryptable'] = True
                return payload
            if isinstance(plain, str) and plain.startswith('{'):
                try:
                    blob = json.loads(plain)
                except ValueError:
                    blob = {}
                if isinstance(blob, dict):
                    payload = dict(payload)
                    payload['_raw_content'] = dict(blob)
                    payload['_decrypted_v5'] = True
                    if 'encrypted_with' in payload:
                        payload['encrypted_with'] = _encrypted_with_id(
                            payload.get('encrypted_with')
                        )
                    payload.update(blob)
                    payload.pop('content', None)
            return payload
        if crypto_fields:
            payload = dict(payload)
            if 'encrypted_with' in payload:
                payload['encrypted_with'] = _encrypted_with_id(
                    payload.get('encrypted_with')
                )
            for field in crypto_fields:
                value = payload.get(field)
                if isinstance(value, str) and value:
                    try:
                        payload[field] = self._decrypt_value(cryptor, value)
                    except Exception:
                        pass
        return payload

    def encrypt(self, model):
        """Encrypt fields on a shallow copy of model."""
        return self._mutate_fields(model.copy(), self.cryptor.encrypt)

    def decrypt(self, model):
        """Decrypt fields."""
        return self._mutate_fields(model, self.cryptor.decrypt)


class ApiController(object):
    """Controller to call API."""

    mapping = dict(
        bulk=dict(url='v4/terminal/sync/', transformer=BulkTransformer),
        bulk_legacy=dict(url='v3/terminal/bulk/', transformer=BulkTransformer),
        settings=dict(url='v3/setting/mobile/',
                      transformer=SettingsTransformer),
    )
    log = getLogger(__name__)

    def __init__(self, storage, config, cryptor):
        """Create new API controller."""
        self.config = config
        username = self.config.get('User', 'username')
        apikey = self.config.get('User', 'apikey')
        token_type = self.config.get_safe('User', 'token_type', default='device')
        assert username
        assert apikey
        self.api = API(username, apikey, token_type=token_type)
        self.storage = storage
        self.crypto_controller = CryptoController(cryptor)
        self.account_manager = AccountManager(config)

    def get_bulk(self):
        """Get remote instances."""
        try:
            mapped = self.mapping['bulk']
            model = self._get(mapped)
        except ApiError:
            mapped = self.mapping['bulk_legacy']
            model = self._get(mapped)
        self.config.set('CloudSynchronization', 'last_synced',
                        model['last_synced'])
        self.config.write()

    def get_settings(self):
        """Get remote settings."""
        mapped = self.mapping['settings']
        model = self._get(mapped)
        self.account_manager.set_settings(model)

    def post_bulk(self):
        """Send local instances."""
        mapped = self.mapping['bulk']
        model = {}
        last_synced = self.config.get_safe(
            'CloudSynchronization', 'last_synced', default=''
        )
        model['last_synced'] = last_synced or '1970-01-01T00:00:00.000Z'
        transformer = self._create_transformer(mapped)
        payload = transformer.to_payload(dict(model))
        has_changes = any(
            bool(v) for k, v in payload.items()
            if k not in ('last_synced', 'delete_sets')
        ) or any(
            bool(v) for v in (payload.get('delete_sets') or {}).values()
        )
        if not has_changes:
            return {'last_synced': last_synced, 'skipped': True}
        try:
            response = self.api.post(mapped['url'], payload)
            out_model = transformer.to_model(response)
        except ApiError as exc:
            if getattr(exc, 'status', None) in (404, 405):
                mapped = self.mapping['bulk_legacy']
                out_model = self._post(mapped, model)
            else:
                raise
        if payload.get('delete_sets'):
            self.storage.confirm_delete(payload['delete_sets'])
        if out_model.get('last_synced'):
            self.config.set('CloudSynchronization', 'last_synced',
                            out_model['last_synced'])
            self.config.write()
        return out_model

    def put_setting(self):
        """Send local settings."""
        mapped = self.mapping['settings']
        model = self.account_manager.get_settings()
        out_model = self._put(mapped, model)
        self.account_manager.set_settings(out_model)

    def _post(self, mapped, request_model):
        transformer = self._create_transformer(mapped)
        payload = transformer.to_payload(request_model)
        response = self.api.post(mapped['url'], payload)
        response_model = transformer.to_model(response)
        return response_model

    def _put(self, mapped, request_model):
        transformer = self._create_transformer(mapped)
        payload = transformer.to_payload(request_model)
        response = self.api.put(mapped['url'], payload)
        response_model = transformer.to_model(response)
        return response_model

    def _get(self, mapped):
        transformer = self._create_transformer(mapped)
        response = self.api.get(mapped['url'])

        model = transformer.to_model(response)
        return model

    def _create_transformer(self, mapped):
        return mapped['transformer'](
            storage=self.storage,
            crypto_controller=self.crypto_controller,
            account_manager=self.account_manager,
        )
