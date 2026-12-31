# -*- coding: utf-8 -*-
"""Tests for Termius 10.4.1 v5 bidirectional push/pull sync."""
import base64
import json
import os
import tempfile
import unittest

from termius.account.managers import AccountManager
from termius.cloud.client.controllers import ApiController, CryptoController
from termius.cloud.client.cryptor import CryptorException, UnifiedCryptor
from termius.cloud.client.keyring import VaultKeyRing
from termius.cloud.client.sodium import SodiumSecretCryptor
from termius.cloud.client.transformers.many import BulkTransformer
from termius.core.models.base import RemoteInstance
from termius.core.models.terminal import (
    Group, Host, Identity, KnownHost, SharedSshConfigIdentity, SshConfig,
    SshConfigIdentity, SshKey,
)
from termius.runtime import Runtime


def _decrypt_v5_content(cryptor, b64_blob):
    raw = base64.b64decode(b64_blob)
    return json.loads(cryptor.decrypt(raw))


class V5PushTransformerTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.runtime = Runtime(directory_path=self.tmpdir.name)
        self.runtime.config.set('User', 'username', 'alice@example.com')
        self.runtime.config.set('User', 'apikey', 'tok')
        self.runtime.config.set('User', 'encryption_schema', 'v5')
        self.runtime.config.write()

        self.enc_salt = b'12345678'
        self.hmac_salt = b'87654321'
        self.personal_key = os.urandom(32)
        self.vault_key = os.urandom(32)

        self.keyring = VaultKeyRing()
        self.keyring.personal_v4_key = self.personal_key
        self.keyring.vaults[42] = SodiumSecretCryptor(self.vault_key)
        self.keyring.vaults['42'] = self.keyring.vaults[42]

        self.cryptor = UnifiedCryptor(
            'secret', self.enc_salt, self.hmac_salt, keyring=self.keyring,
        )
        self.crypto_ctrl = CryptoController(self.cryptor)
        self.account_manager = AccountManager(self.runtime.config)
        self.transformer = BulkTransformer(
            storage=self.runtime.storage,
            crypto_controller=self.crypto_ctrl,
            account_manager=self.account_manager,
        )

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_v5_new_host_uses_content_and_sshconfigidentity_set(self):
        s = self.runtime.storage
        ident = s.save_dirty(
            Identity(label='', username='ubuntu', password='pw', is_visible=False)
        )
        cfg = s.save_dirty(SshConfig(port=2222, identity=ident))
        link = s.save_dirty(SshConfigIdentity(ssh_config=cfg, identity=ident))
        host = s.save_dirty(
            Host(label='prod', address='10.0.0.9', ssh_config=cfg)
        )
        kh = s.save_dirty(KnownHost(
            hostnames='[10.0.0.9]:2222',
            key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData1234567890',
        ))

        payload = self.transformer.to_payload({'last_synced': '2026-01-01T00:00:00Z'})

        # Empty sets omitted in v5 payload.
        self.assertNotIn('group_set', payload)
        self.assertNotIn('snippet_set', payload)
        self.assertNotIn('delete_sets', payload)

        # Host payload uses encrypted content + local_id + is_shared=False.
        self.assertEqual(len(payload['host_set']), 1)
        h_item = payload['host_set'][0]
        self.assertEqual(h_item['local_id'], host.id)
        self.assertNotIn('id', h_item)
        self.assertIs(h_item['is_shared'], False)
        self.assertEqual(h_item['ssh_config'], 'sshconfig_set/{}'.format(cfg.id))
        h_blob = _decrypt_v5_content(self.cryptor.sodium, h_item['content'])
        self.assertEqual(h_blob['version'], 1)
        self.assertEqual(h_blob['label'], 'prod')
        self.assertEqual(h_blob['address'], '10.0.0.9')

        # SshConfig omits `identity` relation on v5 push; link goes in sshconfigidentity_set.
        cfg_item = payload['sshconfig_set'][0]
        self.assertNotIn('identity', cfg_item)
        cfg_blob = _decrypt_v5_content(self.cryptor.sodium, cfg_item['content'])
        self.assertEqual(cfg_blob['port'], 2222)

        link_item = payload['sshconfigidentity_set'][0]
        self.assertEqual(link_item['local_id'], link.id)
        self.assertEqual(link_item['ssh_config'], 'sshconfig_set/{}'.format(cfg.id))
        self.assertEqual(link_item['identity'], 'identity_set/{}'.format(ident.id))

        # KnownHost encrypts hostnames + key inside v5 content.
        kh_item = payload['knownhost_set'][0]
        self.assertEqual(kh_item['local_id'], kh.id)
        kh_blob = _decrypt_v5_content(self.cryptor.sodium, kh_item['content'])
        self.assertEqual(kh_blob['hostnames'], '[10.0.0.9]:2222')
        self.assertIn('ssh-ed25519', kh_blob['key'])

    def test_v5_update_preserves_unknown_desktop_content_and_omits_local_id(self):
        # Pull an existing host carrying unknown Termius Desktop fields.
        raw_blob = {
            'version': 1,
            'label': 'old',
            'address': '10.0.0.1',
            'os_name': 'ubuntu',
            'icon': 'aws',
            'notes': 'keep-me',
        }
        enc = base64.b64encode(
            self.cryptor.sodium.encrypt(json.dumps(raw_blob))
        ).decode('ascii')
        self.transformer.to_model({
            'now': '2026-01-01T00:00:00Z',
            'host_set': [{
                'id': 501,
                'updated_at': '2026-01-01T00:00:00Z',
                'is_shared': False,
                'content': enc,
                'group': None,
                'ssh_config': None,
            }],
        })

        host = self.runtime.storage.get(Host, **{'remote_instance.id': 501})
        self.assertEqual(host.label, 'old')
        host.label = 'new-label'
        self.runtime.storage.save_dirty(host)

        payload = self.transformer.to_payload({'last_synced': '2026-01-01T00:00:00Z'})
        item = payload['host_set'][0]
        self.assertEqual(item['id'], 501)
        self.assertEqual(item['updated_at'], '2026-01-01T00:00:00Z')
        self.assertNotIn('local_id', item)

        pushed_blob = _decrypt_v5_content(self.cryptor.sodium, item['content'])
        self.assertEqual(pushed_blob['label'], 'new-label')
        self.assertEqual(pushed_blob['icon'], 'aws')
        self.assertEqual(pushed_blob['notes'], 'keep-me')

    def test_v5_shared_vault_entity_uses_vault_key_and_omits_is_shared(self):
        vault_sodium = self.keyring.vaults[42]
        enc = base64.b64encode(
            vault_sodium.encrypt(json.dumps({
                'version': 1, 'label': 'team-box', 'address': '10.1.1.1',
            }))
        ).decode('ascii')
        self.transformer.to_model({
            'now': '2026-01-01T00:00:00Z',
            'host_set': [{
                'id': 777,
                'updated_at': '2026-01-01T00:00:00Z',
                'is_shared': True,
                'encrypted_with': 42,
                'content': enc,
            }],
        })
        host = self.runtime.storage.get(Host, **{'remote_instance.id': 777})
        host.label = 'team-box-v2'
        self.runtime.storage.save_dirty(host)

        payload = self.transformer.to_payload({'last_synced': '2026-01-01T00:00:00Z'})
        item = payload['host_set'][0]
        self.assertEqual(item['encrypted_with'], 42)
        self.assertNotIn('is_shared', item)
        # Must decrypt with vault 42 key, NOT personal key.
        blob = _decrypt_v5_content(vault_sodium, item['content'])
        self.assertEqual(blob['label'], 'team-box-v2')

    def test_v5_missing_vault_key_refuses_to_encrypt(self):
        host = Host(
            label='orphan-team',
            address='10.2.2.2',
            remote_instance=RemoteInstance(
                id=888, state='updated', is_shared=True, encrypted_with=999,
            ),
        )
        self.runtime.storage.save_dirty(host)
        with self.assertRaises(CryptorException):
            self.transformer.to_payload({'last_synced': '2026-01-01T00:00:00Z'})

    def test_incremental_push_response_preserves_sshconfig_identity_and_group_sort(self):
        # Parent group already exists locally.
        parent = self.runtime.storage.save(Group(
            label='root-grp',
            remote_instance=RemoteInstance(id=10, state='synced'),
        ))
        ident = self.runtime.storage.save(Identity(
            label='id1', username='ops', is_visible=True,
            remote_instance=RemoteInstance(id=20, state='synced'),
        ))
        cfg = self.runtime.storage.save(SshConfig(
            port=22, identity=ident,
            remote_instance=RemoteInstance(id=30, state='synced'),
        ))
        self.runtime.storage.save(SshConfigIdentity(
            ssh_config=cfg, identity=ident,
            remote_instance=RemoteInstance(id=40, state='synced'),
        ))

        # Incremental response updates child group (whose parent is NOT in response)
        # and updates ssh_config (whose identity field is null in v5).
        child_enc = base64.b64encode(
            self.cryptor.sodium.encrypt(json.dumps({'version': 1, 'label': 'sub'}))
        ).decode('ascii')
        cfg_enc = base64.b64encode(
            self.cryptor.sodium.encrypt(json.dumps({'version': 1, 'port': 2200}))
        ).decode('ascii')

        self.transformer.to_model({
            'now': '2026-01-02T00:00:00Z',
            'group_set': [{
                'id': 11,
                'parent_group': {'id': 10},
                'content': child_enc,
            }],
            'sshconfig_set': [{
                'id': 30,
                'identity': None,
                'content': cfg_enc,
            }],
        })

        child = self.runtime.storage.get(Group, **{'remote_instance.id': 11})
        self.assertEqual(child.parent_group.id, parent.id)
        refreshed_cfg = self.runtime.storage.get(SshConfig, **{'remote_instance.id': 30})
        self.assertEqual(refreshed_cfg.port, 2200)
        self.assertIsNotNone(refreshed_cfg.identity)
        self.assertEqual(refreshed_cfg.identity.id, ident.id)

    def test_post_bulk_confirms_pushed_delete_sets_and_skips_noop(self):
        ctrl = ApiController(self.runtime.storage, self.runtime.config, self.cryptor)
        calls = []

        def fake_post(url, data):
            calls.append((url, data))
            return {'now': '2026-01-03T00:00:00Z'}

        ctrl.api.post = fake_post
        # No dirty changes -> skips HTTP POST.
        res = ctrl.post_bulk()
        self.assertTrue(res.get('skipped'))
        self.assertEqual(len(calls), 0)

        # Delete a remote KnownHost -> sends delete_sets and clears it after 200.
        kh = self.runtime.storage.save(KnownHost(
            hostnames='srv.local', key='ssh-ed25519 AAAA',
            remote_instance=RemoteInstance(id=99, state='synced'),
        ))
        self.runtime.storage.delete(kh)
        ctrl.post_bulk()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1]['delete_sets'], {'knownhost_set': [99]})

        # Second post_bulk has nothing left to send.
        res2 = ctrl.post_bulk()
        self.assertTrue(res2.get('skipped'))
        self.assertEqual(len(calls), 1)
