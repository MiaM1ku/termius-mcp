# -*- coding: utf-8 -*-
"""End-to-end tests for MCP vault CRUD, credentials, and host trust tools."""
import base64
from datetime import datetime, timezone
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from termius.cloud.client.sodium import SodiumSecretCryptor
from termius.core.exceptions import ApiError
from termius.core.models.terminal import (
    Group, Host, Identity, KnownHost, PFRule, Snippet, SshKey, Tag,
)
from termius.core.ssh_host_keys import HostKeyError, fingerprint_key_bytes
from termius.mcp.server import handle_rpc
from termius.mcp.tools import ToolError, call_tool
from termius.runtime import Runtime
from termius.vault import remember


class FakeTermiusCloud(object):
    """In-memory mock of Termius Cloud POST /api/v4/terminal/sync/."""

    def __init__(self):
        self.next_id = 1000
        self.requests = []
        self.fail_next = False

    def post(self, url, payload):
        self.requests.append((url, payload))
        if self.fail_next:
            self.fail_next = False
            raise ApiError('simulated server error', status=500)
        now = datetime.now(timezone.utc).isoformat()
        response = {'now': now}
        local_to_remote = {}
        # First pass: assign remote IDs to newly created items.
        for key, value in payload.items():
            if not isinstance(value, list):
                continue
            for item in value:
                if ('id' not in item or item['id'] is None) and 'local_id' in item:
                    self.next_id += 1
                    local_to_remote['{}/{}'.format(key, item['local_id'])] = self.next_id
        # Second pass: build response resolving set_name/local_id FKs to remote IDs.
        for key, value in payload.items():
            if key == 'last_synced':
                continue
            if key == 'delete_sets':
                response['deleted_sets'] = value
                continue
            if isinstance(value, list):
                out_items = []
                for item in value:
                    copy = {}
                    for fk, fv in item.items():
                        if isinstance(fv, str) and fv in local_to_remote:
                            copy[fk] = {'id': local_to_remote[fv]}
                        else:
                            copy[fk] = fv
                    if 'id' not in copy or copy['id'] is None:
                        ref = '{}/{}'.format(key, copy.get('local_id'))
                        copy['id'] = local_to_remote.get(ref) or self.next_id
                    copy['updated_at'] = now
                    out_items.append(copy)
                response[key] = out_items
        return response


class ToolsCrudTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.runtime = Runtime(directory_path=self.tmpdir.name)
        self.runtime.config.set('User', 'username', 'user@example.com')
        self.runtime.config.set('User', 'apikey', 'dev-token')
        self.runtime.config.set(
            'User', 'salt', base64.b64encode(b'12345678').decode('ascii')
        )
        self.runtime.config.set(
            'User', 'hmac_salt', base64.b64encode(b'87654321').decode('ascii')
        )
        self.runtime.config.set('User', 'encryption_schema', 'v5')
        self.runtime.config.set(
            'CloudSynchronization', 'last_synced',
            datetime.now(timezone.utc).isoformat(),
        )
        self.runtime.config.write()
        remember(self.runtime, 'vault-pass')

        self.cloud = FakeTermiusCloud()
        self.p_post = patch('termius.core.api.API.post', side_effect=self.cloud.post)
        self.p_get = patch('termius.core.api.API.get', return_value={})
        self.p_post.start()
        self.p_get.start()
        self.addCleanup(self.p_post.stop)
        self.addCleanup(self.p_get.stop)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _sodium(self):
        return SodiumSecretCryptor.from_password(
            'vault-pass', b'12345678', b'87654321'
        )

    def test_host_create_update_delete_and_credentials(self):
        # Create a reusable SSH key and group first.
        key_data, _ = call_tool(self.runtime, 'ssh_key', {
            'action': 'generate',
            'label': 'prod-ed25519',
            'key_type': 'ed25519',
        })
        self.assertTrue(key_data['ok'])
        self.assertTrue(key_data['public_key'].startswith('ssh-ed25519 '))
        self.assertNotIn('private_key', key_data)

        grp_data, _ = call_tool(self.runtime, 'group', {
            'action': 'create',
            'label': 'Production',
            'port': 2222,
        })
        self.assertTrue(grp_data['ok'])
        self.assertEqual(grp_data['label'], 'Production')

        # Create host with inline credentials, group, and tags.
        created, summary = call_tool(self.runtime, 'host_create', {
            'label': 'web-01',
            'address': '10.10.0.1',
            'port': 2200,
            'group': 'Production',
            'username': 'deploy',
            'password': 'super-secret-password',
            'ssh_key': 'prod-ed25519',
            'tags': ['prod', 'web'],
            'os_name': 'ubuntu',
        })
        self.assertTrue(created['ok'])
        self.assertEqual(created['label'], 'web-01')
        self.assertEqual(created['address'], '10.10.0.1')
        self.assertEqual(created['port'], 2200)
        self.assertEqual(created['group'], 'Production')
        self.assertEqual(created['username'], 'deploy')
        self.assertTrue(created['has_password'])
        self.assertEqual(created['ssh_key'], 'prod-ed25519')
        self.assertEqual(created['tags'], ['prod', 'web'])
        self.assertIsNotNone(created['remote_id'])
        self.assertNotIn('password', created)
        self.assertNotIn('super-secret-password', summary)

        # Verify v5 encrypted payload was sent to v4/terminal/sync/.
        url, last_payload = self.cloud.requests[-1]
        self.assertEqual(url, 'v4/terminal/sync/')
        self.assertIn('host_set', last_payload)
        self.assertIn('sshconfig_set', last_payload)
        self.assertIn('sshconfigidentity_set', last_payload)
        self.assertIn('identity_set', last_payload)
        self.assertIn('taghost_set', last_payload)

        # Filter hosts by group and tag.
        filtered, _ = call_tool(self.runtime, 'hosts', {
            'group': 'Production', 'tag': 'web',
        })
        self.assertEqual(filtered['count'], 1)

        # Update host address, port, and clear password.
        updated, _ = call_tool(self.runtime, 'host_update', {
            'name': 'web-01',
            'label': 'web-01-new',
            'address': '10.10.0.2',
            'port': 2222,
            'clear_password': True,
            'tags': ['prod'],
        })
        self.assertEqual(updated['label'], 'web-01-new')
        self.assertEqual(updated['address'], '10.10.0.2')
        self.assertEqual(updated['port'], 2222)
        self.assertFalse(updated['has_password'])
        self.assertEqual(updated['tags'], ['prod'])

        # Delete host -> sends delete_sets and removes from storage.
        deleted, _ = call_tool(self.runtime, 'host_delete', {'name': 'web-01-new'})
        self.assertTrue(deleted['ok'])
        self.assertEqual(len(self.runtime.storage.get_all(Host)), 0)
        _, del_payload = self.cloud.requests[-1]
        self.assertIn('host_set', del_payload['delete_sets'])

    def test_host_update_inline_does_not_mutate_shared_reusable_identity(self):
        # Create reusable identity & attach to two hosts.
        ident, _ = call_tool(self.runtime, 'identity', {
            'action': 'create',
            'label': 'shared-ops',
            'username': 'ops',
            'password': 'old',
        })
        call_tool(self.runtime, 'host_create', {
            'label': 'h1', 'address': '1.1.1.1', 'identity': 'shared-ops',
        })
        call_tool(self.runtime, 'host_create', {
            'label': 'h2', 'address': '2.2.2.2', 'identity': 'shared-ops',
        })

        # Override inline username on h1 only.
        h1, _ = call_tool(self.runtime, 'host_update', {
            'name': 'h1', 'username': 'custom-h1',
        })
        self.assertEqual(h1['username'], 'custom-h1')
        self.assertIsNone(h1['identity_label'])

        # h2 and reusable identity 'shared-ops' remain untouched!
        h2, _ = call_tool(self.runtime, 'host', {'name': 'h2'})
        self.assertEqual(h2['username'], 'ops')
        got_id, _ = call_tool(self.runtime, 'identity', {
            'action': 'get', 'name': ident['id'],
        })
        self.assertEqual(got_id['username'], 'ops')

        # Update reusable identity -> reflected on h2!
        call_tool(self.runtime, 'identity', {
            'action': 'update', 'name': 'shared-ops', 'username': 'ops2',
        })
        h2_after, _ = call_tool(self.runtime, 'host', {'name': 'h2'})
        self.assertEqual(h2_after['username'], 'ops2')

    def test_cloud_push_failure_rolls_back_local_storage(self):
        self.cloud.fail_next = True
        with self.assertRaises(ToolError) as caught:
            call_tool(self.runtime, 'host_create', {
                'label': 'rolled-back', 'address': '9.9.9.9',
            })
        self.assertEqual(caught.exception.code, 'sync_failed')
        self.assertEqual(self.runtime.storage.get_all(Host), [])

    def test_known_hosts_probe_trust_replace_remove_and_local_sync(self):
        # Generate two valid public keys.
        k1, _ = call_tool(self.runtime, 'ssh_key', {
            'action': 'generate', 'label': 'k1', 'key_type': 'ed25519',
        })
        k2, _ = call_tool(self.runtime, 'ssh_key', {
            'action': 'generate', 'label': 'k2', 'key_type': 'ed25519',
        })
        pub1 = k1['public_key']
        pub2 = k2['public_key']
        fp1 = k1['fingerprint']
        fp2 = k2['fingerprint']

        call_tool(self.runtime, 'host_create', {
            'label': 'db', 'address': '10.0.0.5', 'port': 2222, 'username': 'pg',
        })

        # Probe unknown host.
        fake_probe1 = {
            'endpoint': '[10.0.0.5]:2222',
            'address': '10.0.0.5',
            'port': 2222,
            'key_type': 'ssh-ed25519',
            'key': pub1,
            'fingerprint': fp1,
        }
        with patch('termius.mcp.tools_crud.probe_host_key', return_value=fake_probe1):
            probed, _ = call_tool(self.runtime, 'known_hosts', {
                'action': 'probe', 'name': 'db',
            })
        self.assertEqual(probed['status'], 'unknown')

        # Trust with wrong expected_fingerprint -> rejected!
        with patch('termius.mcp.tools_crud.probe_host_key', return_value=fake_probe1):
            with self.assertRaises(ToolError) as caught:
                call_tool(self.runtime, 'known_hosts', {
                    'action': 'trust', 'name': 'db', 'fetch': True,
                    'expected_fingerprint': 'SHA256:wrong',
                })
        self.assertEqual(caught.exception.code, 'fingerprint_mismatch')

        # Trust with matching expected_fingerprint + local sync.
        local_kh = os.path.join(self.tmpdir.name, 'local_known_hosts')
        with patch('termius.mcp.tools_crud.probe_host_key', return_value=fake_probe1):
            trusted, _ = call_tool(self.runtime, 'known_hosts', {
                'action': 'trust', 'name': 'db', 'fetch': True,
                'expected_fingerprint': fp1,
                'sync_local': True, 'local_path': local_kh,
            })
        self.assertTrue(trusted['ok'])
        self.assertTrue(trusted['created'])
        self.assertEqual(trusted['known_host']['hostnames'], '[10.0.0.5]:2222')
        self.assertEqual(trusted['local_sync']['added'], 1)

        # Host detail now reports known_host_trusted=True.
        detail, _ = call_tool(self.runtime, 'host', {'name': 'db'})
        self.assertTrue(detail['known_host_trusted'])
        self.assertEqual(detail['known_hosts'][0]['fingerprint'], fp1)

        # Probe again -> trusted!
        with patch('termius.mcp.tools_crud.probe_host_key', return_value=fake_probe1):
            probed2, _ = call_tool(self.runtime, 'known_hosts', {
                'action': 'probe', 'name': 'db',
            })
        self.assertEqual(probed2['status'], 'trusted')

        # Probe with rotated key -> mismatch!
        fake_probe2 = dict(fake_probe1, key=pub2, fingerprint=fp2)
        with patch('termius.mcp.tools_crud.probe_host_key', return_value=fake_probe2):
            probed3, _ = call_tool(self.runtime, 'known_hosts', {
                'action': 'probe', 'name': 'db',
            })
        self.assertEqual(probed3['status'], 'mismatch')

        # Replace trusted key.
        replaced, _ = call_tool(self.runtime, 'known_hosts', {
            'action': 'trust', 'name': 'db', 'key': pub2, 'replace': True,
        })
        self.assertEqual(replaced['replaced'], 1)
        self.assertEqual(replaced['known_host']['fingerprint'], fp2)

        # Export & import local known_hosts.
        export_path = os.path.join(self.tmpdir.name, 'exported_kh')
        exp, _ = call_tool(self.runtime, 'known_hosts', {
            'action': 'export_local', 'local_path': export_path,
        })
        self.assertEqual(exp['added'], 1)

        # Remove from cloud then import back from exported file!
        rem, _ = call_tool(self.runtime, 'known_hosts', {
            'action': 'remove', 'name': 'db',
        })
        self.assertEqual(rem['count'], 1)
        self.assertEqual(len(self.runtime.storage.get_all(KnownHost)), 0)

        imp, _ = call_tool(self.runtime, 'known_hosts', {
            'action': 'import_local', 'local_path': export_path,
        })
        self.assertEqual(imp['imported'], 1)
        self.assertEqual(len(self.runtime.storage.get_all(KnownHost)), 1)

    def test_exec_host_key_error_includes_details_in_mcp_rpc(self):
        call_tool(self.runtime, 'host_create', {
            'label': 'strict-box', 'address': '10.0.0.8', 'username': 'root',
            'strict_host_key_check': True,
        })
        err = HostKeyError(
            'ssh_host_key_unknown', 'Unknown host key',
            {'endpoint': '10.0.0.8', 'presented_fingerprint': 'SHA256:abc'},
        )
        with patch('termius.mcp.tools.run_host_command', side_effect=err):
            resp = handle_rpc(self.runtime, {
                'jsonrpc': '2.0', 'id': 9, 'method': 'tools/call',
                'params': {
                    'name': 'exec',
                    'arguments': {'name': 'strict-box', 'command': 'id'},
                },
            })
        self.assertTrue(resp['result']['isError'])
        sc = resp['result']['structuredContent']
        self.assertEqual(sc['code'], 'ssh_host_key_unknown')
        self.assertEqual(sc['details']['presented_fingerprint'], 'SHA256:abc')

    def test_snippet_tag_pf_rule_and_inventory_extensions(self):
        call_tool(self.runtime, 'host_create', {
            'label': 'jump', 'address': '10.0.0.7', 'username': 'ops',
        })
        snip, _ = call_tool(self.runtime, 'snippet', {
            'action': 'create', 'label': 'disk', 'script': 'df -h',
        })
        self.assertEqual(snip['script'], 'df -h')
        snip_u, _ = call_tool(self.runtime, 'snippet', {
            'action': 'update', 'name': 'disk', 'script': 'df -hT',
        })
        self.assertEqual(snip_u['script'], 'df -hT')

        call_tool(self.runtime, 'tag', {
            'action': 'assign', 'host': 'jump', 'label': 'bastion',
        })
        rule, _ = call_tool(self.runtime, 'pf_rule', {
            'action': 'create',
            'label': 'pg-tunnel',
            'host': 'jump',
            'pf_type': 'L',
            'local_port': 15432,
            'hostname': '127.0.0.1',
            'remote_port': 5432,
        })
        self.assertEqual(rule['pf_type'], 'Local Rule')
        self.assertEqual(rule['local_port'], 15432)

        for kind in ('groups', 'identities', 'keys', 'snippets',
                     'known_hosts', 'tags', 'pf_rules'):
            inv, _ = call_tool(self.runtime, 'inventory', {'kind': kind})
            self.assertEqual(inv['kind'], kind)

        # Unassign tag and delete snippet/pf_rule.
        call_tool(self.runtime, 'tag', {
            'action': 'unassign', 'host': 'jump', 'name': 'bastion',
        })
        call_tool(self.runtime, 'tag', {'action': 'delete', 'name': 'bastion'})
        call_tool(self.runtime, 'pf_rule', {'action': 'delete', 'name': 'pg-tunnel'})
        call_tool(self.runtime, 'snippet', {'action': 'delete', 'name': 'disk'})
        self.assertEqual(len(self.runtime.storage.get_all(PFRule)), 0)
        self.assertEqual(len(self.runtime.storage.get_all(Snippet)), 0)
        self.assertEqual(len(self.runtime.storage.get_all(Tag)), 0)

    def test_sync_direction_push_and_both(self):
        res, summary = call_tool(self.runtime, 'sync', {'direction': 'push'})
        self.assertEqual(res['direction'], 'push')
        self.assertIn('Pushed', summary)
        with patch('termius.mcp.tools.pull', return_value={'ok': True, 'last_synced': 'now', 'hosts': 0}):
            res2, summary2 = call_tool(self.runtime, 'sync', {'direction': 'both'})
        self.assertEqual(res2['direction'], 'both')
        self.assertIn('Synced', summary2)
