# -*- coding: utf-8 -*-
"""MCP write/management tools for hosts, known hosts, credentials, and vault."""
from __future__ import unicode_literals

from ..account.managers import AccountManager
from ..core.exceptions import ApiError, NotSignedIn
from ..core.models.terminal import (
    Group, Host, Identity, KnownHost, PFRule, Snippet, SshKey, Tag,
)
from ..core.ssh_command import render_command
from ..core.ssh_host_keys import (
    HostKeyError, collect_host_fingerprints, matching_known_hosts,
    normalize_hostname, parse_openssh_key, probe_host_key,
    write_local_known_hosts,
)
from ..core.ssh_merge import HostLookupError, find_host, get_merged_ssh_config
from ..sync import last_synced_raw
from ..vault import VaultPasswordRequired
from ..vault_ops import (
    VaultOpError, assign_tag, create_group, create_host, create_identity,
    create_pf_rule, create_snippet, create_ssh_key, create_tag, delete_group,
    delete_host, delete_identity, delete_pf_rule, delete_snippet,
    delete_ssh_key, delete_tag, find_group, find_identity, find_pf_rule,
    find_snippet, find_ssh_key, host_tags, import_local_known_hosts,
    remove_known_hosts, trust_known_host, unassign_tag, update_group,
    update_host, update_identity, update_pf_rule, update_snippet,
    update_ssh_key, update_tag, generate_ssh_key,
)


def _input_schema(properties=None, required=None):
    schema = {'type': 'object', 'properties': properties or {}}
    if required:
        schema['required'] = required
    return schema


def _tool(name, title, description, schema, hints):
    annotations = {'title': title}
    annotations.update(hints)
    return {
        'name': name,
        'title': title,
        'description': description,
        'inputSchema': schema,
        'outputSchema': {'type': 'object'},
        'annotations': annotations,
    }


_WRITE = {
    'readOnlyHint': False,
    'destructiveHint': False,
    'idempotentHint': False,
    'openWorldHint': True,
}
_DESTRUCTIVE = {
    'readOnlyHint': False,
    'destructiveHint': True,
    'idempotentHint': False,
    'openWorldHint': True,
}


_HOST_SSH_PROPERTIES = {
    'port': {
        'type': 'integer',
        'description': 'SSH port (1-65535, default 22 on create)',
    },
    'group': {
        'type': 'string',
        'description': 'Group numeric id or exact label (empty string clears on update)',
    },
    'identity': {
        'type': 'string',
        'description': (
            'Reusable keychain identity id or label (empty string clears). '
            'Mutually exclusive with inline username/password/ssh_key.'
        ),
    },
    'username': {
        'type': 'string',
        'description': 'Inline SSH username',
    },
    'password': {
        'type': 'string',
        'description': 'Inline SSH password (stored encrypted; never returned)',
    },
    'clear_password': {
        'type': 'boolean',
        'description': 'Clear stored inline password',
    },
    'ssh_key': {
        'type': 'string',
        'description': 'SSH key numeric id or exact label to attach inline (empty string clears)',
    },
    'clear_ssh_key': {
        'type': 'boolean',
        'description': 'Unlink inline SSH key',
    },
    'startup_snippet': {
        'type': 'string',
        'description': 'Startup snippet id or label (empty string clears)',
    },
    'agent_forwarding': {
        'type': 'boolean',
        'description': 'Enable SSH agent forwarding',
    },
    'strict_host_key_check': {
        'type': 'boolean',
        'description': 'Enforce Termius known_hosts verification on connect',
    },
    'use_ssh_key': {
        'type': 'boolean',
        'description': 'Prefer SSH key authentication',
    },
    'timeout': {
        'type': 'integer',
        'description': 'SSH connection timeout in seconds',
    },
    'keep_alive_packages': {
        'type': 'integer',
        'description': 'SSH keep-alive interval',
    },
    'use_mosh': {
        'type': 'boolean',
        'description': 'Enable Mosh',
    },
    'mosh_server_command': {
        'type': 'string',
        'description': 'Custom mosh-server command',
    },
    'env_variables': {
        'type': 'string',
        'description': 'SSH environment variables string',
    },
    'charset': {
        'type': 'string',
        'description': 'Terminal charset (e.g. utf-8)',
    },
    'color_scheme': {
        'type': 'string',
        'description': 'Terminal color scheme name',
    },
    'os_name': {
        'type': 'string',
        'description': 'Operating system label (e.g. linux, ubuntu, debian)',
    },
    'tags': {
        'type': 'array',
        'items': {'type': 'string'},
        'description': 'Tag labels to assign (missing tags are created automatically)',
    },
}


def _host_create_properties():
    props = {
        'label': {
            'type': 'string',
            'description': 'Host display label (defaults to address if omitted)',
        },
        'address': {
            'type': 'string',
            'description': 'Hostname or IP address (required)',
        },
    }
    props.update(_HOST_SSH_PROPERTIES)
    return props


def _host_update_properties():
    props = {
        'name': {
            'type': 'string',
            'description': 'Existing host numeric id or exact label (required)',
        },
        'label': {
            'type': 'string',
            'description': 'New host display label',
        },
        'address': {
            'type': 'string',
            'description': 'New hostname or IP address',
        },
    }
    props.update(_HOST_SSH_PROPERTIES)
    return props


def _group_properties():
    props = {
        'action': {
            'type': 'string',
            'enum': ['get', 'create', 'update', 'delete'],
            'description': 'Group operation',
        },
        'name': {
            'type': 'string',
            'description': 'Existing group numeric id or exact label (get/update/delete)',
        },
        'label': {
            'type': 'string',
            'description': 'Group display label (required for create)',
        },
        'parent_group': {
            'type': 'string',
            'description': 'Parent group id or label (empty string clears)',
        },
    }
    for key in (
        'port', 'identity', 'username', 'password', 'clear_password',
        'ssh_key', 'clear_ssh_key', 'startup_snippet', 'agent_forwarding',
        'strict_host_key_check', 'use_ssh_key', 'timeout',
        'keep_alive_packages', 'use_mosh', 'mosh_server_command',
        'env_variables', 'charset', 'color_scheme',
    ):
        props[key] = _HOST_SSH_PROPERTIES[key]
    return props


CRUD_TOOLS = [
    _tool(
        'host_create',
        'Create Host',
        (
            'Create a new host in Termius Cloud and push immediately. '
            'Supports SSH port, group, reusable keychain identity OR inline '
            'username/password/ssh_key, SSH options, and tags. Never returns '
            'passwords or private keys.'
        ),
        _input_schema(_host_create_properties(), ['address']),
        _WRITE,
    ),
    _tool(
        'host_update',
        'Update Host',
        (
            'Modify an existing Termius host (label, address, group, port, '
            'credentials, SSH settings, tags) and push to Termius Cloud. '
            'Untouched fields and desktop metadata are preserved. Pass '
            'identity to bind a keychain identity, or username/password/'
            'ssh_key to update inline host credentials. Never returns secrets.'
        ),
        _input_schema(_host_update_properties(), ['name']),
        _WRITE,
    ),
    _tool(
        'host_delete',
        'Delete Host',
        (
            'Delete a host (and its owned SSH config, inline identity, '
            'tag links, and port forwarding rules) from Termius Cloud.'
        ),
        _input_schema({
            'name': {
                'type': 'string',
                'description': 'Host numeric id or exact label',
            },
        }, ['name']),
        _DESTRUCTIVE,
    ),
    _tool(
        'known_hosts',
        'Sync Known Hosts (Host Trust)',
        (
            'Manage and synchronize trusted SSH host fingerprints in Termius '
            'Cloud (knownhost_set) and optionally local ~/.ssh/known_hosts. '
            'action=list lists cloud-synced known hosts; '
            'action=probe fetches a live server SSH host key without '
            'authenticating and compares it against Termius Cloud; '
            'action=trust records a host key into Termius Cloud (pass key, '
            'or fetch=true to probe and trust; optional expected_fingerprint '
            'to verify before trusting; replace=true overwrites conflicting '
            'keys; sync_local=true also updates ~/.ssh/known_hosts); '
            'action=remove deletes trusted keys from Termius Cloud; '
            'action=import_local imports ~/.ssh/known_hosts into Termius Cloud; '
            'action=export_local exports Termius Cloud known hosts into '
            '~/.ssh/known_hosts.'
        ),
        _input_schema({
            'action': {
                'type': 'string',
                'enum': [
                    'list', 'probe', 'trust', 'remove',
                    'import_local', 'export_local',
                ],
                'description': 'Known hosts operation',
            },
            'name': {
                'type': 'string',
                'description': 'Termius host numeric id or exact label (resolves address and port)',
            },
            'address': {
                'type': 'string',
                'description': 'SSH hostname or IP (alternative to name)',
            },
            'port': {
                'type': 'integer',
                'description': 'SSH port (default 22 when using address)',
            },
            'hostnames': {
                'type': 'string',
                'description': 'Explicit OpenSSH hostnames field (e.g. "host" or "[host]:2222")',
            },
            'id': {
                'type': 'integer',
                'description': 'Known host numeric id (for remove)',
            },
            'key': {
                'type': 'string',
                'description': 'OpenSSH public key "<key_type> <base64>" (for trust)',
            },
            'fetch': {
                'type': 'boolean',
                'description': 'Probe the live SSH server to obtain its public key (for trust)',
            },
            'expected_fingerprint': {
                'type': 'string',
                'description': 'Optional SHA256:... fingerprint that must match before trusting',
            },
            'replace': {
                'type': 'boolean',
                'description': 'Replace existing conflicting key(s) for the same hostnames (default false)',
            },
            'sync_local': {
                'type': 'boolean',
                'description': 'Also merge trusted key into local ~/.ssh/known_hosts (default false)',
            },
            'local_path': {
                'type': 'string',
                'description': 'Custom known_hosts file path (default ~/.ssh/known_hosts)',
            },
            'query': {
                'type': 'string',
                'description': 'Optional substring filter for list or import_local',
            },
            'timeout': {
                'type': 'integer',
                'description': 'Probe timeout in seconds (default 15)',
            },
        }, ['action']),
        _WRITE,
    ),
    _tool(
        'identity',
        'Manage Identities (Credentials)',
        (
            'Get, create, update, or delete reusable keychain identities '
            '(username, password, linked SSH key) in Termius Cloud. '
            'Can also update an inline identity by numeric id. Never returns '
            'passwords.'
        ),
        _input_schema({
            'action': {
                'type': 'string',
                'enum': ['get', 'create', 'update', 'delete'],
                'description': 'Identity operation',
            },
            'name': {
                'type': 'string',
                'description': 'Existing identity numeric id or exact label (get/update/delete)',
            },
            'label': {
                'type': 'string',
                'description': 'Identity label (required for create)',
            },
            'username': {
                'type': 'string',
                'description': 'SSH username',
            },
            'password': {
                'type': 'string',
                'description': 'SSH password (encrypted in vault; never returned)',
            },
            'clear_password': {
                'type': 'boolean',
                'description': 'Clear stored password on update',
            },
            'ssh_key': {
                'type': 'string',
                'description': 'SSH key id or label to link (empty string clears)',
            },
            'clear_ssh_key': {
                'type': 'boolean',
                'description': 'Unlink SSH key on update',
            },
        }, ['action']),
        _WRITE,
    ),
    _tool(
        'ssh_key',
        'Manage SSH Keys (Credentials)',
        (
            'Get, import/create, generate (Ed25519/RSA), update, or delete '
            'SSH keys in Termius Cloud. Never returns private keys or '
            'passphrases.'
        ),
        _input_schema({
            'action': {
                'type': 'string',
                'enum': ['get', 'create', 'generate', 'update', 'delete'],
                'description': 'SSH key operation',
            },
            'name': {
                'type': 'string',
                'description': 'Existing SSH key numeric id or exact label (get/update/delete)',
            },
            'label': {
                'type': 'string',
                'description': 'Key label (required for create/generate)',
            },
            'private_key': {
                'type': 'string',
                'description': 'PEM/OpenSSH private key text (for create/update)',
            },
            'public_key': {
                'type': 'string',
                'description': 'OpenSSH public key text (auto-derived if omitted on create)',
            },
            'passphrase': {
                'type': 'string',
                'description': 'Key passphrase (encrypted in vault; never returned)',
            },
            'clear_passphrase': {
                'type': 'boolean',
                'description': 'Clear stored passphrase on update',
            },
            'key_type': {
                'type': 'string',
                'enum': ['ed25519', 'rsa'],
                'description': 'Key algorithm for generate (default ed25519)',
            },
            'bits': {
                'type': 'integer',
                'description': 'RSA key size for generate: 2048, 3072, or 4096 (default 4096)',
            },
        }, ['action']),
        _WRITE,
    ),
    _tool(
        'group',
        'Manage Host Groups',
        (
            'Get, create, update, or delete host groups (including parent '
            'group nesting and inherited SSH config/credentials) in Termius '
            'Cloud.'
        ),
        _input_schema(_group_properties(), ['action']),
        _WRITE,
    ),
    _tool(
        'snippet',
        'Manage Snippets',
        (
            'Get, create, update, or delete command snippets in Termius Cloud.'
        ),
        _input_schema({
            'action': {
                'type': 'string',
                'enum': ['get', 'create', 'update', 'delete'],
                'description': 'Snippet operation',
            },
            'name': {
                'type': 'string',
                'description': 'Existing snippet numeric id or exact label (get/update/delete)',
            },
            'label': {
                'type': 'string',
                'description': 'Snippet label (required for create)',
            },
            'script': {
                'type': 'string',
                'description': 'Snippet command script text (required for create)',
            },
        }, ['action']),
        _WRITE,
    ),
    _tool(
        'tag',
        'Manage Tags',
        (
            'Create, rename, or delete tags, and assign or unassign tags on '
            'hosts in Termius Cloud.'
        ),
        _input_schema({
            'action': {
                'type': 'string',
                'enum': ['create', 'update', 'delete', 'assign', 'unassign'],
                'description': 'Tag operation',
            },
            'name': {
                'type': 'string',
                'description': 'Existing tag numeric id or exact label (update/delete/unassign)',
            },
            'label': {
                'type': 'string',
                'description': 'Tag label (required for create/update/assign)',
            },
            'host': {
                'type': 'string',
                'description': 'Host numeric id or exact label (for assign/unassign)',
            },
        }, ['action']),
        _WRITE,
    ),
    _tool(
        'pf_rule',
        'Manage Port Forwarding Rules',
        (
            'Get, create, update, or delete SSH port forwarding rules '
            '(Local, Remote, or Dynamic) in Termius Cloud.'
        ),
        _input_schema({
            'action': {
                'type': 'string',
                'enum': ['get', 'create', 'update', 'delete'],
                'description': 'Port forwarding rule operation',
            },
            'name': {
                'type': 'string',
                'description': 'Existing rule numeric id or exact label (get/update/delete)',
            },
            'label': {
                'type': 'string',
                'description': 'Rule label (required for create)',
            },
            'host': {
                'type': 'string',
                'description': 'Target Termius host id or label (required for create)',
            },
            'pf_type': {
                'type': 'string',
                'enum': [
                    'Local Rule', 'Remote Rule', 'Dynamic Rule',
                    'L', 'R', 'D', 'local', 'remote', 'dynamic',
                ],
                'description': 'Forwarding type (default Local Rule)',
            },
            'bound_address': {
                'type': 'string',
                'description': 'Bind address (default 127.0.0.1)',
            },
            'local_port': {
                'type': 'integer',
                'description': 'Local listen port (required for create)',
            },
            'hostname': {
                'type': 'string',
                'description': 'Destination hostname (required for Local/Remote)',
            },
            'remote_port': {
                'type': 'integer',
                'description': 'Destination port (required for Local/Remote)',
            },
        }, ['action']),
        _WRITE,
    ),
]


def _wrap_op(tool_error_cls, fn):
    try:
        return fn()
    except VaultOpError as exc:
        raise tool_error_cls(str(exc), code=exc.code)
    except NotSignedIn as exc:
        raise tool_error_cls(str(exc), code='not_signed_in')
    except VaultPasswordRequired as exc:
        raise tool_error_cls(str(exc), code='vault_password_required')
    except HostKeyError as exc:
        raise tool_error_cls(str(exc), code=exc.code, details=exc.details)
    except ApiError as exc:
        raise tool_error_cls(
            'Termius Cloud API error: {}'.format(exc), code='sync_failed'
        )
    except Exception as exc:  # pylint: disable=broad-except
        raise tool_error_cls(
            'Cloud operation failed: {}'.format(exc), code='sync_failed'
        )


def host_detail_dict(runtime, host):
    """Build non-secret host detail dict shared by host/create/update."""
    ssh_config = get_merged_ssh_config(host)
    identity = ssh_config.identity
    ssh_key = ssh_config.get_ssh_key()
    ssh_config['agent_forwarding'] = (
        ssh_config.agent_forwarding
        if ssh_config.agent_forwarding is not None
        else AccountManager(runtime.config).get_settings().get(
            'agent_forwarding'
        )
    )
    command = render_command(ssh_config, host.address)
    snippet = ssh_config.startup_snippet
    port = int(ssh_config.port or 22)
    matched_kh = matching_known_hosts(
        runtime.storage.get_all(KnownHost), host.address, port
    )
    return {
        'id': host.id,
        'remote_id': host.remote_instance.id if host.remote_instance else None,
        'label': host.label,
        'address': host.address,
        'group': getattr(host.group, 'label', None),
        'os_name': host.os_name or None,
        'tags': host_tags(runtime.storage, host.id),
        'port': ssh_config.port,
        'username': identity.username if identity else None,
        'has_password': bool(identity and identity.password),
        'identity_id': identity.id if identity else None,
        'identity_label': (
            identity.label if identity and identity.is_visible else None
        ),
        'ssh_key': ssh_key.label if ssh_key else None,
        'strict_host_key_check': ssh_config.strict_host_key_check,
        'use_ssh_key': ssh_config.use_ssh_key,
        'timeout': ssh_config.timeout,
        'keep_alive_packages': ssh_config.keep_alive_packages,
        'agent_forwarding': ssh_config.agent_forwarding,
        'startup_snippet': snippet.label if snippet else None,
        'known_host_trusted': bool(matched_kh),
        'known_hosts': [
            {
                'id': kh.id,
                'hostnames': kh.hostnames,
                'key_type': kh.key_type,
                'fingerprint': kh.fingerprint,
            }
            for kh in matched_kh
        ],
        'ssh_command': command,
    }


def known_host_row(kh):
    return {
        'id': kh.id,
        'remote_id': kh.remote_instance.id if kh.remote_instance else None,
        'hostnames': kh.hostnames,
        'key_type': kh.key_type,
        'fingerprint': kh.fingerprint,
        'key': kh.key,
        'marker': kh.marker or '',
        'comment': kh.comment or '',
        'is_shared': bool(
            kh.remote_instance and kh.remote_instance.is_shared
        ),
    }


def identity_row(ident):
    return {
        'id': ident.id,
        'remote_id': (
            ident.remote_instance.id if ident.remote_instance else None
        ),
        'label': ident.label,
        'username': ident.username,
        'has_password': bool(ident.password),
        'is_visible': bool(ident.is_visible),
        'ssh_key': ident.ssh_key.label if ident.ssh_key else None,
        'ssh_key_id': ident.ssh_key.id if ident.ssh_key else None,
    }


def ssh_key_row(key):
    fp = None
    if key.public_key:
        try:
            _, _, fp, _ = parse_openssh_key(key.public_key)
        except ValueError:
            fp = None
    return {
        'id': key.id,
        'remote_id': key.remote_instance.id if key.remote_instance else None,
        'label': key.label,
        'public_key': key.public_key or '',
        'fingerprint': fp,
        'has_private_key': bool(key.private_key),
        'has_passphrase': bool(key.passphrase),
    }


def group_row(runtime, group):
    ssh_config = group.ssh_config
    identity = ssh_config.identity if ssh_config else None
    host_count = sum(
        1 for h in runtime.storage.get_all(Host)
        if h.group and h.group.id == group.id
    )
    return {
        'id': group.id,
        'remote_id': (
            group.remote_instance.id if group.remote_instance else None
        ),
        'label': group.label,
        'parent_group': (
            group.parent_group.label if group.parent_group else None
        ),
        'parent_group_id': (
            group.parent_group.id if group.parent_group else None
        ),
        'host_count': host_count,
        'port': ssh_config.port if ssh_config else None,
        'username': identity.username if identity else None,
        'has_password': bool(identity and identity.password),
        'ssh_key': (
            identity.ssh_key.label
            if identity and identity.ssh_key else None
        ),
    }


def pf_rule_row(rule):
    return {
        'id': rule.id,
        'remote_id': (
            rule.remote_instance.id if rule.remote_instance else None
        ),
        'label': rule.label,
        'host': rule.host.label if rule.host else None,
        'host_id': rule.host.id if rule.host else None,
        'pf_type': rule.pf_type,
        'bound_address': rule.bound_address,
        'local_port': rule.local_port,
        'hostname': rule.hostname,
        'remote_port': rule.remote_port,
    }


def _bool_arg(arguments, key, default=False):
    if key not in arguments or arguments.get(key) is None:
        return default
    value = arguments.get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes')
    return bool(value)


def _resolve_endpoint(runtime, arguments, tool_error_cls):
    """Resolve ``(address, port, hostnames, host_obj)`` from arguments."""
    name = arguments.get('name')
    if name is not None and str(name).strip() != '':
        try:
            host = find_host(runtime.storage, name)
        except HostLookupError as exc:
            raise tool_error_cls(str(exc), code='host_not_found')
        cfg = get_merged_ssh_config(host)
        port = int(arguments.get('port') or cfg.port or 22)
        endpoint = normalize_hostname(host.address, port)
        return host.address, port, endpoint, host
    address = (arguments.get('address') or '').strip()
    if address:
        try:
            port = int(arguments.get('port') or 22)
        except (TypeError, ValueError):
            raise tool_error_cls(
                'port must be an integer', code='invalid_argument'
            )
        return address, port, normalize_hostname(address, port), None
    hostnames = (arguments.get('hostnames') or '').strip()
    if hostnames:
        return None, None, hostnames, None
    return None, None, None, None


def make_crud_handlers(tool_error_cls, auto_sync_fn):
    """Return dict of MCP handlers for all CRUD and known_hosts tools."""

    def handle_host_create(runtime, arguments):
        host = _wrap_op(
            tool_error_cls, lambda: create_host(runtime, arguments)
        )
        data = host_detail_dict(runtime, host)
        data['ok'] = True
        data['last_synced'] = last_synced_raw(runtime.config)
        summary = 'Created host {} ({}) and synced to Termius Cloud.'.format(
            host.label or host.address, host.address
        )
        return data, summary

    def handle_host_update(runtime, arguments):
        name = arguments.get('name')
        host = _wrap_op(
            tool_error_cls, lambda: update_host(runtime, name, arguments)
        )
        data = host_detail_dict(runtime, host)
        data['ok'] = True
        data['last_synced'] = last_synced_raw(runtime.config)
        summary = 'Updated host {} ({}) and synced to Termius Cloud.'.format(
            host.label or host.address, host.address
        )
        return data, summary

    def handle_host_delete(runtime, arguments):
        name = arguments.get('name')
        info = _wrap_op(tool_error_cls, lambda: delete_host(runtime, name))
        data = {
            'ok': True,
            'deleted': info,
            'last_synced': last_synced_raw(runtime.config),
        }
        summary = 'Deleted host {} ({}) from Termius Cloud.'.format(
            info.get('label') or info.get('address'), info.get('address')
        )
        return data, summary

    def handle_known_hosts(runtime, arguments):
        action = (arguments.get('action') or '').strip().lower()
        if action == 'list':
            auto_sync_fn(runtime)
            all_kh = list(runtime.storage.get_all(KnownHost))
            address, port, hostnames, _ = _resolve_endpoint(
                runtime, arguments, tool_error_cls
            )
            if address:
                filtered = matching_known_hosts(all_kh, address, port)
            elif hostnames:
                filtered = [
                    kh for kh in all_kh
                    if (kh.hostnames or '').strip().lower() == hostnames.lower()
                ]
            else:
                filtered = all_kh
            query = (arguments.get('query') or '').strip().lower()
            if query:
                filtered = [
                    kh for kh in filtered
                    if query in (kh.hostnames or '').lower()
                    or query in (kh.fingerprint or '').lower()
                    or query in (kh.key_type or '').lower()
                ]
            rows = [known_host_row(kh) for kh in filtered]
            return (
                {'action': 'list', 'known_hosts': rows, 'count': len(rows)},
                '{} known host(s).'.format(len(rows)),
            )

        if action == 'probe':
            auto_sync_fn(runtime)
            address, port, _, host_obj = _resolve_endpoint(
                runtime, arguments, tool_error_cls
            )
            if not address:
                raise tool_error_cls(
                    'name or address is required for probe',
                    code='invalid_argument',
                )
            try:
                timeout = int(arguments.get('timeout') or 15)
            except (TypeError, ValueError):
                raise tool_error_cls(
                    'timeout must be an integer', code='invalid_argument'
                )
            probed = _wrap_op(
                tool_error_cls,
                lambda: probe_host_key(address, port, timeout=timeout),
            )
            all_kh = list(runtime.storage.get_all(KnownHost))
            trusted, revoked = collect_host_fingerprints(all_kh, address, port)
            fp = probed['fingerprint']
            if fp in revoked:
                status = 'revoked'
            elif fp in trusted:
                status = 'trusted'
            elif trusted:
                status = 'mismatch'
            else:
                status = 'unknown'
            data = {
                'action': 'probe',
                'status': status,
                'host': host_obj.label if host_obj else None,
                'endpoint': probed['endpoint'],
                'address': address,
                'port': port,
                'presented': probed,
                'recorded_fingerprints': sorted(trusted),
                'revoked_fingerprints': sorted(revoked),
            }
            summary = 'Probe {}: {} ({} {}).'.format(
                probed['endpoint'], status, probed['key_type'], fp
            )
            return data, summary

        if action == 'trust':
            auto_sync_fn(runtime)
            address, port, endpoint, host_obj = _resolve_endpoint(
                runtime, arguments, tool_error_cls
            )
            hostnames = (arguments.get('hostnames') or '').strip() or endpoint
            if not hostnames:
                raise tool_error_cls(
                    'name, address, or hostnames is required for trust',
                    code='invalid_argument',
                )
            key_text = (arguments.get('key') or '').strip()
            fetch = _bool_arg(arguments, 'fetch', False)
            if not key_text:
                if not fetch:
                    raise tool_error_cls(
                        'Pass key or set fetch=true to probe and trust',
                        code='invalid_argument',
                    )
                if not address:
                    raise tool_error_cls(
                        'name or address is required when fetch=true',
                        code='invalid_argument',
                    )
                try:
                    timeout = int(arguments.get('timeout') or 15)
                except (TypeError, ValueError):
                    raise tool_error_cls(
                        'timeout must be an integer', code='invalid_argument'
                    )
                probed = _wrap_op(
                    tool_error_cls,
                    lambda: probe_host_key(address, port, timeout=timeout),
                )
                key_text = probed['key']

            try:
                _, _, actual_fp, _ = parse_openssh_key(key_text)
            except ValueError as exc:
                raise tool_error_cls(str(exc), code='invalid_argument')

            expected_fp = (arguments.get('expected_fingerprint') or '').strip()
            if expected_fp and expected_fp != actual_fp:
                raise tool_error_cls(
                    'Fingerprint mismatch: expected {}, got {}. '
                    'Refusing to trust.'.format(expected_fp, actual_fp),
                    code='fingerprint_mismatch',
                    details={
                        'expected_fingerprint': expected_fp,
                        'actual_fingerprint': actual_fp,
                    },
                )

            replace = _bool_arg(arguments, 'replace', False)
            is_shared = bool(
                host_obj and host_obj.remote_instance
                and host_obj.remote_instance.is_shared
            )
            encrypted_with = (
                host_obj.remote_instance.encrypted_with
                if is_shared else None
            )
            kh, meta = _wrap_op(
                tool_error_cls,
                lambda: trust_known_host(
                    runtime,
                    hostnames=hostnames,
                    key=key_text,
                    replace=replace,
                    is_shared=is_shared,
                    encrypted_with=encrypted_with,
                ),
            )
            local_sync_info = None
            if _bool_arg(arguments, 'sync_local', False):
                path_str, added, _ = write_local_known_hosts(
                    [kh], path=arguments.get('local_path')
                )
                local_sync_info = {'path': path_str, 'added': added}

            data = {
                'ok': True,
                'action': 'trust',
                'known_host': known_host_row(kh),
                'created': meta['created'],
                'replaced': meta['replaced'],
                'local_sync': local_sync_info,
                'last_synced': last_synced_raw(runtime.config),
            }
            verb = 'Trusted' if meta['created'] else 'Already trusted'
            summary = '{} {} ({}) in Termius Cloud.'.format(
                verb, kh.hostnames, kh.fingerprint
            )
            return data, summary

        if action == 'remove':
            auto_sync_fn(runtime)
            kh_id = arguments.get('id')
            _, _, endpoint, _ = _resolve_endpoint(
                runtime, arguments, tool_error_cls
            )
            hostnames = (arguments.get('hostnames') or '').strip() or endpoint
            removed = _wrap_op(
                tool_error_cls,
                lambda: remove_known_hosts(
                    runtime, known_host_id=kh_id, hostnames=hostnames
                ),
            )
            data = {
                'ok': True,
                'action': 'remove',
                'removed': removed,
                'count': len(removed),
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Removed {} known host(s) from Termius Cloud.'.format(
                len(removed)
            )

        if action == 'import_local':
            result = _wrap_op(
                tool_error_cls,
                lambda: import_local_known_hosts(
                    runtime,
                    path=arguments.get('local_path'),
                    host_filter=arguments.get('query'),
                ),
            )
            data = {
                'ok': True,
                'action': 'import_local',
                'imported': result['imported'],
                'skipped': result['skipped'],
                'entries': result['entries'],
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Imported {} known host(s) ({} skipped).'.format(
                result['imported'], result['skipped']
            )

        if action == 'export_local':
            auto_sync_fn(runtime)
            all_kh = list(runtime.storage.get_all(KnownHost))
            query = (arguments.get('query') or '').strip().lower()
            if query:
                all_kh = [
                    kh for kh in all_kh
                    if query in (kh.hostnames or '').lower()
                ]
            path_str, added, total = write_local_known_hosts(
                all_kh, path=arguments.get('local_path')
            )
            data = {
                'ok': True,
                'action': 'export_local',
                'path': path_str,
                'added': added,
                'total_cloud_entries': total,
            }
            return data, 'Exported {} new known host(s) to {}.'.format(
                added, path_str
            )

        raise tool_error_cls(
            'action must be list, probe, trust, remove, import_local, '
            'or export_local',
            code='invalid_argument',
        )

    def handle_identity(runtime, arguments):
        action = (arguments.get('action') or '').strip().lower()
        if action == 'get':
            auto_sync_fn(runtime)
            ident = _wrap_op(
                tool_error_cls,
                lambda: find_identity(runtime.storage, arguments.get('name')),
            )
            data = identity_row(ident)
            return data, 'Identity {} ({}).'.format(
                ident.label or ident.id, ident.username or 'no username'
            )
        if action == 'create':
            ident = _wrap_op(
                tool_error_cls, lambda: create_identity(runtime, arguments)
            )
            data = identity_row(ident)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Created identity {} and synced to Termius Cloud.'.format(
                ident.label
            )
        if action == 'update':
            ident = _wrap_op(
                tool_error_cls,
                lambda: update_identity(
                    runtime, arguments.get('name'), arguments
                ),
            )
            data = identity_row(ident)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Updated identity {} and synced to Termius Cloud.'.format(
                ident.label or ident.id
            )
        if action == 'delete':
            info = _wrap_op(
                tool_error_cls,
                lambda: delete_identity(runtime, arguments.get('name')),
            )
            data = {
                'ok': True,
                'deleted': info,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Deleted identity {} from Termius Cloud.'.format(
                info.get('label') or info.get('id')
            )
        raise tool_error_cls(
            'action must be get, create, update, or delete',
            code='invalid_argument',
        )

    def handle_ssh_key(runtime, arguments):
        action = (arguments.get('action') or '').strip().lower()
        if action == 'get':
            auto_sync_fn(runtime)
            key = _wrap_op(
                tool_error_cls,
                lambda: find_ssh_key(runtime.storage, arguments.get('name')),
            )
            data = ssh_key_row(key)
            return data, 'SSH key {}.'.format(key.label or key.id)
        if action == 'create':
            key = _wrap_op(
                tool_error_cls, lambda: create_ssh_key(runtime, arguments)
            )
            data = ssh_key_row(key)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Created SSH key {} and synced to Termius Cloud.'.format(
                key.label
            )
        if action == 'generate':
            key = _wrap_op(
                tool_error_cls,
                lambda: generate_ssh_key(
                    runtime,
                    label=arguments.get('label'),
                    key_type=arguments.get('key_type') or 'ed25519',
                    bits=arguments.get('bits') or 4096,
                    passphrase=arguments.get('passphrase') or '',
                ),
            )
            data = ssh_key_row(key)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Generated SSH key {} and synced to Termius Cloud.'.format(
                key.label
            )
        if action == 'update':
            key = _wrap_op(
                tool_error_cls,
                lambda: update_ssh_key(
                    runtime, arguments.get('name'), arguments
                ),
            )
            data = ssh_key_row(key)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Updated SSH key {} and synced to Termius Cloud.'.format(
                key.label or key.id
            )
        if action == 'delete':
            info = _wrap_op(
                tool_error_cls,
                lambda: delete_ssh_key(runtime, arguments.get('name')),
            )
            data = {
                'ok': True,
                'deleted': info,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Deleted SSH key {} from Termius Cloud.'.format(
                info.get('label') or info.get('id')
            )
        raise tool_error_cls(
            'action must be get, create, generate, update, or delete',
            code='invalid_argument',
        )

    def handle_group(runtime, arguments):
        action = (arguments.get('action') or '').strip().lower()
        if action == 'get':
            auto_sync_fn(runtime)
            grp = _wrap_op(
                tool_error_cls,
                lambda: find_group(runtime.storage, arguments.get('name')),
            )
            data = group_row(runtime, grp)
            return data, 'Group {}.'.format(grp.label)
        if action == 'create':
            grp = _wrap_op(
                tool_error_cls, lambda: create_group(runtime, arguments)
            )
            data = group_row(runtime, grp)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Created group {} and synced to Termius Cloud.'.format(
                grp.label
            )
        if action == 'update':
            grp = _wrap_op(
                tool_error_cls,
                lambda: update_group(
                    runtime, arguments.get('name'), arguments
                ),
            )
            data = group_row(runtime, grp)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Updated group {} and synced to Termius Cloud.'.format(
                grp.label
            )
        if action == 'delete':
            info = _wrap_op(
                tool_error_cls,
                lambda: delete_group(runtime, arguments.get('name')),
            )
            data = {
                'ok': True,
                'deleted': info,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Deleted group {} from Termius Cloud.'.format(
                info.get('label') or info.get('id')
            )
        raise tool_error_cls(
            'action must be get, create, update, or delete',
            code='invalid_argument',
        )

    def handle_snippet(runtime, arguments):
        action = (arguments.get('action') or '').strip().lower()
        if action == 'get':
            auto_sync_fn(runtime)
            snip = _wrap_op(
                tool_error_cls,
                lambda: find_snippet(runtime.storage, arguments.get('name')),
            )
            data = {
                'id': snip.id,
                'remote_id': (
                    snip.remote_instance.id if snip.remote_instance else None
                ),
                'label': snip.label,
                'script': snip.script,
            }
            return data, 'Snippet {}.'.format(snip.label)
        if action == 'create':
            snip = _wrap_op(
                tool_error_cls, lambda: create_snippet(runtime, arguments)
            )
            data = {
                'ok': True,
                'id': snip.id,
                'remote_id': (
                    snip.remote_instance.id if snip.remote_instance else None
                ),
                'label': snip.label,
                'script': snip.script,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Created snippet {} and synced to Termius Cloud.'.format(
                snip.label
            )
        if action == 'update':
            snip = _wrap_op(
                tool_error_cls,
                lambda: update_snippet(
                    runtime, arguments.get('name'), arguments
                ),
            )
            data = {
                'ok': True,
                'id': snip.id,
                'remote_id': (
                    snip.remote_instance.id if snip.remote_instance else None
                ),
                'label': snip.label,
                'script': snip.script,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Updated snippet {} and synced to Termius Cloud.'.format(
                snip.label
            )
        if action == 'delete':
            info = _wrap_op(
                tool_error_cls,
                lambda: delete_snippet(runtime, arguments.get('name')),
            )
            data = {
                'ok': True,
                'deleted': info,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Deleted snippet {} from Termius Cloud.'.format(
                info.get('label') or info.get('id')
            )
        raise tool_error_cls(
            'action must be get, create, update, or delete',
            code='invalid_argument',
        )

    def handle_tag(runtime, arguments):
        action = (arguments.get('action') or '').strip().lower()
        if action == 'create':
            tag = _wrap_op(
                tool_error_cls,
                lambda: create_tag(runtime, arguments.get('label')),
            )
            data = {
                'ok': True,
                'id': tag.id,
                'remote_id': (
                    tag.remote_instance.id if tag.remote_instance else None
                ),
                'label': tag.label,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Created tag {}.'.format(tag.label)
        if action == 'update':
            tag = _wrap_op(
                tool_error_cls,
                lambda: update_tag(
                    runtime, arguments.get('name'), arguments.get('label')
                ),
            )
            data = {
                'ok': True,
                'id': tag.id,
                'remote_id': (
                    tag.remote_instance.id if tag.remote_instance else None
                ),
                'label': tag.label,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Updated tag {}.'.format(tag.label)
        if action == 'delete':
            info = _wrap_op(
                tool_error_cls,
                lambda: delete_tag(runtime, arguments.get('name')),
            )
            data = {
                'ok': True,
                'deleted': info,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Deleted tag {}.'.format(
                info.get('label') or info.get('id')
            )
        if action == 'assign':
            label = arguments.get('label') or arguments.get('name')
            res = _wrap_op(
                tool_error_cls,
                lambda: assign_tag(runtime, arguments.get('host'), label),
            )
            res['ok'] = True
            res['last_synced'] = last_synced_raw(runtime.config)
            return res, 'Assigned tag {} to host {}.'.format(
                label, arguments.get('host')
            )
        if action == 'unassign':
            tag_ref = arguments.get('name') or arguments.get('label')
            res = _wrap_op(
                tool_error_cls,
                lambda: unassign_tag(runtime, arguments.get('host'), tag_ref),
            )
            res['ok'] = True
            res['last_synced'] = last_synced_raw(runtime.config)
            return res, 'Unassigned tag {} from host {}.'.format(
                tag_ref, arguments.get('host')
            )
        raise tool_error_cls(
            'action must be create, update, delete, assign, or unassign',
            code='invalid_argument',
        )

    def handle_pf_rule(runtime, arguments):
        action = (arguments.get('action') or '').strip().lower()
        if action == 'get':
            auto_sync_fn(runtime)
            rule = _wrap_op(
                tool_error_cls,
                lambda: find_pf_rule(runtime.storage, arguments.get('name')),
            )
            data = pf_rule_row(rule)
            return data, 'Port forwarding rule {}.'.format(rule.label)
        if action == 'create':
            rule = _wrap_op(
                tool_error_cls, lambda: create_pf_rule(runtime, arguments)
            )
            data = pf_rule_row(rule)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Created port forwarding rule {} and synced.'.format(
                rule.label
            )
        if action == 'update':
            rule = _wrap_op(
                tool_error_cls,
                lambda: update_pf_rule(
                    runtime, arguments.get('name'), arguments
                ),
            )
            data = pf_rule_row(rule)
            data['ok'] = True
            data['last_synced'] = last_synced_raw(runtime.config)
            return data, 'Updated port forwarding rule {} and synced.'.format(
                rule.label
            )
        if action == 'delete':
            info = _wrap_op(
                tool_error_cls,
                lambda: delete_pf_rule(runtime, arguments.get('name')),
            )
            data = {
                'ok': True,
                'deleted': info,
                'last_synced': last_synced_raw(runtime.config),
            }
            return data, 'Deleted port forwarding rule {}.'.format(
                info.get('label') or info.get('id')
            )
        raise tool_error_cls(
            'action must be get, create, update, or delete',
            code='invalid_argument',
        )

    return {
        'host_create': handle_host_create,
        'host_update': handle_host_update,
        'host_delete': handle_host_delete,
        'known_hosts': handle_known_hosts,
        'identity': handle_identity,
        'ssh_key': handle_ssh_key,
        'group': handle_group,
        'snippet': handle_snippet,
        'tag': handle_tag,
        'pf_rule': handle_pf_rule,
    }
