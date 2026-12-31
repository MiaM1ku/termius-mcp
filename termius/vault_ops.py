# -*- coding: utf-8 -*-
"""CRUD operations on Termius vault entities with atomic Cloud push."""
from __future__ import unicode_literals

from io import StringIO

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
import paramiko

from .core.exceptions import DoesNotExistException, TooManyEntriesException
from .core.models.base import RemoteInstance
from .core.models.terminal import (
    Group, Host, Identity, KnownHost, PFRule, SharedSshConfigIdentity,
    Snippet, SshConfig, SshConfigIdentity, SshKey, Tag, TagHost,
)
from .core.ssh_host_keys import (
    parse_openssh_key, read_local_known_hosts,
)
from .core.ssh_merge import HostLookupError, find_host
from .sync import sync_mutation


class VaultOpError(Exception):
    """Validation or lookup error during a vault write operation."""

    def __init__(self, message, code='invalid_argument'):
        super(VaultOpError, self).__init__(message)
        self.code = code


PF_TYPE_ALIASES = {
    'l': 'Local Rule',
    'local': 'Local Rule',
    'local rule': 'Local Rule',
    'r': 'Remote Rule',
    'remote': 'Remote Rule',
    'remote rule': 'Remote Rule',
    'd': 'Dynamic Rule',
    'dynamic': 'Dynamic Rule',
    'dynamic rule': 'Dynamic Rule',
}

SSH_CONFIG_BOOL_FIELDS = (
    'agent_forwarding', 'strict_host_key_check', 'use_ssh_key',
    'use_mosh', 'cursor_blink',
)
SSH_CONFIG_INT_FIELDS = ('port', 'timeout', 'keep_alive_packages')
SSH_CONFIG_STR_FIELDS = (
    'charset', 'color_scheme', 'font_size',
    'mosh_server_command', 'env_variables',
)


def _as_int_or_none(value, field_name):
    if value is None or value == '':
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise VaultOpError(
            '{} must be an integer'.format(field_name),
            code='invalid_argument',
        )


def _as_bool_or_none(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ('1', 'true', 'yes'):
            return True
        if low in ('0', 'false', 'no'):
            return False
    return bool(value)


def _find_entity(storage, model_class, name, kind, visible_only=False):
    if name is None or str(name).strip() == '':
        raise VaultOpError(
            '{} id or label is required'.format(kind),
            code='invalid_argument',
        )
    text = str(name).strip()
    try:
        numeric_id = int(text)
    except (TypeError, ValueError):
        numeric_id = None

    if numeric_id is not None:
        try:
            return storage.get_single_by_id(model_class, numeric_id)
        except DoesNotExistException:
            pass

    matches = [
        item for item in storage.get_all(model_class)
        if (item.label or '') == text
        and (not visible_only or bool(getattr(item, 'is_visible', False)))
    ]
    if not matches:
        raise VaultOpError(
            '{} not found: {}'.format(kind, text),
            code='{}_not_found'.format(kind.lower().replace(' ', '_')),
        )
    if len(matches) > 1:
        raise VaultOpError(
            'Multiple {}s match "{}". Use the numeric id.'.format(
                kind.lower(), text
            ),
            code='{}_not_found'.format(kind.lower().replace(' ', '_')),
        )
    return matches[0]


def find_group(storage, name):
    return _find_entity(storage, Group, name, 'Group')


def find_identity(storage, name, visible_only=False):
    return _find_entity(
        storage, Identity, name, 'Identity', visible_only=visible_only
    )


def find_ssh_key(storage, name):
    return _find_entity(storage, SshKey, name, 'SSH key')


def find_snippet(storage, name):
    return _find_entity(storage, Snippet, name, 'Snippet')


def find_tag(storage, name):
    return _find_entity(storage, Tag, name, 'Tag')


def find_pf_rule(storage, name):
    return _find_entity(storage, PFRule, name, 'Port forwarding rule')


def find_known_host(storage, identifier):
    kh_id = _as_int_or_none(identifier, 'id')
    if kh_id is None:
        raise VaultOpError('Known host numeric id is required')
    try:
        return storage.get_single_by_id(KnownHost, kh_id)
    except DoesNotExistException:
        raise VaultOpError(
            'Known host not found: {}'.format(identifier),
            code='known_host_not_found',
        )


def _vault_meta(entity):
    """Extract ``(is_shared, encrypted_with)`` from an entity's remote meta."""
    remote = getattr(entity, 'remote_instance', None)
    if not remote:
        return False, None
    return bool(remote.is_shared), remote.encrypted_with


def _attach_vault_meta(model, is_shared, encrypted_with):
    if not is_shared and encrypted_with is None:
        return
    if model.remote_instance is None:
        model.remote_instance = RemoteInstance(
            id=None, state='created',
            is_shared=bool(is_shared), encrypted_with=encrypted_with,
        )
    else:
        model.remote_instance.is_shared = bool(is_shared)
        model.remote_instance.encrypted_with = encrypted_with


def _find_config_identity_links(storage, ssh_config_id):
    personal = [
        link for link in storage.get_all(SshConfigIdentity)
        if link.ssh_config and link.ssh_config.id == ssh_config_id
    ]
    shared = [
        link for link in storage.get_all(SharedSshConfigIdentity)
        if link.ssh_config and link.ssh_config.id == ssh_config_id
    ]
    return personal, shared


def _set_ssh_config_identity_link(storage, ssh_config, identity,
                                  is_shared=False, encrypted_with=None,
                                  credentials_mode=None):
    """Keep SshConfigIdentity / SharedSshConfigIdentity aligned with Termius."""
    personal_links, shared_links = _find_config_identity_links(
        storage, ssh_config.id
    )
    if identity is None:
        for link in personal_links + shared_links:
            storage.delete(link)
        return

    use_shared = (
        bool(is_shared)
        and encrypted_with is not None
        and credentials_mode == 'credentials_sharing'
    )
    if use_shared:
        for link in personal_links:
            storage.delete(link)
        if shared_links:
            link = shared_links[0]
            link.identity = identity
            _attach_vault_meta(link, True, encrypted_with)
            storage.save_dirty(link)
            for extra in shared_links[1:]:
                storage.delete(extra)
        else:
            link = SharedSshConfigIdentity(
                ssh_config=ssh_config, identity=identity,
            )
            _attach_vault_meta(link, True, encrypted_with)
            storage.save_dirty(link)
    else:
        for link in shared_links:
            storage.delete(link)
        if personal_links:
            link = personal_links[0]
            link.identity = identity
            storage.save_dirty(link)
            for extra in personal_links[1:]:
                storage.delete(extra)
        else:
            link = SshConfigIdentity(
                ssh_config=ssh_config, identity=identity,
            )
            storage.save_dirty(link)


def _delete_ssh_config_and_owned(storage, ssh_config):
    if not ssh_config:
        return
    personal_links, shared_links = _find_config_identity_links(
        storage, ssh_config.id
    )
    for link in personal_links + shared_links:
        storage.delete(link)
    ident = ssh_config.identity
    if ident and not ident.is_visible:
        # Remove invisible host-owned identity if no other config points to it.
        other_refs = [
            cfg for cfg in storage.get_all(SshConfig)
            if cfg.id != ssh_config.id
            and cfg.identity and cfg.identity.id == ident.id
        ]
        if not other_refs:
            storage.delete(ident)
    storage.delete(ssh_config)


def _has_ssh_config_params(params):
    ssh_keys = (
        set(SSH_CONFIG_BOOL_FIELDS)
        | set(SSH_CONFIG_INT_FIELDS)
        | set(SSH_CONFIG_STR_FIELDS)
        | {
            'identity', 'username', 'password', 'ssh_key',
            'clear_password', 'clear_ssh_key', 'startup_snippet',
        }
    )
    return any(key in params for key in ssh_keys)


def _apply_ssh_config_params(storage, owner, params):
    """Create or update ``owner.ssh_config`` + credentials from ``params``."""
    is_shared, encrypted_with = _vault_meta(owner)
    credentials_mode = getattr(owner, 'credentials_mode', None)
    ssh_config = owner.ssh_config
    if ssh_config is None:
        ssh_config = SshConfig()
        _attach_vault_meta(ssh_config, is_shared, encrypted_with)

    for field in SSH_CONFIG_INT_FIELDS:
        if field in params:
            val = _as_int_or_none(params.get(field), field)
            if field == 'port' and val is not None and not (1 <= val <= 65535):
                raise VaultOpError('port must be between 1 and 65535')
            setattr(ssh_config, field, val)

    for field in SSH_CONFIG_BOOL_FIELDS:
        if field in params:
            setattr(ssh_config, field, _as_bool_or_none(params.get(field)))

    for field in SSH_CONFIG_STR_FIELDS:
        if field in params:
            val = params.get(field)
            setattr(ssh_config, field, None if val == '' else val)

    if 'startup_snippet' in params:
        raw_snip = params.get('startup_snippet')
        if raw_snip is None or str(raw_snip).strip() == '':
            ssh_config.startup_snippet = None
        else:
            ssh_config.startup_snippet = find_snippet(storage, raw_snip)

    # Credentials handling:
    # 1. Explicit reusable `identity` id/label (or "" to clear)
    # 2. Inline `username` / `password` / `ssh_key` / `clear_password` / `clear_ssh_key`
    old_identity = ssh_config.identity
    inline_keys = (
        'username', 'password', 'ssh_key', 'clear_password', 'clear_ssh_key',
    )
    has_inline = any(key in params for key in inline_keys)
    identity_changed = False

    if 'identity' in params and has_inline:
        raise VaultOpError(
            'Pass either identity OR inline username/password/ssh_key, '
            'not both in the same call.'
        )

    if 'identity' in params:
        raw_ident = params.get('identity')
        if raw_ident is None or str(raw_ident).strip() == '':
            new_identity = None
        else:
            new_identity = find_identity(storage, raw_ident, visible_only=True)
        ssh_config.identity = new_identity
        identity_changed = True
        if (
            old_identity
            and not old_identity.is_visible
            and (new_identity is None or new_identity.id != old_identity.id)
        ):
            storage.delete(old_identity)
    elif has_inline:
        if old_identity and not old_identity.is_visible:
            ident = old_identity
        else:
            ident = Identity(is_visible=False, label='')
            if is_shared and credentials_mode == 'credentials_sharing':
                _attach_vault_meta(ident, True, encrypted_with)
        if 'username' in params:
            ident.username = (params.get('username') or '')
        if params.get('clear_password'):
            ident.password = ''
        elif 'password' in params:
            ident.password = params.get('password')
        if params.get('clear_ssh_key'):
            ident.ssh_key = None
        elif 'ssh_key' in params:
            raw_key = params.get('ssh_key')
            if raw_key is None or str(raw_key).strip() == '':
                ident.ssh_key = None
            else:
                ident.ssh_key = find_ssh_key(storage, raw_key)
        saved_ident = storage.save_dirty(ident)
        ssh_config.identity = saved_ident
        if saved_ident.ssh_key is not None and 'use_ssh_key' not in params:
            ssh_config.use_ssh_key = True
        identity_changed = True

    saved_config = storage.save_dirty(ssh_config)
    owner.ssh_config = saved_config
    if identity_changed or saved_config.identity is not None:
        _set_ssh_config_identity_link(
            storage, saved_config, saved_config.identity,
            is_shared=is_shared, encrypted_with=encrypted_with,
            credentials_mode=credentials_mode,
        )
    return saved_config


def _get_or_create_tag(storage, label):
    clean = str(label).strip()
    if not clean:
        raise VaultOpError('Tag label must not be empty')
    for tag in storage.get_all(Tag):
        if (tag.label or '') == clean:
            return tag
    return storage.save_dirty(Tag(label=clean))


def _set_host_tags(storage, host, tag_labels):
    existing_links = [
        link for link in storage.get_all(TagHost)
        if link.host and link.host.id == host.id
    ]
    desired = []
    seen = set()
    for raw in tag_labels:
        clean = str(raw).strip()
        if clean and clean not in seen:
            seen.add(clean)
            desired.append(clean)

    existing_by_label = {}
    for link in existing_links:
        lbl = link.tag.label if link.tag else None
        if lbl in seen and lbl not in existing_by_label:
            existing_by_label[lbl] = link
        else:
            storage.delete(link)

    for lbl in desired:
        if lbl not in existing_by_label:
            tag = _get_or_create_tag(storage, lbl)
            storage.save_dirty(TagHost(host=host, tag=tag))


def host_tags(storage, host_id):
    """Return sorted tag labels attached to ``host_id``."""
    labels = []
    for link in storage.get_all(TagHost):
        if link.host and link.host.id == host_id and link.tag and link.tag.label:
            labels.append(link.tag.label)
    return sorted(set(labels))


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------

def create_host(runtime, params):
    """Create a Host (+ SshConfig, credentials, tags) and push to Cloud."""
    label = (params.get('label') or '').strip()
    address = (params.get('address') or '').strip()
    if not address:
        raise VaultOpError('address is required')
    if not label:
        label = address

    def mutate(rt):
        storage = rt.storage
        group = None
        if params.get('group') not in (None, ''):
            group = find_group(storage, params.get('group'))
        host = Host(
            label=label,
            address=address,
            group=group,
            os_name=params.get('os_name') or '',
        )
        if _has_ssh_config_params(params) or 'port' not in params:
            cfg_params = dict(params)
            cfg_params.setdefault('port', 22)
            _apply_ssh_config_params(storage, host, cfg_params)
        saved = storage.save_dirty(host)
        if 'tags' in params and params.get('tags') is not None:
            _set_host_tags(storage, saved, params.get('tags'))
        return saved.id

    host_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Host, host_id)


def update_host(runtime, name, params):
    """Update an existing Host (+ SshConfig, credentials, tags) and push."""
    def mutate(rt):
        storage = rt.storage
        try:
            host = find_host(storage, name)
        except HostLookupError as exc:
            raise VaultOpError(str(exc), code='host_not_found')

        if 'label' in params and params.get('label') is not None:
            host.label = str(params.get('label')).strip()
        if 'address' in params and params.get('address') is not None:
            addr = str(params.get('address')).strip()
            if not addr:
                raise VaultOpError('address must not be empty')
            host.address = addr
        if 'os_name' in params and params.get('os_name') is not None:
            host.os_name = str(params.get('os_name'))
        if 'group' in params:
            raw_group = params.get('group')
            if raw_group is None or str(raw_group).strip() == '':
                host.group = None
            else:
                host.group = find_group(storage, raw_group)

        if _has_ssh_config_params(params):
            _apply_ssh_config_params(storage, host, params)

        saved = storage.save_dirty(host)
        if 'tags' in params and params.get('tags') is not None:
            _set_host_tags(storage, saved, params.get('tags'))
        return saved.id

    host_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Host, host_id)


def delete_host(runtime, name):
    """Delete a Host and its owned configs/links and push delete_sets."""
    def mutate(rt):
        storage = rt.storage
        try:
            host = find_host(storage, name)
        except HostLookupError as exc:
            raise VaultOpError(str(exc), code='host_not_found')

        info = {
            'id': host.id,
            'remote_id': host.remote_instance.id if host.remote_instance else None,
            'label': host.label,
            'address': host.address,
        }
        for link in storage.get_all(TagHost):
            if link.host and link.host.id == host.id:
                storage.delete(link)
        for rule in storage.get_all(PFRule):
            if rule.host and rule.host.id == host.id:
                storage.delete(rule)
        _delete_ssh_config_and_owned(storage, host.ssh_config)
        storage.delete(host)
        return info

    return sync_mutation(runtime, mutate)


# ---------------------------------------------------------------------------
# Known Hosts (Host Trust Sync)
# ---------------------------------------------------------------------------

def trust_known_host(runtime, hostnames, key, replace=False,
                     marker='', comment='', is_shared=False,
                     encrypted_with=None):
    """Add or replace a trusted SSH host key in Termius Cloud knownhost_set."""
    hostnames = (hostnames or '').strip()
    if not hostnames:
        raise VaultOpError('hostnames is required')
    try:
        key_type, _, fp, normalized_key = parse_openssh_key(key)
    except ValueError as exc:
        raise VaultOpError(str(exc))

    def mutate(rt):
        storage = rt.storage
        existing = list(storage.get_all(KnownHost))
        replaced = 0
        for item in existing:
            item_shared, item_enc = _vault_meta(item)
            same_vault = (
                bool(item_shared) == bool(is_shared)
                and item_enc == encrypted_with
            )
            if (item.hostnames or '').strip() == hostnames:
                try:
                    _, _, _, item_norm = parse_openssh_key(item.key)
                except ValueError:
                    item_norm = (item.key or '').strip()
                if item_norm == normalized_key and same_vault:
                    return {
                        'id': item.id,
                        'created': False,
                        'replaced': replaced,
                        'fingerprint': fp,
                        'key_type': key_type,
                    }
                if replace and same_vault:
                    storage.delete(item)
                    replaced += 1

        kh = KnownHost(
            hostnames=hostnames,
            key=normalized_key,
            marker=marker or '',
            comment=comment or '',
        )
        _attach_vault_meta(kh, is_shared, encrypted_with)
        saved = storage.save_dirty(kh)
        return {
            'id': saved.id,
            'created': True,
            'replaced': replaced,
            'fingerprint': fp,
            'key_type': key_type,
        }

    result = sync_mutation(runtime, mutate)
    kh = runtime.storage.get_single_by_id(KnownHost, result['id'])
    return kh, result


def remove_known_hosts(runtime, known_host_id=None, hostnames=None):
    """Remove KnownHost entries by numeric id or exact hostnames and push."""
    if known_host_id is None and not (hostnames and str(hostnames).strip()):
        raise VaultOpError('Provide id, name, or hostnames to remove')

    def mutate(rt):
        storage = rt.storage
        targets = []
        if known_host_id is not None:
            targets.append(find_known_host(storage, known_host_id))
        else:
            needle = str(hostnames).strip().lower()
            for item in storage.get_all(KnownHost):
                if (item.hostnames or '').strip().lower() == needle:
                    targets.append(item)
            if not targets:
                raise VaultOpError(
                    'No known hosts found for {}'.format(hostnames),
                    code='known_host_not_found',
                )
        removed = []
        for item in targets:
            removed.append({
                'id': item.id,
                'remote_id': (
                    item.remote_instance.id if item.remote_instance else None
                ),
                'hostnames': item.hostnames,
                'fingerprint': item.fingerprint,
            })
            storage.delete(item)
        return removed

    return sync_mutation(runtime, mutate)


def import_local_known_hosts(runtime, path=None, host_filter=None):
    """Import entries from local ~/.ssh/known_hosts into Termius Cloud."""
    entries = read_local_known_hosts(path)
    if host_filter:
        needle = str(host_filter).strip().lower()
        entries = [
            e for e in entries if needle in (e['hostnames'] or '').lower()
        ]
    if not entries:
        return {'imported': 0, 'skipped': 0, 'entries': []}

    def mutate(rt):
        storage = rt.storage
        existing_pairs = set()
        for item in storage.get_all(KnownHost):
            try:
                _, _, _, norm_key = parse_openssh_key(item.key)
            except ValueError:
                norm_key = (item.key or '').strip()
            existing_pairs.add(((item.hostnames or '').strip(), norm_key))

        added = []
        skipped = 0
        for entry in entries:
            pair = (entry['hostnames'].strip(), entry['key'])
            if pair in existing_pairs:
                skipped += 1
                continue
            existing_pairs.add(pair)
            kh = KnownHost(
                hostnames=entry['hostnames'].strip(),
                key=entry['key'],
                marker=entry.get('marker') or '',
                comment=entry.get('comment') or '',
            )
            saved = storage.save_dirty(kh)
            added.append({
                'id': saved.id,
                'hostnames': saved.hostnames,
                'fingerprint': entry['fingerprint'],
            })
        return {'imported': len(added), 'skipped': skipped, 'entries': added}

    return sync_mutation(runtime, mutate)


# ---------------------------------------------------------------------------
# Identities (Credentials)
# ---------------------------------------------------------------------------

def create_identity(runtime, params):
    """Create a reusable visible Identity in Termius Cloud."""
    label = (params.get('label') or '').strip()
    if not label:
        raise VaultOpError('label is required')

    def mutate(rt):
        storage = rt.storage
        ssh_key = None
        if params.get('ssh_key') not in (None, ''):
            ssh_key = find_ssh_key(storage, params.get('ssh_key'))
        ident = Identity(
            label=label,
            username=(params.get('username') or ''),
            password=params.get('password'),
            is_visible=True,
            ssh_key=ssh_key,
        )
        return storage.save_dirty(ident).id

    ident_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Identity, ident_id)


def update_identity(runtime, name, params):
    """Update an existing Identity's label, username, password, or ssh_key."""
    def mutate(rt):
        storage = rt.storage
        ident = find_identity(storage, name, visible_only=False)
        if 'label' in params and params.get('label') is not None:
            ident.label = str(params.get('label')).strip()
        if 'username' in params and params.get('username') is not None:
            ident.username = str(params.get('username'))
        if params.get('clear_password'):
            ident.password = ''
        elif 'password' in params:
            ident.password = params.get('password')
        if params.get('clear_ssh_key'):
            ident.ssh_key = None
        elif 'ssh_key' in params:
            raw_key = params.get('ssh_key')
            if raw_key is None or str(raw_key).strip() == '':
                ident.ssh_key = None
            else:
                ident.ssh_key = find_ssh_key(storage, raw_key)
        return storage.save_dirty(ident).id

    ident_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Identity, ident_id)


def delete_identity(runtime, name):
    """Delete an Identity and unlink it from any SshConfigs."""
    def mutate(rt):
        storage = rt.storage
        ident = find_identity(storage, name, visible_only=False)
        info = {
            'id': ident.id,
            'remote_id': (
                ident.remote_instance.id if ident.remote_instance else None
            ),
            'label': ident.label,
            'username': ident.username,
        }
        for link_cls in (SshConfigIdentity, SharedSshConfigIdentity):
            for link in storage.get_all(link_cls):
                if link.identity and link.identity.id == ident.id:
                    storage.delete(link)
        for cfg in storage.get_all(SshConfig):
            if cfg.identity and cfg.identity.id == ident.id:
                cfg.identity = None
                storage.save_dirty(cfg)
        storage.delete(ident)
        return info

    return sync_mutation(runtime, mutate)


# ---------------------------------------------------------------------------
# SSH Keys (Credentials)
# ---------------------------------------------------------------------------

def _derive_public_key_from_private(private_key_text, passphrase=None):
    """Parse private key with paramiko and derive OpenSSH public key line."""
    pwd = passphrase if passphrase else None
    key_classes = [paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey]
    for cls in key_classes:
        try:
            pkey = cls.from_private_key(StringIO(private_key_text), password=pwd)
            return '{} {}'.format(pkey.get_name(), pkey.get_base64())
        except Exception:
            continue
    return ''


def create_ssh_key(runtime, params):
    """Import/create an SSH key in Termius Cloud."""
    label = (params.get('label') or '').strip()
    private_key = params.get('private_key') or ''
    public_key = (params.get('public_key') or '').strip()
    passphrase = params.get('passphrase') or ''
    if not label:
        raise VaultOpError('label is required')
    if not private_key.strip() and not public_key:
        raise VaultOpError('private_key or public_key is required')
    if private_key.strip() and not public_key:
        public_key = _derive_public_key_from_private(private_key, passphrase)

    def mutate(rt):
        key = SshKey(
            label=label,
            private_key=private_key,
            public_key=public_key,
            passphrase=passphrase,
        )
        return rt.storage.save_dirty(key).id

    key_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(SshKey, key_id)


def generate_ssh_key(runtime, label, key_type='ed25519', bits=4096,
                     passphrase=''):
    """Generate a new Ed25519 or RSA keypair and push to Termius Cloud."""
    label = (label or '').strip()
    if not label:
        raise VaultOpError('label is required')
    ktype = (key_type or 'ed25519').strip().lower()
    if ktype == 'ed25519':
        priv = ed25519.Ed25519PrivateKey.generate()
    elif ktype == 'rsa':
        bits = _as_int_or_none(bits, 'bits') or 4096
        if bits not in (2048, 3072, 4096):
            raise VaultOpError('RSA bits must be 2048, 3072, or 4096')
        priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    else:
        raise VaultOpError('key_type must be ed25519 or rsa')

    enc = (
        serialization.BestAvailableEncryption(passphrase.encode('utf-8'))
        if passphrase else serialization.NoEncryption()
    )
    private_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=enc,
    ).decode('ascii')
    public_openssh = priv.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode('ascii')

    return create_ssh_key(runtime, {
        'label': label,
        'private_key': private_pem,
        'public_key': public_openssh,
        'passphrase': passphrase or '',
    })


def update_ssh_key(runtime, name, params):
    """Update an existing SSH key's label, keys, or passphrase and push."""
    def mutate(rt):
        storage = rt.storage
        key = find_ssh_key(storage, name)
        if 'label' in params and params.get('label') is not None:
            key.label = str(params.get('label')).strip()
        if params.get('clear_passphrase'):
            key.passphrase = ''
        elif 'passphrase' in params and params.get('passphrase') is not None:
            key.passphrase = str(params.get('passphrase'))
        if 'private_key' in params and params.get('private_key') is not None:
            key.private_key = str(params.get('private_key'))
            if 'public_key' not in params:
                derived = _derive_public_key_from_private(
                    key.private_key, key.passphrase
                )
                if derived:
                    key.public_key = derived
        if 'public_key' in params and params.get('public_key') is not None:
            key.public_key = str(params.get('public_key')).strip()
        return storage.save_dirty(key).id

    key_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(SshKey, key_id)


def delete_ssh_key(runtime, name):
    """Delete an SSH key and clear references from Identities."""
    def mutate(rt):
        storage = rt.storage
        key = find_ssh_key(storage, name)
        info = {
            'id': key.id,
            'remote_id': (
                key.remote_instance.id if key.remote_instance else None
            ),
            'label': key.label,
        }
        for ident in storage.get_all(Identity):
            if ident.ssh_key and ident.ssh_key.id == key.id:
                ident.ssh_key = None
                storage.save_dirty(ident)
        storage.delete(key)
        return info

    return sync_mutation(runtime, mutate)


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------

def _would_create_group_cycle(group, candidate_parent):
    cur = candidate_parent
    visited = {group.id}
    while cur is not None:
        if cur.id in visited:
            return True
        visited.add(cur.id)
        cur = cur.parent_group
    return False


def create_group(runtime, params):
    """Create a Group (+ optional inherited SshConfig/credentials) and push."""
    label = (params.get('label') or '').strip()
    if not label:
        raise VaultOpError('label is required')

    def mutate(rt):
        storage = rt.storage
        parent = None
        if params.get('parent_group') not in (None, ''):
            parent = find_group(storage, params.get('parent_group'))
        group = Group(label=label, parent_group=parent)
        if _has_ssh_config_params(params):
            _apply_ssh_config_params(storage, group, params)
        return storage.save_dirty(group).id

    group_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Group, group_id)


def update_group(runtime, name, params):
    """Update a Group (+ optional inherited SshConfig/credentials) and push."""
    def mutate(rt):
        storage = rt.storage
        group = find_group(storage, name)
        if 'label' in params and params.get('label') is not None:
            lbl = str(params.get('label')).strip()
            if not lbl:
                raise VaultOpError('label must not be empty')
            group.label = lbl
        if 'parent_group' in params:
            raw_parent = params.get('parent_group')
            if raw_parent is None or str(raw_parent).strip() == '':
                group.parent_group = None
            else:
                parent = find_group(storage, raw_parent)
                if _would_create_group_cycle(group, parent):
                    raise VaultOpError(
                        'Cannot set parent_group: would create a cycle'
                    )
                group.parent_group = parent
        if _has_ssh_config_params(params):
            _apply_ssh_config_params(storage, group, params)
        return storage.save_dirty(group).id

    group_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Group, group_id)


def delete_group(runtime, name):
    """Delete a Group, detaching member hosts and subgroups, and push."""
    def mutate(rt):
        storage = rt.storage
        group = find_group(storage, name)
        info = {
            'id': group.id,
            'remote_id': (
                group.remote_instance.id if group.remote_instance else None
            ),
            'label': group.label,
        }
        for host in storage.get_all(Host):
            if host.group and host.group.id == group.id:
                host.group = group.parent_group
                storage.save_dirty(host)
        for child in storage.get_all(Group):
            if child.parent_group and child.parent_group.id == group.id:
                child.parent_group = group.parent_group
                storage.save_dirty(child)
        _delete_ssh_config_and_owned(storage, group.ssh_config)
        storage.delete(group)
        return info

    return sync_mutation(runtime, mutate)


# ---------------------------------------------------------------------------
# Snippets
# ---------------------------------------------------------------------------

def create_snippet(runtime, params):
    label = (params.get('label') or '').strip()
    script = params.get('script')
    if not label:
        raise VaultOpError('label is required')
    if script is None:
        raise VaultOpError('script is required')

    def mutate(rt):
        return rt.storage.save_dirty(
            Snippet(label=label, script=str(script))
        ).id

    snip_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Snippet, snip_id)


def update_snippet(runtime, name, params):
    def mutate(rt):
        storage = rt.storage
        snip = find_snippet(storage, name)
        if 'label' in params and params.get('label') is not None:
            lbl = str(params.get('label')).strip()
            if not lbl:
                raise VaultOpError('label must not be empty')
            snip.label = lbl
        if 'script' in params and params.get('script') is not None:
            snip.script = str(params.get('script'))
        return storage.save_dirty(snip).id

    snip_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Snippet, snip_id)


def delete_snippet(runtime, name):
    def mutate(rt):
        storage = rt.storage
        snip = find_snippet(storage, name)
        info = {
            'id': snip.id,
            'remote_id': (
                snip.remote_instance.id if snip.remote_instance else None
            ),
            'label': snip.label,
        }
        for cfg in storage.get_all(SshConfig):
            if cfg.startup_snippet and cfg.startup_snippet.id == snip.id:
                cfg.startup_snippet = None
                storage.save_dirty(cfg)
        storage.delete(snip)
        return info

    return sync_mutation(runtime, mutate)


# ---------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------

def create_tag(runtime, label):
    clean = (label or '').strip()
    if not clean:
        raise VaultOpError('label is required')

    def mutate(rt):
        return _get_or_create_tag(rt.storage, clean).id

    tag_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Tag, tag_id)


def update_tag(runtime, name, label):
    clean = (label or '').strip()
    if not clean:
        raise VaultOpError('label is required')

    def mutate(rt):
        tag = find_tag(rt.storage, name)
        tag.label = clean
        return rt.storage.save_dirty(tag).id

    tag_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(Tag, tag_id)


def delete_tag(runtime, name):
    def mutate(rt):
        storage = rt.storage
        tag = find_tag(storage, name)
        info = {
            'id': tag.id,
            'remote_id': (
                tag.remote_instance.id if tag.remote_instance else None
            ),
            'label': tag.label,
        }
        for link in storage.get_all(TagHost):
            if link.tag and link.tag.id == tag.id:
                storage.delete(link)
        storage.delete(tag)
        return info

    return sync_mutation(runtime, mutate)


def assign_tag(runtime, host_name, tag_label):
    def mutate(rt):
        storage = rt.storage
        try:
            host = find_host(storage, host_name)
        except HostLookupError as exc:
            raise VaultOpError(str(exc), code='host_not_found')
        tag = _get_or_create_tag(storage, tag_label)
        for link in storage.get_all(TagHost):
            if (
                link.host and link.host.id == host.id
                and link.tag and link.tag.id == tag.id
            ):
                return {'host_id': host.id, 'tag_id': tag.id, 'created': False}
        storage.save_dirty(TagHost(host=host, tag=tag))
        return {'host_id': host.id, 'tag_id': tag.id, 'created': True}

    return sync_mutation(runtime, mutate)


def unassign_tag(runtime, host_name, tag_name):
    def mutate(rt):
        storage = rt.storage
        try:
            host = find_host(storage, host_name)
        except HostLookupError as exc:
            raise VaultOpError(str(exc), code='host_not_found')
        tag = find_tag(storage, tag_name)
        removed = 0
        for link in storage.get_all(TagHost):
            if (
                link.host and link.host.id == host.id
                and link.tag and link.tag.id == tag.id
            ):
                storage.delete(link)
                removed += 1
        return {'host_id': host.id, 'tag_id': tag.id, 'removed': removed}

    return sync_mutation(runtime, mutate)


# ---------------------------------------------------------------------------
# Port Forwarding Rules
# ---------------------------------------------------------------------------

def _normalize_pf_type(value):
    key = (value or 'Local Rule').strip().lower()
    mapped = PF_TYPE_ALIASES.get(key)
    if not mapped:
        raise VaultOpError(
            'pf_type must be Local Rule (L), Remote Rule (R), or '
            'Dynamic Rule (D)'
        )
    return mapped


def create_pf_rule(runtime, params):
    label = (params.get('label') or '').strip()
    if not label:
        raise VaultOpError('label is required')
    pf_type = _normalize_pf_type(params.get('pf_type'))
    local_port = _as_int_or_none(params.get('local_port'), 'local_port')
    if local_port is None:
        raise VaultOpError('local_port is required')
    remote_port = _as_int_or_none(params.get('remote_port'), 'remote_port')
    hostname = (params.get('hostname') or '').strip()
    if pf_type != 'Dynamic Rule':
        if not hostname:
            raise VaultOpError('hostname is required for Local/Remote rules')
        if remote_port is None:
            raise VaultOpError('remote_port is required for Local/Remote rules')

    def mutate(rt):
        storage = rt.storage
        try:
            host = find_host(storage, params.get('host'))
        except HostLookupError as exc:
            raise VaultOpError(str(exc), code='host_not_found')
        rule = PFRule(
            label=label,
            host=host,
            pf_type=pf_type,
            bound_address=(params.get('bound_address') or '127.0.0.1').strip(),
            local_port=local_port,
            hostname=hostname,
            remote_port=remote_port or 0,
        )
        return storage.save_dirty(rule).id

    rule_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(PFRule, rule_id)


def update_pf_rule(runtime, name, params):
    def mutate(rt):
        storage = rt.storage
        rule = find_pf_rule(storage, name)
        if 'label' in params and params.get('label') is not None:
            rule.label = str(params.get('label')).strip()
        if 'host' in params and params.get('host') is not None:
            try:
                rule.host = find_host(storage, params.get('host'))
            except HostLookupError as exc:
                raise VaultOpError(str(exc), code='host_not_found')
        if 'pf_type' in params and params.get('pf_type') is not None:
            rule.pf_type = _normalize_pf_type(params.get('pf_type'))
        if 'bound_address' in params and params.get('bound_address') is not None:
            rule.bound_address = str(params.get('bound_address')).strip()
        if 'local_port' in params:
            rule.local_port = _as_int_or_none(
                params.get('local_port'), 'local_port'
            )
        if 'hostname' in params and params.get('hostname') is not None:
            rule.hostname = str(params.get('hostname')).strip()
        if 'remote_port' in params:
            rule.remote_port = _as_int_or_none(
                params.get('remote_port'), 'remote_port'
            )
        return storage.save_dirty(rule).id

    rule_id = sync_mutation(runtime, mutate)
    return runtime.storage.get_single_by_id(PFRule, rule_id)


def delete_pf_rule(runtime, name):
    def mutate(rt):
        storage = rt.storage
        rule = find_pf_rule(storage, name)
        info = {
            'id': rule.id,
            'remote_id': (
                rule.remote_instance.id if rule.remote_instance else None
            ),
            'label': rule.label,
        }
        storage.delete(rule)
        return info

    return sync_mutation(runtime, mutate)
