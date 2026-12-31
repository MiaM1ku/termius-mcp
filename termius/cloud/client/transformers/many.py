# -*- coding: utf-8 -*-
"""Module with many then 1 entry transformers."""
from collections import OrderedDict
from logging import getLogger
from ....core.exceptions import DoesNotExistException, SkipField
from ....core.storage.strategies import SoftDeleteStrategy
from ....core.models.terminal import (
    Host, Group,
    Tag, SshKey,
    Identity, SshConfig,
    SshConfigIdentity, SharedSshConfigIdentity,
    KnownHost,
    PFRule, TagHost,
    Snippet
)
from .base import Transformer, DeletBadEncrypted
from .single import GetPrimaryKeyTransformerMixin, CryptoBulkEntryTransformer
from .mixins import CryptoChildTransformerCreatorMixin


def _ref_id(value):
    if value is None:
        return None
    if isinstance(value, dict):
        return value.get('id')
    return value


_OPTIONAL_V3_EMPTY_SETS = {
    'knownhost_set',
    'sshconfigidentity_set',
    'sharedsshconfigidentity_set',
}


# pylint: disable=abstract-method
class ManyTransformer(Transformer):
    """Base class for all many transformers."""

    def __init__(self, **kwargs):
        """Construct new transformer for entry list."""
        super(ManyTransformer, self).__init__(**kwargs)
        self.mapping = OrderedDict((
            (i.set_name, self.create_child_transformer(i))
            for i in self.supported_models
        ))


# pylint: disable=too-few-public-methods
class SupportedModelsMixin(object):
    """Mixin to keep sync models."""

    @property
    def supported_models(self):
        """Return model tuple to sync."""
        sync_keys = self.account_manager.get_settings()['synchronize_key']
        if sync_keys:
            return (
                SshKey, Snippet,
                Identity, SshConfig,
                SshConfigIdentity, SharedSshConfigIdentity,
                KnownHost,
                Tag, Group,
                Host, PFRule,
                TagHost
            )
        return (
            Snippet, SshConfig,
            KnownHost,
            Tag, Group,
            Host, PFRule,
            TagHost
        )


class SoftDeleteMixin(object):
    """Class is a mixin that implements soft_delete."""

    def soft_delete(self, model):
        """Soft delete a model instance from the storage.

        The main difference between this and soft delete in storage is that
        this method adds a remote_id to delete_set in case when the model is
        missed in the storage.
        """
        if model.id:
            return self.storage.delete(model)
        return self.get_delete_strategy().delete(model)

    def delete_list(self, models):
        """Delete models from the storage and put it to deleted_set."""
        for i in models:
            self.soft_delete(i)

    def get_delete_strategy(self):
        """Create delete strategy."""
        return SoftDeleteStrategy(self.storage)


class BulkTransformer(CryptoChildTransformerCreatorMixin,
                      GetPrimaryKeyTransformerMixin,
                      SupportedModelsMixin,
                      SoftDeleteMixin,
                      ManyTransformer):
    """Transformer for entry list."""

    child_transformer_class = CryptoBulkEntryTransformer
    logger = getLogger(__name__)

    def __init__(self, crypto_controller, **kwargs):
        """Construct new transformer for entry list."""
        self.crypto_controller = crypto_controller
        super(BulkTransformer, self).__init__(**kwargs)
        self.deleted_sets_transformer = DeleteSetsTransformer(
            storage=self.storage, account_manager=self.account_manager
        )

    def _is_v5(self):
        schema = (
            getattr(self.account_manager, 'encryption_schema', 'v3')
            if self.account_manager else 'v3'
        )
        return (
            schema == 'v5'
            and getattr(self.crypto_controller.cryptor, 'sodium', None) is not None
        )

    def to_model(self, payload):
        """Convert payload with set list."""
        models = {i: [] for i in self.mapping}
        models['last_synced'] = payload.get('now') or payload.get('last_synced')
        payload.pop('now', None)
        payload.pop('last_synced', None)
        bad_encrypted_models = []

        for set_name, transformer in self.mapping.items():
            payload.setdefault(set_name, [])
            if set_name == 'group_set':
                payload[set_name] = self.sort_groups(payload[set_name])

            saved, to_delete = self.to_model_child_list(
                transformer, payload[set_name]
            )
            bad_encrypted_models.extend(to_delete)
            models[set_name] = saved

        deleted = payload.pop('deleted_sets', None) or payload.pop('delete_sets', None) or {}
        models['deleted_sets'] = self.deleted_sets_transformer.to_model(deleted)
        self.delete_list(bad_encrypted_models)
        self.apply_sshconfig_identities(payload)
        return models

    def apply_sshconfig_identities(self, payload):
        """Attach personal/shared identities onto ssh_config rows.

        v5 ``sshconfig_set`` leaves ``identity`` null; the link lives in
        ``sshconfigidentity_set`` / ``sharedsshconfigidentity_set``.
        Reconcile both incoming payload rows and stored link models so
        incremental push responses never drop existing links.
        """
        linked = 0
        for set_name in (
            'sshconfigidentity_set', 'sharedsshconfigidentity_set',
        ):
            for row in payload.get(set_name) or []:
                if self._link_sshconfig_identity(row):
                    linked += 1
        for link_model in (SshConfigIdentity, SharedSshConfigIdentity):
            for link in self.storage.get_all(link_model):
                ssh_config = link.ssh_config
                identity = link.identity
                if not ssh_config or not identity:
                    continue
                if not ssh_config.identity or ssh_config.identity.id != identity.id:
                    ssh_config.identity = identity
                    self.storage.save(ssh_config)
                    linked += 1
        if linked:
            self.logger.info('Linked %s ssh_config identities', linked)

    def _link_sshconfig_identity(self, row):
        ssh_id = _ref_id(row.get('ssh_config'))
        ident_id = _ref_id(row.get('identity'))
        if not ssh_id or not ident_id:
            return False
        try:
            ssh_config = self.storage.get(
                SshConfig, **{'remote_instance.id': ssh_id}
            )
            identity = self.storage.get(
                Identity, **{'remote_instance.id': ident_id}
            )
        except DoesNotExistException:
            return False
        ssh_config.identity = identity
        self.storage.save(ssh_config)
        return True

    def to_payload(self, model):
        """Convert model to payload with set list."""
        is_v5 = self._is_v5()
        payload = {}
        payload['last_synced'] = model.pop('last_synced')
        raw_delete_sets = self.deleted_sets_transformer.to_payload(None) or {}
        if is_v5:
            clean_deletes = {
                k: v for k, v in raw_delete_sets.items() if v
            }
            if clean_deletes:
                payload['delete_sets'] = clean_deletes
        else:
            payload['delete_sets'] = raw_delete_sets
        for set_name, transformer in self.mapping.items():
            internal_model = self.storage.filter(
                transformer.model_class, any,
                **{
                    'remote_instance.state.rcontains': ['created', 'updated'],
                    'remote_instance': None
                }
            )
            items = [transformer.to_payload(i) for i in internal_model]
            if is_v5:
                if items:
                    payload[set_name] = items
            else:
                if not items and set_name in _OPTIONAL_V3_EMPTY_SETS:
                    continue
                payload[set_name] = items
        return payload

    def sort_groups(self, groups):
        """Sort to prevent missing parent groups."""
        def parent_id(group):
            return _ref_id(group.get('parent_group'))

        sorted_groups = [i for i in groups if parent_id(i) is None]
        not_sorted_groups = [i for i in groups if parent_id(i) is not None]
        added_group_id = {i.get('id') for i in sorted_groups}

        while not_sorted_groups:
            progressed = False
            for i in not_sorted_groups[:]:
                if parent_id(i) in added_group_id:
                    sorted_groups.append(i)
                    added_group_id.add(i.get('id'))
                    not_sorted_groups.remove(i)
                    progressed = True
            if not progressed:
                # Parents may already exist in storage from an earlier sync.
                sorted_groups.extend(not_sorted_groups)
                break

        return sorted_groups

    def to_model_child_list(self, transformer, payload):
        """Process dictionary list with tranformer.

        This returns 2-size tuple where the first item is saved model list and
        second one is model list for soft delete.
        """
        bad_encrypted_models = []
        models = []
        for i in payload:
            try:
                child_model = transformer.to_model(i)
            except SkipField:
                continue
            except DeletBadEncrypted as exception:
                bad_encrypted_models.append(exception.model)
            except DoesNotExistException:
                continue
            else:
                models.append(child_model)
        return models, bad_encrypted_models


class DeleteSetsTransformer(GetPrimaryKeyTransformerMixin,
                            SupportedModelsMixin,
                            SoftDeleteMixin,
                            ManyTransformer):
    """Transformer for deleted_sets field."""

    @property
    def supported_models(self):
        """Return model tuple to sync."""
        return reversed(
            super(DeleteSetsTransformer, self).supported_models
        )

    def create_child_transformer(self, model):
        """Create transformer for sub transformers."""
        return self.get_primary_key_transformer(model)

    def to_model(self, payload):
        """Handle payload to local models and delete them completely."""
        model = self.soft_delete_entries(payload)
        self.storage.confirm_delete(payload)
        return model

    def to_payload(self, model):
        """Retrieve local deleted_set."""
        return self.get_delete_strategy().get_delete_sets()

    def soft_delete_entries(self, payload):
        """Remove user data and add them to local delete_sets."""
        model = {}
        for set_name, transformer in self.mapping.items():
            deleted_set_with_none = [
                self._map_remote_id_to_model(transformer, i)
                for i in payload.get(set_name, []) or []
            ]
            deleted_set = [i for i in deleted_set_with_none if i]
            model[set_name] = deleted_set

            self.delete_list(model[set_name])

        return model

    # pylint: disable=no-self-use
    def _map_remote_id_to_model(self, transformer, remote_id):
        try:
            return transformer.to_model(remote_id)
        except (DoesNotExistException, SkipField):
            return None
