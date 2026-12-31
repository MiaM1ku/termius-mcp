# -*- coding: utf-8 -*-
"""Module for single entry transformers."""
import logging
from collections import defaultdict
from operator import attrgetter
from ....core.models.base import RemoteInstance
from ....core.exceptions import DoesNotExistException, SkipField
from ....core.models.terminal import (
    SshKey, Identity, SshConfigIdentity, SharedSshConfigIdentity,
)
from .base import Transformer, DeletBadEncrypted
from .utils import id_getter, map_zip_model_fields


def id_getter_wrapper():
    """Generate id getter."""
    return id_getter


# pylint: disable=abstract-method
class BulkEntryBaseTransformer(Transformer):
    """Base Transformer for one model."""

    def __init__(self, model_class, **kwargs):
        """Create new entry transformer."""
        super(BulkEntryBaseTransformer, self).__init__(**kwargs)
        assert model_class
        self.model_class = model_class
        self.sync_keys = (
            self.account_manager.get_settings()['synchronize_key']
        )
        self.skip = (
            not self.sync_keys and
            self.model_class in (
                SshKey, Identity, SshConfigIdentity, SharedSshConfigIdentity,
            )
        )


class BulkPrimaryKeyTransformer(BulkEntryBaseTransformer):
    """Transformer for primary key payloads."""

    logger = logging.getLogger(__name__)
    to_model_mapping = defaultdict(id_getter_wrapper, {int: int, })

    def to_model(self, payload):
        """Retrieve model from storage by payload."""
        if not payload:
            return None
        if self.skip:
            raise SkipField
        if isinstance(payload, str) and '/' in payload:
            _, raw_local = payload.split('/', 1)
            try:
                local_id = int(raw_local)
            except (TypeError, ValueError):
                local_id = raw_local
            return self.storage.get_single_by_id(self.model_class, local_id)

        remote_instance_id = self.id_from_payload(payload)
        model = self.storage.get(
            self.model_class,
            **{'remote_instance.id': remote_instance_id}
        )
        return model

    def to_payload(self, model):
        """Convert model to primary key or to set/id reference."""
        if self.skip:
            raise SkipField
        if not model:
            return None
        if model.remote_instance and model.remote_instance.id is not None:
            return model.remote_instance.id
        return '{model.set_name}/{model.id}'.format(model=model)

    def id_from_payload(self, payload):
        """Get remote id from payload."""
        return self.to_model_mapping[type(payload)](payload)


# pylint: disable=too-few-public-methods
class GetPrimaryKeyTransformerMixin(object):
    """Mixin to get primary get Transformer."""

    def get_primary_key_transformer(self, model_class):
        """Create new primary key Transformer."""
        return BulkPrimaryKeyTransformer(
            storage=self.storage, model_class=model_class,
            account_manager=self.account_manager,
        )


_V3_REMOTE_FIELDS = ('id', 'state', 'updated_at')


class BulkEntryTransformer(GetPrimaryKeyTransformerMixin,
                           BulkPrimaryKeyTransformer):
    """Transformer for complete model."""

    def __init__(self, **kwargs):
        """Create new Transformer."""
        super(BulkEntryTransformer, self).__init__(**kwargs)
        self.attrgetter = attrgetter(*self.model_class.fields)
        self.remote_instance_attrgetter = attrgetter(*_V3_REMOTE_FIELDS)

    def to_payload(self, model):
        """Convert model to payload."""
        if self.skip:
            raise SkipField
        payload = dict(map_zip_model_fields(model, self.attrgetter))
        if model.remote_instance:
            for key in _V3_REMOTE_FIELDS:
                payload[key] = getattr(model.remote_instance, key, None)

        for field, mapping in model.fields.items():
            self.serialize_field(payload, model, field, mapping)
        payload['local_id'] = model.id
        return payload

    def serialize_field(self, payload, model, field, mapping):
        """Transform field to payload or skip."""
        try:
            if field in model.fk_field_names():
                payload[field] = self.serialize_related_field(
                    model, field, mapping
                )
            else:
                payload[field] = getattr(model, field)
        except SkipField:
            payload.pop(field, None)

    def serialize_related_field(self, model, field, mapping):
        """Transform relation to payload."""
        related_transformer = self.get_primary_key_transformer(mapping.model)
        fk_payload = related_transformer.to_payload(getattr(model, field))
        return fk_payload

    def serialize_relations(self, model, omit=()):
        """Serialize all FK relations of model for v5 push."""
        relations = {}
        omit_set = set(omit or ())
        for field in model.fk_field_names():
            if field in omit_set:
                continue
            mapping = model.fields[field]
            try:
                relations[field] = self.serialize_related_field(
                    model, field, mapping
                )
            except SkipField:
                continue
        return relations

    def to_model(self, payload):
        """Convert payload to model."""
        if self.skip:
            raise SkipField

        model = self.get_or_initialize_model(payload)
        model = self.update_model_fields(model, payload)
        return model

    def update_model_fields(self, model, payload):
        """Update model's fields with payload."""
        fk_fields = model.fk_field_names()
        models_fields = {
            i: payload.get(i)
            for i, mapping in model.fields.items()
            if i not in fk_fields
        }
        for i, mapping in model.fields.items():
            if i in fk_fields:
                try:
                    models_fields[i] = self.render_relation_field(
                        mapping, payload.get(i)
                    )
                except SkipField:
                    models_fields.pop(i, None)
        model.update(models_fields)
        model.remote_instance = self.create_remote_instance(payload)
        return model

    def get_or_initialize_model(self, payload):
        """Get existed model or generate new one using payload."""
        try:
            model = self.get_model(payload)
        except DoesNotExistException:
            model = None
            raw_local = payload.get('local_id')
            if raw_local is not None:
                try:
                    local_id = int(raw_local)
                except (TypeError, ValueError):
                    local_id = raw_local
                try:
                    model = self.storage.get_single_by_id(
                        self.model_class, local_id
                    )
                except DoesNotExistException:
                    model = None
            if model is None:
                model = self.initialize_model()

        raw_local = payload.get('local_id')
        if raw_local is not None:
            try:
                model.id = int(raw_local)
            except (TypeError, ValueError):
                model.id = raw_local
        return model

    def get_model(self, payload):
        """Get model for payload."""
        return super(BulkEntryTransformer, self).to_model(payload)

    def render_relation_field(self, mapping, value):
        """Convert relation mapping and value to whole model."""
        transformer = self.get_primary_key_transformer(mapping.model)
        try:
            return transformer.to_model(value)
        except DoesNotExistException:
            return None

    def initialize_model(self):
        """Generate new model using payload."""
        model = self.model_class()
        return model

    # pylint: disable=no-self-use
    def create_remote_instance(self, payload):
        """Generate remote instance for payload."""
        instance = RemoteInstance()
        instance.init_from_payload(payload)
        return instance


class CryptoBulkEntryTransformer(BulkEntryTransformer):
    """Entry Transformer that encrypt model and decrypt payload."""

    def __init__(self, crypto_controller, **kwargs):
        """Construct new crypto Transformer for bulk entry."""
        super(CryptoBulkEntryTransformer, self).__init__(**kwargs)
        self.crypto_controller = crypto_controller

    def _use_v5_push(self):
        schema = (
            getattr(self.account_manager, 'encryption_schema', 'v3')
            if self.account_manager else 'v3'
        )
        return (
            schema == 'v5'
            and getattr(self.crypto_controller.cryptor, 'sodium', None) is not None
        )

    def to_model(self, payload):
        """Decrypt model after serialization."""
        payload = self.crypto_controller.decrypt_payload(
            payload, crypto_fields=getattr(self.model_class, 'crypto_fields', None)
        )
        if isinstance(payload, dict) and payload.get('_undecryptable'):
            raise SkipField
        decrypted_v5 = (
            isinstance(payload, dict) and payload.pop('_decrypted_v5', False)
        )
        model = super(CryptoBulkEntryTransformer, self).to_model(payload)
        if decrypted_v5:
            return self.storage.save(model)
        try:
            descrypted_model = self.crypto_controller.decrypt(model)
        except self.crypto_controller.bad_encrypted_exception:
            raise DeletBadEncrypted(model)
        return self.storage.save(descrypted_model)

    def to_payload(self, model):
        """Encrypt model before deserialization."""
        if self.skip:
            raise SkipField
        if self._use_v5_push():
            relations = self.serialize_relations(
                model, omit=getattr(type(model), 'v5_omit_relations', ())
            )
            return self.crypto_controller.encrypt_v5_payload(model, relations)
        encrypted_model = self.crypto_controller.encrypt(model)
        return super(CryptoBulkEntryTransformer, self).to_payload(
            encrypted_model
        )


class SettingsTransformer(Transformer):
    """Transformer for settings."""

    def to_model(self, payload):
        """Convert REST API payload to Application models."""
        return payload

    def to_payload(self, model):
        """Convert Application models to REST API payload."""
        return model
