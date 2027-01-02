from __future__ import annotations

import ctypes as C
import dataclasses
import threading
import weakref
from typing import Self

from . import _native as N
from .errors import CredentialError, InvalidArgumentError
from .models import (
    Application,
    Card,
    CredentialModel,
    File,
    FileType,
    Key,
    PiccSettings,
)


def _take(a: object, length: int) -> bytes:
    return bytes(a[:length])  # type: ignore[index]


def _wipe_native(value: C.Structure) -> None:
    N.library().dfc_ffi_secure_zero(C.byref(value), C.sizeof(value))


# The SDM settings of a file in the order of ``File.sdm``. An offset or limit that may be
# absent has a flag of its own.
_SDM_FIELDS = (
    ("sdm_enabled", None),
    ("sdm_options", None),
    ("sdm_access_rights", None),
    ("sdm_uid_offset", "sdm_has_uid_offset"),
    ("sdm_counter_offset", "sdm_has_counter_offset"),
    ("sdm_picc_data_offset", "sdm_has_picc_data_offset"),
    ("sdm_mac_input_offset", "sdm_has_mac_input_offset"),
    ("sdm_mac_offset", "sdm_has_mac_offset"),
    ("sdm_encrypted_file_offset", "sdm_has_encrypted_file_offset"),
    ("sdm_encrypted_file_length", None),
    ("sdm_counter_limit", "sdm_has_counter_limit"),
    ("sdm_read_counter", None),
    ("transaction_counter", None),
)
_VALUE_FIELDS = ("value_lower_limit", "value_upper_limit", "value", "value_pending_delta")
_DAM_KEYS = ("dam_auth_key", "dam_mac_key", "dam_encryption_key")
# One octet for each key set; a model may list only the sets that there are.
_PER_KEY_SET = frozenset({"key_set_versions", "key_set_types", "key_set_initialized"})
_SIGNED = (C.c_int32,)


def _invalid(message: str) -> InvalidArgumentError:
    return InvalidArgumentError(-1, message)


def _put(native: C.Structure, name: str, value: object) -> None:
    """Write one value into a native field, and refuse one that does not fit it."""
    target = getattr(native, name)
    if isinstance(target, C.Array):
        if not isinstance(value, (bytes, bytearray)):
            raise _invalid(f"{name} must be bytes")
        length = len(target)
        counted = hasattr(native, f"{name}_len")
        if len(value) > length or (
            0 < len(value) < length and not counted and name not in _PER_KEY_SET
        ):
            limit = "at most " if counted or name in _PER_KEY_SET else ""
            raise _invalid(f"{name} must be {limit}{length} bytes")
        C.memmove(target, bytes(value), len(value))
        if counted:
            setattr(native, f"{name}_len", len(value))
        return
    kind = dict(type(native)._fields_)[name]  # type: ignore[arg-type]
    check = N.signed if kind in _SIGNED else N.unsigned
    setattr(native, name, check(value, C.sizeof(kind) * 8, name))  # type: ignore[arg-type]


def _fill(native: C.Structure, model: object, skip: tuple[str, ...] = ()) -> None:
    """Copy the fields that a model and its native structure name alike."""
    for item in dataclasses.fields(model):  # type: ignore[arg-type]
        name = item.name
        if name in skip:
            continue
        value = getattr(model, name)
        if value is None and hasattr(native, f"has_{name}"):
            continue
        _put(native, name, value)
        if hasattr(native, f"has_{name}"):
            setattr(native, f"has_{name}", 1)


def _fill_picc(native: N.PiccSettings, picc: PiccSettings) -> None:
    _fill(native, picc, ("virtual_card_installation_id", *_DAM_KEYS))
    if picc.virtual_card_installation_id is not None:
        native.virtual_card_configured = 1
        _put(native, "virtual_card_installation_id", picc.virtual_card_installation_id)
    dam_keys = [getattr(picc, name) for name in _DAM_KEYS]
    if any(key is not None for key in dam_keys):
        if any(key is None for key in dam_keys):
            raise _invalid("the three DAM keys must be given together")
        native.has_dam_keys = 1
        for name, key in zip(_DAM_KEYS, dam_keys, strict=True):
            _put(native, name, key)


def _fill_file(native: N.File, file: File) -> None:
    _fill(native, file, ("additional_access_rights", "data", "values", "sdm"))
    rights = file.additional_access_rights
    if len(rights) > len(native.additional_access_rights):
        raise _invalid(
            f"at most {len(native.additional_access_rights)} additional access-right sets fit"
        )
    for index, value in enumerate(rights):
        native.additional_access_rights[index] = N.unsigned(value, 16, "additional_access_rights")
    native.additional_access_rights_count = len(rights)
    if len(file.values) != len(_VALUE_FIELDS):
        raise _invalid(f"values must have {len(_VALUE_FIELDS)} entries")
    for name, value in zip(_VALUE_FIELDS, file.values, strict=True):
        _put(native, name, value)
    if not file.sdm:
        return
    if len(file.sdm) != len(_SDM_FIELDS):
        raise _invalid(f"sdm must be empty or have {len(_SDM_FIELDS)} entries")
    for (name, flag), entry in zip(_SDM_FIELDS, file.sdm, strict=True):
        if flag is not None:
            if entry is None:
                continue
            setattr(native, flag, 1)
        _put(native, name, entry)


def _file_model(f: N.File, data: bytes) -> File:
    sdm = tuple(
        getattr(f, name) if flag is None or getattr(f, flag) else None for name, flag in _SDM_FIELDS
    )
    return File(
        owner=f.owner,
        number=f.number,
        type=FileType(f.type),
        comm_settings=f.comm_settings,
        access_rights=f.access_rights,
        additional_access_rights=tuple(
            f.additional_access_rights[i] for i in range(f.additional_access_rights_count)
        ),
        data=data,
        declared_size=f.declared_size,
        values=(f.value_lower_limit, f.value_upper_limit, f.value, f.value_pending_delta),
        record_size=f.record_size,
        max_records=f.max_records,
        record_count=f.record_count,
        iso_file_id=f.iso_file_id if f.has_iso_file_id else None,
        contents_complete=bool(f.contents_complete),
        transaction_pending=bool(f.transaction_pending),
        limited_credit=f.limited_credit,
        limited_credit_value=f.limited_credit_value,
        value_pending=bool(f.value_pending),
        sdm=sdm,
        transaction_mac_key_type=f.transaction_mac_key_type,
        transaction_mac_key_version=f.transaction_mac_key_version,
        transaction_mac_key=bytes(f.transaction_mac_key),
        transaction_mac=bytes(f.transaction_mac),
        previous_reader_id=bytes(f.previous_reader_id),
    )


def _picc_model(picc: N.PiccSettings) -> PiccSettings:
    return PiccSettings(
        picc.num_keys,
        picc.key_len,
        picc.key_settings_1,
        picc.key_settings_2,
        picc.auth_command,
        bool(picc.random_id),
        bool(picc.random_id_legacy),
        bool(picc.format_disabled),
        _take(picc.ats, picc.ats_len),
        picc.sak if picc.has_sak else None,
        bytes(picc.atqa) if picc.has_atqa else None,
        picc.sm_disable if picc.has_sm_disable else None,
        bytes(picc.ev2_capabilities) if picc.has_ev2_capabilities else None,
        bytes(picc.proximity_key) if picc.has_proximity_key else None,
        picc.proximity_option,
        picc.proximity_bitrate if picc.has_proximity_bitrate else None,
        picc.proximity_published_response_time,
        _take(picc.virtual_card_installation_id, picc.virtual_card_installation_id_len)
        if picc.virtual_card_configured
        else None,
        picc.virtual_card_information,
        bytes(picc.virtual_card_capabilities),
        _take(picc.virtual_card_uid, picc.virtual_card_uid_len),
        bytes(picc.virtual_card_select_mac_key),
        bytes(picc.virtual_card_select_encryption_key),
        bool(picc.virtual_card_authentication_mandatory),
        bool(picc.virtual_card_proximity_mandatory),
        bytes(picc.dam_auth_key) if picc.has_dam_keys else None,
        bytes(picc.dam_mac_key) if picc.has_dam_keys else None,
        bytes(picc.dam_encryption_key) if picc.has_dam_keys else None,
        picc.auth_commands if picc.has_auth_commands else None,
        picc.preferred_auth_command if picc.has_preferred_auth_command else None,
    )


class Credential:
    """An owned native credential. Close it promptly or use it as a context manager."""

    def __init__(self, handle: N.Handle) -> None:
        """Take ownership of a non-null native credential handle.

        Applications normally use ``parse``, ``decode``, or ``load`` rather than
        constructing this low-level ownership wrapper directly.

        Args:
            handle: Non-null native credential handle whose ownership is transferred.

        Raises:
            ValueError: If ``handle`` is null.
        """

        if not handle:
            raise ValueError("null credential handle")
        self._handle = handle
        self._lock = threading.RLock()
        self._finalizer = weakref.finalize(self, N.library().dfc_ffi_credential_free, handle)

    @classmethod
    def _read(cls, function: str, content: bytes) -> Credential:
        lib = N.library()
        handle = N.Handle()
        error = N.Error()
        _raw, pointer = N.byte_pointer(content)
        if function == "parse_text":
            status = lib.dfc_ffi_credential_parse_text(
                content, len(content), C.byref(handle), C.byref(error)
            )
        else:
            status = getattr(lib, f"dfc_ffi_credential_{function}")(
                pointer, len(content), C.byref(handle), C.byref(error)
            )
        if status:
            message = bytes(error.message).split(b"\0", 1)[0].decode("utf-8", "replace")
            raise CredentialError(error.status or status, message, error.line)
        return cls(handle)

    @classmethod
    def parse(cls, text: str) -> Credential:
        """Parse one textual credential.

        Args:
            text: Complete credential text.

        Returns:
            A newly owned credential that must be closed.

        Raises:
            CredentialError: If parsing or model validation fails.
        """

        return cls._read("parse_text", text.encode("utf-8"))

    @classmethod
    def decode(cls, content: bytes) -> Credential:
        """Decode one binary credential.

        Args:
            content: Complete encoded credential.

        Returns:
            A newly owned credential that must be closed.

        Raises:
            CredentialError: If decoding or model validation fails.
        """

        return cls._read("decode", content)

    @classmethod
    def load(cls, content: bytes | str) -> Credential:
        """Load text or binary credential content.

        Byte input is detected by its first octet; string input is parsed as text.

        Args:
            content: Complete text or binary credential.

        Returns:
            A newly owned credential that must be closed.

        Raises:
            CredentialError: If decoding, parsing, or validation fails.
        """

        return cls._read("load", content.encode() if isinstance(content, str) else content)

    @classmethod
    def from_model(cls, model: CredentialModel) -> Credential:
        """Build a credential from Python values, and validate it as a whole.

        ``model()`` and this method are inverses: a loaded credential that goes through both
        encodes to the same bytes. To change a credential, build from a changed copy of its
        model with ``dataclasses.replace``.

        Every key slot that an owner declares and that ``keys`` leaves out is zero. Settings
        that belong to a feature the model does not turn on, such as the UID of a virtual card
        without an installation identifier or the limits of a file that holds no value, have
        no effect.

        Args:
            model: Complete description of the card.

        Returns:
            A newly owned credential that must be closed.

        Raises:
            InvalidArgumentError: If a value does not fit its field or is not allowed there.
            CredentialError: If the parts are valid but do not make a valid credential.
            DfcError: If the loaded library cannot hold or does not support the model.
        """

        lib = N.library()
        handle = N.Handle()
        N.raise_status(lib.dfc_ffi_credential_new(C.byref(handle)))
        credential = cls(handle)
        try:
            credential._build(lib, model)
        except BaseException:
            credential.close()
            raise
        return credential

    def _build(self, lib: C.CDLL, model: CredentialModel) -> None:
        handle = self._open()
        card = N.Card()
        _fill(card, model.card)
        N.raise_status(lib.dfc_ffi_credential_set_card(handle, C.byref(card)))
        picc = N.PiccSettings()
        try:
            _fill_picc(picc, model.picc)
            N.raise_status(lib.dfc_ffi_credential_set_picc(handle, C.byref(picc)))
        finally:
            _wipe_native(picc)
        for application in model.applications:
            a = N.Application()
            _fill(a, application)
            N.raise_status(lib.dfc_ffi_credential_add_application(handle, C.byref(a), None))
        for index, file in enumerate(model.files):
            f = N.File()
            data = (C.c_uint8 * max(1, len(file.data))).from_buffer_copy(file.data or b"\0")
            try:
                _fill_file(f, file)
                N.raise_status(lib.dfc_ffi_credential_add_file(handle, C.byref(f), None))
                N.raise_status(
                    lib.dfc_ffi_credential_set_file_data(handle, index, data, len(file.data))
                )
            finally:
                _wipe_native(f)
                lib.dfc_ffi_secure_zero(data, C.sizeof(data))
        for key in model.keys:
            k = N.Key()
            try:
                if len(key.value) > len(k.value):
                    raise _invalid(f"a key must be at most {len(k.value)} bytes")
                k.len = len(key.value)
                C.memmove(k.value, key.value, len(key.value))
                k.version = N.unsigned(key.version, 8, "version")
                N.raise_status(
                    lib.dfc_ffi_credential_set_key(
                        handle,
                        N.signed(key.owner, 32, "owner"),
                        N.unsigned(key.key_set, 32, "key_set"),
                        N.unsigned(key.slot, 32, "slot"),
                        C.byref(k),
                    )
                )
            finally:
                _wipe_native(k)
        if model.optional_fields:
            _raw, pointer = N.byte_pointer(model.optional_fields)
            N.raise_status(
                lib.dfc_ffi_credential_set_optional_fields(
                    handle, pointer, len(model.optional_fields)
                )
            )
        error = N.Error()
        status = lib.dfc_ffi_credential_finish(handle, C.byref(error))
        if status:
            message = bytes(error.message).split(b"\0", 1)[0].decode("utf-8", "replace")
            raise CredentialError(status, message or "the model is not a valid credential")

    @property
    def closed(self) -> bool:
        """Report whether this object released or transferred its handle.

        Returns:
            ``True`` when no native credential remains owned by this object.
        """

        return not self._finalizer.alive

    def _open(self) -> N.Handle:
        if self.closed:
            raise RuntimeError("credential is closed")
        return self._handle

    def close(self) -> None:
        """Release the native credential; repeated calls are safe."""

        with self._lock:
            self._finalizer()

    def __enter__(self) -> Self:
        self._open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def encode(self) -> bytes:
        """Encode the validated credential in canonical binary form.

        Returns:
            A Python-owned binary credential.

        Raises:
            CredentialError: If the model is invalid or encoding fails.
            RuntimeError: If this credential is closed.
        """

        with self._lock:
            return N.variable_output(N.library().dfc_ffi_credential_encode, self._open())

    def to_text(self) -> str:
        """Render the validated credential as canonical UTF-8 text.

        Returns:
            A Python-owned credential string.

        Raises:
            CredentialError: If the model is invalid or rendering fails.
            RuntimeError: If this credential is closed.
        """

        with self._lock:
            return N.variable_output(
                N.library().dfc_ffi_credential_write_text, self._open()
            ).decode()

    def validate(self) -> None:
        """Validate the current native model.

        Raises:
            CredentialError: If the model violates a credential constraint.
            RuntimeError: If this credential is closed.
        """

        with self._lock:
            N.raise_status(N.library().dfc_ffi_credential_validate(self._open()))

    def model(self) -> CredentialModel:
        """Copy the credential into immutable Python values.

        The returned model owns its byte strings. Closing this credential does
        not invalidate them, and Python cannot securely wipe those immutable
        copies.

        Returns:
            An immutable Python snapshot of the complete credential model.

        Raises:
            RuntimeError: If this credential is closed.
            DfcError: If the native model cannot be read.
        """

        with self._lock:
            lib, handle = N.library(), self._open()
            card, picc = N.Card(), N.PiccSettings()
            N.raise_status(lib.dfc_ffi_credential_get_card(handle, C.byref(card)))
            try:
                N.raise_status(lib.dfc_ffi_credential_get_picc(handle, C.byref(picc)))
                picc_model = _picc_model(picc)
                picc_key_count = picc.num_keys
            finally:
                _wipe_native(picc)
            applications: list[Application] = []
            for i in range(lib.dfc_ffi_credential_application_count(handle)):
                a = N.Application()
                N.raise_status(lib.dfc_ffi_credential_get_application(handle, i, C.byref(a)))
                applications.append(
                    Application(
                        aid=bytes(a.aid),
                        num_keys=a.num_keys,
                        key_len=a.key_len,
                        df_name=_take(a.df_name, a.df_name_len),
                        num_key_sets=a.num_key_sets,
                        iso_file_id=a.iso_file_id if a.has_iso_file_id else None,
                        delegated_slot_number=a.delegated_slot_number,
                        delegated_quota_limit=a.delegated_quota_limit,
                        delegated_free_blocks=a.delegated_free_blocks,
                        key_settings_1=a.key_settings_1,
                        key_settings_2=a.key_settings_2,
                        auth_command=a.auth_command,
                        key_set_max_size=a.key_set_max_size,
                        key_set_settings=a.key_set_settings,
                        key_set_versions=bytes(a.key_set_versions),
                        key_set_types=bytes(a.key_set_types),
                        key_set_initialized=bytes(a.key_set_initialized),
                        capability_data=bytes(a.capability_data) if a.has_capability_data else None,
                        delegated=bool(a.delegated),
                        delegated_slot_version=a.delegated_slot_version,
                        delegated_format_disabled=bool(a.delegated_format_disabled),
                        auth_commands=a.auth_commands if a.has_auth_commands else None,
                        preferred_auth_command=a.preferred_auth_command
                        if a.has_preferred_auth_command
                        else None,
                        sm_disable=a.sm_disable if a.has_sm_disable else None,
                        delete_with_app_master=bool(a.delete_with_app_master),
                    )
                )
            files: list[File] = []
            for i in range(lib.dfc_ffi_credential_file_count(handle)):
                f = N.File()
                try:
                    N.raise_status(lib.dfc_ffi_credential_get_file(handle, i, C.byref(f)))
                    data = N.variable_output(lib.dfc_ffi_credential_get_file_data, handle, i)
                    files.append(_file_model(f, data))
                finally:
                    _wipe_native(f)
            # Key slots are bounded by each owner's declared key count.
            keys: list[Key] = []
            owners = [(N.OWNER_PICC, picc_key_count, 1)] + [
                (i, a.num_keys, max(1, a.num_key_sets)) for i, a in enumerate(applications)
            ]
            for owner, count, sets in owners:
                for key_set in range(sets):
                    for slot in range(count):
                        k = N.Key()
                        try:
                            N.raise_status(
                                lib.dfc_ffi_credential_get_key(
                                    handle, owner, key_set, slot, C.byref(k)
                                )
                            )
                            keys.append(Key(owner, slot, _take(k.value, k.len), k.version, key_set))
                        finally:
                            _wipe_native(k)
            result = CredentialModel(
                Card(
                    card.generation,
                    card.storage,
                    card.uid_provenance,
                    _take(card.uid, card.uid_len),
                    bytes(card.hardware_version) if card.has_hardware_version else None,
                    bytes(card.software_version) if card.has_software_version else None,
                    bytes(card.static_signature) if card.has_static_signature else None,
                    card.nonvolatile_memory_high_water,
                    bool(card.ev2_nonfirst_resets_command_counter),
                    bytes(card.production_data) if card.has_production_data else None,
                ),
                picc_model,
                tuple(applications),
                tuple(files),
                tuple(keys),
                N.variable_output(lib.dfc_ffi_credential_get_optional_fields, handle),
            )
            return result
