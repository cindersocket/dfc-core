# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 CinderSocket
"""MIFARE Classic, Mini, Ultralight, Plus and Ultimate Magic cards, both sides.

``MifareCard`` acts as a card and ``MifareReader`` talks to one. A library built
without MIFARE reports no types and raises ``UnsupportedError`` when asked for one.
"""

from __future__ import annotations

import ctypes as C
import threading
import weakref
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import Any, Self

from . import _mifare_generated as G
from . import _native as N
from .errors import CredentialError, ProtocolError, RandomSourceError

_V = G.CONSTANTS


class MifareType(IntEnum):
    """The kind of card to be, or to talk to.

    Values:
        MINI: MIFARE Mini.
        CLASSIC_1K: MIFARE Classic 1K.
        CLASSIC_4K: MIFARE Classic 4K.
        ULTRALIGHT: Original Ultralight.
        ULTRALIGHT_C: Ultralight C.
        ULTRALIGHT_EV1: Ultralight EV1.
        ULTRALIGHT_AES: Ultralight AES.
        PLUS: MIFARE Plus.
        GEN4: Ultimate Magic Card.
    """

    MINI = _V["DFC_FFI_MIFARE_MINI"]
    CLASSIC_1K = _V["DFC_FFI_MIFARE_CLASSIC_1K"]
    CLASSIC_4K = _V["DFC_FFI_MIFARE_CLASSIC_4K"]
    ULTRALIGHT = _V["DFC_FFI_MIFARE_ULTRALIGHT"]
    ULTRALIGHT_C = _V["DFC_FFI_MIFARE_ULTRALIGHT_C"]
    ULTRALIGHT_EV1 = _V["DFC_FFI_MIFARE_ULTRALIGHT_EV1"]
    ULTRALIGHT_AES = _V["DFC_FFI_MIFARE_ULTRALIGHT_AES"]
    PLUS = _V["DFC_FFI_MIFARE_PLUS"]
    GEN4 = _V["DFC_FFI_MIFARE_GEN4"]


class MifareBehavior(IntFlag):
    """How a specimen differs from the usual silicon.

    Values:
        WEAK_NONCE: Predictable nonces.
        STATIC_NONCE: A fixed nonce.
        READABLE_KEY_B_HAS_ACCESS: A readable key B still opens.
        CHALLENGE_PAST_END: Challenges beyond the last sector.
        SET_MOD_TYPE: Takes the modulation command.
        REFUSES_FAILED_LOGIN: Answers a failed login.
        IGNORES_UNKNOWN_COMMANDS: Silent where NXP refuses.
        HAS_LEVEL2: Plus with level 2.
        REFUSES_READ_SIGNATURE: No signature command.
        FULL_COUNTER_TAKES_ZERO: A full counter takes zero.
        REFUSES_WITH_5: Refuses with 5 instead of 4.
        GEN1A_BACKDOOR: Gen 1a magic card.
        SILENT_ON_DAMAGE: Silent on damaged frames.
        HAS_BACKDOOR_KEY: Has a backdoor key.
        HIDDEN_SECTORS: Has hidden sectors.
        LOOSE_OPCODES: Accepts related opcodes.
        REFUSES_IN_CLEAR: Refuses in clear.
        FM11RF32N: FM11RF32N variant.
        SAK_IN_CASCADE: SAK 0C at the first cascade level.
    """

    WEAK_NONCE = _V["DFC_FFI_MIFARE_WEAK_NONCE"]
    STATIC_NONCE = _V["DFC_FFI_MIFARE_STATIC_NONCE"]
    READABLE_KEY_B_HAS_ACCESS = _V["DFC_FFI_MIFARE_READABLE_KEY_B_HAS_ACCESS"]
    CHALLENGE_PAST_END = _V["DFC_FFI_MIFARE_CHALLENGE_PAST_END"]
    SET_MOD_TYPE = _V["DFC_FFI_MIFARE_SET_MOD_TYPE"]
    REFUSES_FAILED_LOGIN = _V["DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN"]
    IGNORES_UNKNOWN_COMMANDS = _V["DFC_FFI_MIFARE_IGNORES_UNKNOWN_COMMANDS"]
    HAS_LEVEL2 = _V["DFC_FFI_MIFARE_HAS_LEVEL2"]
    REFUSES_READ_SIGNATURE = _V["DFC_FFI_MIFARE_REFUSES_READ_SIGNATURE"]
    FULL_COUNTER_TAKES_ZERO = _V["DFC_FFI_MIFARE_FULL_COUNTER_TAKES_ZERO"]
    REFUSES_WITH_5 = _V["DFC_FFI_MIFARE_REFUSES_WITH_5"]
    GEN1A_BACKDOOR = _V["DFC_FFI_MIFARE_GEN1A_BACKDOOR"]
    SILENT_ON_DAMAGE = _V["DFC_FFI_MIFARE_SILENT_ON_DAMAGE"]
    HAS_BACKDOOR_KEY = _V["DFC_FFI_MIFARE_HAS_BACKDOOR_KEY"]
    HIDDEN_SECTORS = _V["DFC_FFI_MIFARE_HIDDEN_SECTORS"]
    LOOSE_OPCODES = _V["DFC_FFI_MIFARE_LOOSE_OPCODES"]
    REFUSES_IN_CLEAR = _V["DFC_FFI_MIFARE_REFUSES_IN_CLEAR"]
    FM11RF32N = _V["DFC_FFI_MIFARE_FM11RF32N"]
    SAK_IN_CASCADE = _V["DFC_FFI_MIFARE_SAK_IN_CASCADE"]


class MifareOp(IntEnum):
    """One reader operation. ``ffi/dfc_ffi_mifare.h`` says what each one takes.

    Values:
        SELECT: Look for a card.
        HALT: Halt the card.
        READ: Read blocks or pages.
        WRITE: Write a block or page.
        LOGIN: Authenticate with a key.
        INCREMENT: Add to a value or counter.
        DECREMENT: Take from a value.
        RESTORE: Load a value into the transfer buffer.
        TRANSFER: Store the transfer buffer.
        MODULATION: Set Classic EV1 load modulation.
        UNLOCK: Gen 1a backdoor.
        FAST_READ: Read a run of pages.
        PASSWORD: Ultralight password login.
        VERSION: Read the version.
        READ_SIGNATURE: Read the originality signature.
        READ_COUNTER: Read a counter.
        CHECK_TEARING: Check a counter's tearing flag.
        SELECT_VIRTUAL_CARD: Select a virtual card.
        WRITE_SIGNATURE: Write part of the signature.
        LOCK_SIGNATURE: Lock or unlock the signature.
        ACTIVATE: Start ISO-DEP on a Plus.
        DESELECT: End ISO-DEP.
        MESSAGE: Any other message over ISO-DEP.
        PERSONALIZE: Write a Plus level 0 block.
        COMMIT: Commit a Plus personalization.
        SETTINGS: Magic card settings.
    """

    SELECT = _V["DFC_FFI_MIFARE_OP_SELECT"]
    HALT = _V["DFC_FFI_MIFARE_OP_HALT"]
    READ = _V["DFC_FFI_MIFARE_OP_READ"]
    WRITE = _V["DFC_FFI_MIFARE_OP_WRITE"]
    LOGIN = _V["DFC_FFI_MIFARE_OP_LOGIN"]
    INCREMENT = _V["DFC_FFI_MIFARE_OP_INCREMENT"]
    DECREMENT = _V["DFC_FFI_MIFARE_OP_DECREMENT"]
    RESTORE = _V["DFC_FFI_MIFARE_OP_RESTORE"]
    TRANSFER = _V["DFC_FFI_MIFARE_OP_TRANSFER"]
    MODULATION = _V["DFC_FFI_MIFARE_OP_MODULATION"]
    UNLOCK = _V["DFC_FFI_MIFARE_OP_UNLOCK"]
    FAST_READ = _V["DFC_FFI_MIFARE_OP_FAST_READ"]
    PASSWORD = _V["DFC_FFI_MIFARE_OP_PASSWORD"]
    VERSION = _V["DFC_FFI_MIFARE_OP_VERSION"]
    READ_SIGNATURE = _V["DFC_FFI_MIFARE_OP_READ_SIGNATURE"]
    READ_COUNTER = _V["DFC_FFI_MIFARE_OP_READ_COUNTER"]
    CHECK_TEARING = _V["DFC_FFI_MIFARE_OP_CHECK_TEARING"]
    SELECT_VIRTUAL_CARD = _V["DFC_FFI_MIFARE_OP_SELECT_VIRTUAL_CARD"]
    WRITE_SIGNATURE = _V["DFC_FFI_MIFARE_OP_WRITE_SIGNATURE"]
    LOCK_SIGNATURE = _V["DFC_FFI_MIFARE_OP_LOCK_SIGNATURE"]
    ACTIVATE = _V["DFC_FFI_MIFARE_OP_ACTIVATE"]
    DESELECT = _V["DFC_FFI_MIFARE_OP_DESELECT"]
    MESSAGE = _V["DFC_FFI_MIFARE_OP_MESSAGE"]
    PERSONALIZE = _V["DFC_FFI_MIFARE_OP_PERSONALIZE"]
    COMMIT = _V["DFC_FFI_MIFARE_OP_COMMIT"]
    SETTINGS = _V["DFC_FFI_MIFARE_OP_SETTINGS"]


class MifareError(ProtocolError):
    """A reader operation failed. ``refusal`` is the card's code, or FF for silence."""

    def __init__(self, status: int, refusal: int) -> None:
        """Create an error from a reader status.

        Args:
            status: DfcReaderStatus of the operation.
            refusal: The card's code or status, or FF for silence.
        """
        self.refusal = refusal
        super().__init__(
            status, f"MIFARE operation failed with status {status}, refusal 0x{refusal:02X}"
        )


@dataclass(frozen=True)
class MifareFrame:
    """A frame as on air. A frame of zero bits is silence.

    Attributes:
        data: The octets, ``(bits + 7) // 8`` of them.
        parity: One bit for each whole octet, the first in the top bit. None means that the
            radio already checked it, which only a reader takes.
        bits: Data bits, without parity.
    """

    data: bytes = b""
    parity: bytes | None = b""
    bits: int = 0


@dataclass(frozen=True)
class MifareIdentity:
    """What selection learns of a card.

    Attributes:
        uid: 4, 7 or 10 octets.
        atqa: Two octets in transmission order.
        sak: Select acknowledge.
    """

    uid: bytes
    atqa: bytes
    sak: int


@dataclass(frozen=True)
class CredentialFileInfo:
    """What a credential file holds, from its first octets.

    Attributes:
        is_text: Whether it is the text encoding.
        version: Format version.
        card_type: The value that the credential format lists.
    """

    is_text: bool
    version: int
    card_type: int


def _bit_set(bits: int) -> frozenset[MifareType]:
    return frozenset(kind for kind in MifareType if bits >> kind & 1)


def mifare_types() -> frozenset[MifareType]:
    """The types this library can act as.

    Returns:
        An empty set from a library built without MIFARE.
    """
    return _bit_set(N.library().dfc_ffi_mifare_types())


def mifare_reader_types() -> frozenset[MifareType]:
    """The types this library can talk to.

    Returns:
        An empty set from a library built without MIFARE.
    """
    return _bit_set(N.library().dfc_ffi_mifare_reader_types())


def probe_credential_file(head: bytes) -> CredentialFileInfo:
    """Identify a credential file, DESFire ones included, from its first octets.

    Args:
        head: The start of the file.

    Returns:
        The encoding, version and card type.

    Raises:
        CredentialError: If the octets are not a credential file or end too early.
    """
    info = G.FileInfo()
    _raw, pointer = N.byte_pointer(head)
    status = N.library().dfc_ffi_mifare_probe_file(pointer, len(head), C.byref(info))
    # Unsupported still says what was read.
    if status not in (0, _V["DFC_FFI_MODEL_UNSUPPORTED"]):
        if status < 0:
            N.raise_status(status)
        raise CredentialError(status, "not a recognised credential file")
    return CredentialFileInfo(bool(info.is_text), info.version, info.card_type)


def _sized(frame: MifareFrame) -> tuple[Any, Any]:
    """The frame's buffers, refused when shorter than what ``bits`` makes native code read."""
    bits = N.unsigned(frame.bits, 32, "bits")
    short_parity = frame.parity is not None and len(frame.parity) < (bits // 8 + 7) // 8
    if len(frame.data) < (bits + 7) // 8 or short_parity:
        N.raise_status(N.INVALID_ARGUMENT)
    _data, data = N.byte_pointer(frame.data)
    if frame.parity is None:
        return data, None
    _parity, parity = N.byte_pointer(frame.parity)
    return data, parity


def _frame(data: Any, parity: Any, bits: int) -> MifareFrame:
    return MifareFrame(bytes(data[: (bits + 7) // 8]), bytes(parity[: (bits // 8 + 7) // 8]), bits)


class _Owned:
    """A native handle that is closed once, and never used after that."""

    _name: str

    def _own(self, handle: C.c_void_p, free: Callable[[C.c_void_p], None]) -> None:
        self._lock = threading.RLock()
        self._handle = handle
        self._finalizer = weakref.finalize(self, free, handle)

    def _open(self) -> C.c_void_p:
        if not self._finalizer.alive:
            raise RuntimeError(f"{self._name} is closed")
        return self._handle

    def close(self) -> None:
        """Wipe and release the native object. Repeated calls are safe."""
        with self._lock:
            self._finalizer()

    def __enter__(self) -> Self:
        self._open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class MifareCard(_Owned):
    """A card in process. ``exchange`` answers one frame."""

    _name = "MIFARE card"

    def __init__(
        self,
        card_type: MifareType,
        *,
        image: bytes,
        uid: bytes = b"",
        atqa: bytes = b"\x00\x00",
        sak: int = 0,
        record: bytes | None = None,
        behavior: MifareBehavior | int = 0,
        static_nonce: int = 0,
        static_nonce_b: int = 0,
        ats: bytes = b"",
        backdoor_key: bytes = bytes(6),
        nested_seeds: Sequence[int] = (),
        random: Callable[[int], bytes] | None = None,
    ) -> None:
        """Make a card. Everything given is copied.

        Args:
            card_type: The card to be.
            image: Its blocks or pages in order, keys included.
            uid: 4 or 7 octets.
            atqa: Two octets in transmission order.
            sak: Select acknowledge. A Plus derives its own.
            record: What a card keeps outside its blocks or pages.
            behavior: How the specimen differs from the usual silicon.
            static_nonce: For a login with key A.
            static_nonce_b: For a login with key B.
            ats: Plus only. Empty selects a default.
            backdoor_key: Six octets, with HAS_BACKDOOR_KEY.
            nested_seeds: One per sector of a Classic with predictable nested challenges.
            random: Source of the card's random octets, for deterministic tests only.

        Raises:
            InvalidArgumentError: If a value does not fit the card.
            UnsupportedError: If the library was built without the card.
        """
        options = G.Options()
        options.type = N.unsigned(card_type, 32, "card_type")
        options.behavior = N.unsigned(behavior, 32, "behavior")
        options.static_nonce = N.unsigned(static_nonce, 32, "static_nonce")
        options.static_nonce_b = N.unsigned(static_nonce_b, 32, "static_nonce_b")
        options.sak = N.unsigned(sak, 8, "sak")
        for field, value in (
            ("uid", uid),
            ("atqa", atqa),
            ("ats", ats),
            ("backdoor_key", backdoor_key),
        ):
            target = getattr(options, field)
            exact = field in ("atqa", "backdoor_key")
            if len(value) > len(target) or (exact and len(value) != len(target)):
                N.raise_status(N.INVALID_ARGUMENT)
            target[: len(value)] = value
        options.uid_length = len(uid)
        image_raw, _ = N.byte_pointer(image)
        options.image = C.addressof(image_raw)
        options.image_length = len(image)
        record_raw = None
        if record is not None:
            record_raw, _ = N.byte_pointer(record)
            options.record = C.addressof(record_raw)
            options.record_length = len(record)
        seeds = (C.c_uint16 * max(1, len(nested_seeds)))(
            *[N.unsigned(seed, 16, "nested seed") for seed in nested_seeds]
        )
        if nested_seeds:
            options.nested_seeds = C.addressof(seeds)
            options.nested_seed_count = len(nested_seeds)
        options.random = self._source(random)
        out = G.Handle()
        try:
            N.raise_status(N.library().dfc_ffi_mifare_create(C.byref(options), C.byref(out)))
        finally:
            N.secure_zero(image_raw)
            if record_raw is not None:
                N.secure_zero(record_raw)
        self._own(out, N.library().dfc_ffi_mifare_free)

    def _source(self, random: Callable[[int], bytes] | None) -> int | None:
        self._random = random
        self._callback_error: BaseException | None = None
        self._callback = N.RANDOM_CALLBACK(self._random_callback) if random else None
        return C.cast(self._callback, C.c_void_p).value if self._callback else None

    def _random_callback(self, _context: int, buffer: Any, length: int) -> int:
        try:
            assert self._random is not None
            result = self._random(length)
            if len(result) != length:
                raise ValueError(f"random source returned {len(result)} bytes, expected {length}")
            C.memmove(buffer, result, length)
            return 0
        except BaseException as exc:  # noqa: BLE001, nothing may unwind through C
            self._callback_error = exc
            return N.RANDOM_FAILED

    @classmethod
    def load(cls, content: bytes, random: Callable[[int], bytes] | None = None) -> Self:
        """The card in a text or binary credential file.

        Args:
            content: The whole file.
            random: Source of the card's random octets, for deterministic tests only.

        Returns:
            An owned card.

        Raises:
            CredentialError: If the file cannot be read.
            UnsupportedError: If the library was built without MIFARE.
        """
        card = cls.__new__(cls)
        callback = card._source(random)
        out = G.Handle()
        error = N.Error()
        raw, pointer = N.byte_pointer(content)
        try:
            status = N.library().dfc_ffi_mifare_load(
                pointer, len(content), callback, None, C.byref(out), C.byref(error)
            )
        finally:
            N.secure_zero(raw)
        if status != N.OK:
            if status < 0:
                N.raise_status(status)
            raise CredentialError(status, error.message.decode(errors="replace"), error.line)
        card._own(out, N.library().dfc_ffi_mifare_free)
        return card

    @property
    def card_type(self) -> MifareType:
        """The type the card was made as.

        Returns:
            The type.

        Raises:
            RuntimeError: If it is closed.
        """
        with self._lock:
            out = C.c_uint32()
            N.raise_status(N.library().dfc_ffi_mifare_type(self._open(), C.byref(out)))
            return MifareType(out.value)

    def exchange(self, frame: MifareFrame) -> MifareFrame:
        """Answer one frame of a reader.

        Args:
            frame: The reader's frame, with its parity.

        Returns:
            The reply, of zero bits for silence.

        Raises:
            InvalidArgumentError: If the frame is shorter than its bit count.
            RandomSourceError: If the random source fails.
            RuntimeError: If it is closed.
            DfcError: If the native call fails.
        """
        with self._lock:
            library = N.library()
            handle = self._open()
            data, parity = _sized(frame)
            capacity = library.dfc_ffi_mifare_frame_capacity()
            reply = (C.c_uint8 * capacity)()
            reply_parity = (C.c_uint8 * ((capacity + 7) // 8))()
            bits = C.c_size_t()
            status = library.dfc_ffi_mifare_exchange(
                handle, data, parity, frame.bits, reply, reply_parity, capacity, C.byref(bits)
            )
            if self._callback_error is not None:
                error, self._callback_error = self._callback_error, None
                raise RandomSourceError(N.RANDOM_FAILED, "MIFARE random source failed") from error
            N.raise_status(status)
            return _frame(reply, reply_parity, bits.value)

    def field_off(self) -> None:
        """Take the field away.

        Raises:
            RuntimeError: If it is closed.
            DfcError: If the native call fails.
        """
        with self._lock:
            N.raise_status(N.library().dfc_ffi_mifare_field_off(self._open()))

    def _export(self, name: str) -> bytes:
        with self._lock:
            return N.variable_output(getattr(N.library(), f"dfc_ffi_mifare_{name}"), self._open())

    def export_image(self) -> bytes:
        """The blocks or pages as they stand.

        Returns:
            A copy, keys included.

        Raises:
            RuntimeError: If it is closed.
            DfcError: If the native call fails.
        """
        return self._export("export_image")

    def export_record(self) -> bytes:
        """The record as it stands.

        Returns:
            A copy, empty for cards that keep none.

        Raises:
            RuntimeError: If it is closed.
            DfcError: If the native call fails.
        """
        return self._export("export_record")

    def encode(self) -> bytes:
        """A binary credential file of the card as it stands.

        Returns:
            The file.

        Raises:
            RuntimeError: If it is closed.
            DfcError: If the native call fails.
        """
        return self._export("encode")

    def write_text(self) -> str:
        """A text credential file of the card as it stands.

        Returns:
            The file.

        Raises:
            RuntimeError: If it is closed.
            DfcError: If the native call fails.
        """
        return self._export("write_text").decode()


class MifareReader(_Owned):
    """Talks to a card through a radio of the caller's.

    ``run`` carries out one operation over a transport that takes a request frame
    and returns the card's answer. ``begin`` and ``step`` do the same by hand.
    """

    _name = "MIFARE reader"

    def __init__(self, card_type: MifareType) -> None:
        """Make a reader.

        Args:
            card_type: The type the card acts as.

        Raises:
            UnsupportedError: If the library was built without the card.
        """
        out = G.Handle()
        kind = N.unsigned(card_type, 32, "card_type")
        N.raise_status(N.library().dfc_ffi_mifare_reader_new(kind, C.byref(out)))
        self._own(out, N.library().dfc_ffi_mifare_reader_free)

    def begin(
        self,
        operation: MifareOp,
        *,
        address: int = 0,
        count: int = 0,
        amount: int = 0,
        option: int = 0,
        key: bytes = b"",
        random: bytes = b"",
        data: bytes = b"",
    ) -> None:
        """Start an operation.

        Args:
            operation: What to do.
            address: Block, page or key number.
            count: How many blocks or pages.
            amount: For value operations.
            option: Variant of the operation.
            key: Key or password.
            random: A challenge nobody can predict, for a login.
            data: What to write or send.

        Raises:
            MifareError: If the operation does not fit the arguments or the card's state.
            RuntimeError: If it is closed.
        """
        request = G.Operation()
        for field, value in (
            ("operation", operation),
            ("address", address),
            ("count", count),
            ("amount", amount),
            ("option", option),
        ):
            setattr(request, field, N.unsigned(value, 32, field))
        buffers = []
        for field, content in (("key", key), ("random", random), ("data", data)):
            raw, _ = N.byte_pointer(content)
            buffers.append(raw)
            setattr(request, field, C.addressof(raw) if content else None)
            setattr(request, f"{field}_length", len(content))
        try:
            with self._lock:
                status = N.library().dfc_ffi_mifare_reader_begin(self._open(), C.byref(request))
                if status != N.OK:
                    self._fail(status)
        finally:
            for raw in buffers:
                N.secure_zero(raw)

    def step(self, answer: MifareFrame | None = None) -> MifareFrame | None:
        """Take the card's answer and say what to send next.

        Args:
            answer: The card's reply, None before the first request.

        Returns:
            The next request, or None when the operation has succeeded.

        Raises:
            MifareError: If the operation failed. The card then has to be selected again,
                except as ``ffi/dfc_ffi_mifare.h`` says for a Plus.
            RuntimeError: If it is closed.
        """
        answer = answer or MifareFrame()
        with self._lock:
            library = N.library()
            handle = self._open()
            data, parity = _sized(answer)
            capacity = library.dfc_ffi_mifare_frame_capacity()
            request = (C.c_uint8 * capacity)()
            request_parity = (C.c_uint8 * ((capacity + 7) // 8))()
            bits = C.c_size_t()
            status = library.dfc_ffi_mifare_reader_step(
                handle,
                data,
                parity,
                answer.bits,
                request,
                request_parity,
                capacity,
                C.byref(bits),
            )
            if status == N.READER_PENDING:
                return _frame(request, request_parity, bits.value)
            if status != N.OK:
                self._fail(status)
            return None

    def _fail(self, status: int) -> None:
        if status < 0:
            N.raise_status(status)
        raise MifareError(status, self.refusal)

    def run(
        self,
        transport: Callable[[MifareFrame], MifareFrame],
        operation: MifareOp,
        **arguments: Any,
    ) -> bytes:
        """Carry out one operation and return what it brought.

        Args:
            transport: Takes a request frame and returns the card's answer. If it raises, the
                operation is aborted and the card has to be selected again.
            operation: What to do.
            arguments: As for ``begin``.

        Returns:
            The result, empty when the operation brings none.

        Raises:
            MifareError: If the operation failed.
            RuntimeError: If it is closed.
        """
        with self._lock:
            self.begin(operation, **arguments)
            try:
                request = self.step()
                while request is not None:
                    request = self.step(transport(request))
            except BaseException:
                self.abort()
                raise
            return self.result()

    def abort(self) -> None:
        """End an operation whose exchange failed on the way.

        Raises:
            RuntimeError: If it is closed.
        """
        with self._lock:
            N.library().dfc_ffi_mifare_reader_abort(self._open())

    def assume_selected(self, identity: MifareIdentity) -> None:
        """For a radio that selects cards itself, in place of SELECT.

        Args:
            identity: The card that the radio selected.

        Raises:
            InvalidArgumentError: If the identity is not a valid one.
            RuntimeError: If it is closed.
        """
        out = G.Identity()
        if len(identity.uid) > len(out.uid) or len(identity.atqa) != len(out.atqa):
            N.raise_status(N.INVALID_ARGUMENT)
        out.uid[: len(identity.uid)] = identity.uid
        out.uid_length = len(identity.uid)
        out.atqa[:] = identity.atqa
        out.sak = N.unsigned(identity.sak, 8, "sak")
        with self._lock:
            N.raise_status(
                N.library().dfc_ffi_mifare_reader_assume_selected(self._open(), C.byref(out))
            )

    @property
    def identity(self) -> MifareIdentity:
        """The card that is selected.

        Returns:
            Its identity.

        Raises:
            InvalidArgumentError: If no card is selected.
            RuntimeError: If it is closed.
        """
        with self._lock:
            out = G.Identity()
            N.raise_status(N.library().dfc_ffi_mifare_reader_identity(self._open(), C.byref(out)))
            return MifareIdentity(bytes(out.uid[: out.uid_length]), bytes(out.atqa), out.sak)

    def result(self) -> bytes:
        """What the last operation brought.

        Returns:
            A copy of the result.

        Raises:
            RuntimeError: If it is closed.
        """
        with self._lock:
            return N.variable_output(N.library().dfc_ffi_mifare_reader_result, self._open())

    @property
    def refusal(self) -> int:
        """Why the card refused.

        Returns:
            Its code or status, or FF for silence.

        Raises:
            RuntimeError: If it is closed.
        """
        with self._lock:
            return int(N.library().dfc_ffi_mifare_reader_refusal(self._open()))

    @property
    def extra_time(self) -> int:
        """How much longer the card asked to have for the next answer.

        Returns:
            A multiple of the usual limit, usually zero.

        Raises:
            RuntimeError: If it is closed.
        """
        with self._lock:
            return int(N.library().dfc_ffi_mifare_reader_extra_time(self._open()))
