"""Each MIFARE reader of this library against its card: login, write, read and refusal."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import pytest

from dfc_core import (
    CredentialError,
    InvalidArgumentError,
    MifareBehavior,
    MifareCard,
    MifareError,
    MifareFrame,
    MifareOp,
    MifareReader,
    MifareType,
    RandomSourceError,
    UnsupportedError,
    mifare_reader_types,
    mifare_types,
    probe_credential_file,
)

EXAMPLES = Path(__file__).resolve().parents[3] / "examples" / "credentials"
BUILT = bool(mifare_types())
if os.environ.get("DFC_EXPECT_MIFARE") and mifare_types() != frozenset(MifareType):
    raise AssertionError(f"this library should carry every MIFARE card, not {mifare_types()}")
needs_mifare = pytest.mark.skipif(not BUILT, reason="libdfc was built without MIFARE")

CARD_ERROR = 6
CHALLENGE = bytes(range(9, 25))
BLOCK = bytes([0x3C]) * 16
UID = bytes([0x04, 1, 2, 3, 4, 5, 6])

CLASSIC = (MifareType.MINI, MifareType.CLASSIC_1K, MifareType.CLASSIC_4K, MifareType.GEN4)
SIZES = {
    MifareType.MINI: 320,
    MifareType.CLASSIC_1K: 1024,
    MifareType.CLASSIC_4K: 4096,
    MifareType.ULTRALIGHT: 64,
    MifareType.ULTRALIGHT_C: 192,
    MifareType.ULTRALIGHT_EV1: 80,
    MifareType.ULTRALIGHT_AES: 240,
    MifareType.PLUS: 2048,
    MifareType.GEN4: 4096,
}


@dataclass
class Specimen:
    kind: MifareType
    image: bytes
    record: bytes | None

    def card(self) -> MifareCard:
        length = 4 if self.kind in (MifareType.MINI, MifareType.CLASSIC_1K) else 7
        return MifareCard(
            self.kind,
            image=self.image,
            record=self.record,
            uid=UID[:length],
            atqa=bytes([0x44, 0]),
        )


def specimen(kind: MifareType) -> Specimen:
    """A card with a sector or pages that factory keys and passwords open."""
    image = bytearray((i * 31 + i // 256) & 0xFF for i in range(SIZES[kind]))
    record: bytearray | None = None
    image[48:64] = bytes([0xFF]) * 16
    image[54:58] = bytes.fromhex("FF078069")
    if kind in (MifareType.ULTRALIGHT_C, MifareType.ULTRALIGHT_AES):
        image = bytearray(len(image))
        if kind == MifareType.ULTRALIGHT_C:
            image[0x2A * 4] = 0x30
        else:
            image[0x29 * 4 + 3] = 0x3C
            record = bytearray(73)
    elif kind == MifareType.ULTRALIGHT:
        image[8:16] = bytes(8)
    elif kind == MifareType.ULTRALIGHT_EV1:
        image = bytearray(len(image))
        image[16 * 4 + 3] = 0xFF
        record = bytearray(73)
    elif kind == MifareType.PLUS:
        image[48 + 5] = 0x0F
        record = bytearray(1426)
        record[0], record[1] = 3, 0x1F
        record[2 + 5 * 16 : 2 + 6 * 16] = bytes([0x22]) * 16
    elif kind == MifareType.GEN4:
        record = bytearray(30)
        record[24], record[26], record[28] = 0x44, 0x08, 0xFF
        image[0] = 4
        image[4] = image[0] ^ image[1] ^ image[2] ^ image[3]
    return Specimen(kind, bytes(image), None if record is None else bytes(record))


def refused(
    reader: MifareReader, card: MifareCard, operation: MifareOp, **arguments
) -> MifareError:
    with pytest.raises(MifareError) as caught:
        reader.run(card.exchange, operation, **arguments)
    return caught.value


@needs_mifare
def test_every_type_is_built() -> None:
    assert mifare_types() == mifare_reader_types() == frozenset(MifareType)


@needs_mifare
@pytest.mark.parametrize("kind", CLASSIC, ids=lambda kind: kind.name)
def test_classic_reader_against_its_card(kind: MifareType) -> None:
    spec = specimen(kind)
    with spec.card() as card, MifareReader(kind) as reader:
        assert card.card_type == kind
        uid = reader.run(card.exchange, MifareOp.SELECT)
        assert uid == reader.identity.uid
        login = {"random": CHALLENGE[:4]}
        reader.run(card.exchange, MifareOp.LOGIN, key=bytes([0xFF]) * 6, **login)
        reader.run(card.exchange, MifareOp.WRITE, address=1, data=BLOCK)
        assert reader.run(card.exchange, MifareOp.READ, address=1, count=1) == BLOCK
        assert card.export_image()[16:32] == BLOCK
        # A wrong key is refused, and the card drops out until selected again.
        card.field_off()
        reader.run(card.exchange, MifareOp.SELECT)
        refused(reader, card, MifareOp.LOGIN, key=bytes(6), **login)
        with pytest.raises(MifareError):
            reader.run(card.exchange, MifareOp.READ, address=1, count=1)


@needs_mifare
@pytest.mark.parametrize(
    "kind",
    [
        MifareType.ULTRALIGHT,
        MifareType.ULTRALIGHT_C,
        MifareType.ULTRALIGHT_EV1,
        MifareType.ULTRALIGHT_AES,
    ],
    ids=lambda kind: kind.name,
)
def test_ultralight_reader_against_its_card(kind: MifareType) -> None:
    spec = specimen(kind)
    challenge = {MifareType.ULTRALIGHT_C: 8, MifareType.ULTRALIGHT_AES: 16}.get(kind)
    with spec.card() as card, MifareReader(kind) as reader:
        assert reader.run(card.exchange, MifareOp.SELECT) == UID
        if challenge:
            reader.run(card.exchange, MifareOp.LOGIN, key=bytes(16), random=CHALLENGE[:challenge])
        if kind == MifareType.ULTRALIGHT_EV1:
            reader.run(card.exchange, MifareOp.PASSWORD, key=bytes(4))
        reader.run(card.exchange, MifareOp.WRITE, address=5, data=BLOCK[:4])
        pages = reader.run(card.exchange, MifareOp.READ, address=5, count=4)
        assert pages == BLOCK[:4] + spec.image[24:36]
        assert card.export_image()[20:24] == BLOCK[:4]
        card.field_off()
        reader.run(card.exchange, MifareOp.SELECT)
        if challenge:
            refused(
                reader,
                card,
                MifareOp.LOGIN,
                key=bytes([7]) * 16,
                random=CHALLENGE[:challenge],
            )
        elif kind == MifareType.ULTRALIGHT_EV1:
            error = refused(reader, card, MifareOp.PASSWORD, key=bytes([1, 2, 3, 4]))
            assert error.status == CARD_ERROR
        else:
            error = refused(reader, card, MifareOp.READ, address=0xC0, count=4)
            assert error.status == CARD_ERROR


@needs_mifare
def test_plus_reader_against_its_card() -> None:
    spec = specimen(MifareType.PLUS)
    with spec.card() as card, MifareReader(MifareType.PLUS) as reader:
        reader.run(card.exchange, MifareOp.SELECT)
        assert reader.run(card.exchange, MifareOp.ACTIVATE, option=8)
        login = {"address": 0x4000, "option": 1, "random": CHALLENGE}
        reader.run(card.exchange, MifareOp.LOGIN, key=bytes([0x22]) * 16, **login)
        reader.run(card.exchange, MifareOp.WRITE, address=1, data=BLOCK)
        assert reader.run(card.exchange, MifareOp.READ, address=1, count=1) == BLOCK
        assert refused(reader, card, MifareOp.LOGIN, key=bytes(16), **login).refusal != 0
        reader.run(card.exchange, MifareOp.DESELECT)
        assert card.export_image()[16:32] == BLOCK
        assert card.export_record()[:2] == bytes([3, 0x1F])


@needs_mifare
def test_magic_card_settings_need_the_password() -> None:
    spec = specimen(MifareType.GEN4)
    with spec.card() as card, MifareReader(MifareType.GEN4) as reader:
        reader.run(card.exchange, MifareOp.SELECT)
        settings = reader.run(card.exchange, MifareOp.SETTINGS, address=0xC6, key=bytes(4))
        # The card ends its settings with two octets of its own.
        assert settings[:30] == spec.record and len(settings) == 32
        refused(reader, card, MifareOp.SETTINGS, address=0xC6, key=bytes([9]) * 4)


@needs_mifare
def test_manual_steps_abort_and_assumed_selection() -> None:
    spec = specimen(MifareType.ULTRALIGHT)
    with spec.card() as card, MifareReader(MifareType.ULTRALIGHT) as reader:
        reader.begin(MifareOp.SELECT)
        request = reader.step()
        while request is not None:
            request = reader.step(card.exchange(request))
        identity = reader.identity
        assert identity.uid == UID and reader.extra_time == 0

        def broken(_frame: MifareFrame) -> MifareFrame:
            raise OSError("radio failed")

        with pytest.raises(OSError):
            reader.run(broken, MifareOp.READ, address=4, count=4)
        with pytest.raises(MifareError):
            reader.run(card.exchange, MifareOp.HALT)
        reader.assume_selected(identity)
        assert reader.identity == identity
        with pytest.raises(MifareError):
            reader.run(card.exchange, MifareOp.RESTORE)
        # A frame shorter than its bit count never reaches native code.
        for short in (MifareFrame(b"", b"", 8), MifareFrame(b"\x30", b"", 8)):
            with pytest.raises(InvalidArgumentError):
                card.exchange(short)
    with pytest.raises(RuntimeError):
        card.export_image()


@needs_mifare
@pytest.mark.parametrize(
    "name",
    [
        "mini",
        "classic-1k",
        "classic-1k-clone",
        "classic-4k-partial",
        "ultralight",
        "ultralight-c",
        "ultralight-ev1",
        "ultralight-aes",
        "plus",
        "ultimate-magic",
    ],
)
def test_credential_files_load_and_save(name: str) -> None:
    text = (EXAMPLES / f"v8-{name}.dfc").read_bytes()
    binary = (EXAMPLES / f"v8-{name}.dfcb").read_bytes()
    for content in (text, binary):
        info = probe_credential_file(content)
        assert (info.version, info.is_text) == (8, content == text)
        with MifareCard.load(content) as card:
            assert card.encode() == binary
            assert card.write_text() == text.decode()
    with pytest.raises(CredentialError):
        MifareCard.load(text[:20])


@needs_mifare
def test_bad_options_and_failing_random_source() -> None:
    spec = specimen(MifareType.CLASSIC_1K)
    with pytest.raises(InvalidArgumentError):
        MifareCard(spec.kind, image=spec.image[:-1], uid=UID[:4])
    with pytest.raises(InvalidArgumentError):
        MifareCard(spec.kind, image=spec.image, uid=bytes(8))

    def broken(_length: int) -> bytes:
        raise OSError("no entropy")

    card = MifareCard(
        spec.kind,
        image=spec.image,
        uid=UID[:4],
        atqa=bytes([4, 0]),
        behavior=MifareBehavior(0),
        random=broken,
    )
    with card, MifareReader(spec.kind) as reader:
        reader.run(card.exchange, MifareOp.SELECT)
        with pytest.raises(RandomSourceError):
            reader.run(card.exchange, MifareOp.LOGIN, key=bytes([0xFF]) * 6, random=CHALLENGE[:4])


@pytest.mark.skipif(BUILT, reason="libdfc carries MIFARE")
def test_a_library_without_mifare_says_so() -> None:
    assert not mifare_reader_types()
    with pytest.raises(UnsupportedError):
        MifareReader(MifareType.CLASSIC_1K)
    with pytest.raises(UnsupportedError):
        MifareCard(MifareType.CLASSIC_1K, image=bytes(1024), uid=bytes(4))
