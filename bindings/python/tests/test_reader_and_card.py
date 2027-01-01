"""The DESFire reader of this library against its virtual card."""

from __future__ import annotations

import pytest

from dfc_core import (
    CardError,
    Command,
    CommunicationMode,
    Credential,
    Reader,
    VirtualPicc,
)

KEY = bytes(16)
SIZE = 32


def card_text(generation: str) -> str:
    zero = " ".join(["00"] * 16)
    data = " ".join(["00"] * SIZE)
    lines = [
        "Filetype: DFC Credential",
        "Version: 8",
        f"Card Generation: {generation}",
        "Card Storage: 4096",
        "UID: 04 22 33 44 55 66 77",
        "UID Provenance: Random",
        "PICC Key Settings 1: 0F",
        "PICC Key Settings 2: 01",
        "PICC Authentication Commands: ISO",
        "PICC Preferred Authentication Command: ISO",
        "PICC Key Count: 1",
        f"PICC Key 00: {zero}",
        "PICC Key 00 Version: 00",
        "PICC File Count: 0",
        "Application Count: 1",
        "Application 00 AID: 01 02 03",
        "Application 00 Key Settings 1: 0F",
        "Application 00 Key Settings 2: 81",
        "Application 00 Authentication Commands: "
        + ("AES" if generation == "EV1" else "AES, EV2First, EV2NonFirst"),
        "Application 00 Preferred Authentication Command: AES",
        "Application 00 Key Count: 1",
        f"Application 00 Key 00: {zero}",
        "Application 00 Key 00 Version: 00",
        "Application 00 File Count: 1",
    ]
    lines += [
        f"Application 00 File 00 {field}"
        for field in (
            "Number: 00",
            "Type: Standard Data",
            "Communication Settings: 03",
            "Access Rights: 00 00",
            f"Size: {SIZE}",
            f"Data: {data}",
            "Data Complete: 1",
        )
    ]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("generation", ["EV1", "EV2", "EV3"])
def test_reader_logs_in_writes_and_reads_its_card(generation: str) -> None:
    payload = bytes(range(SIZE))
    full = CommunicationMode.ENCIPHERED
    with Credential.parse(card_text(generation)) as credential, VirtualPicc(credential) as picc:
        picc.activate()
        with Reader(picc) as reader:

            def login(key: bytes) -> None:
                if generation == "EV1":
                    reader.authenticate(0xAA, 0, key)
                else:
                    reader.authenticate_ev2(0, key)

            reader.exchange(Command.select_application(bytes.fromhex("010203")))
            # Nothing is open to a reader that has not logged in.
            with pytest.raises(CardError) as caught:
                reader.exchange(Command.read_data(0, 0, SIZE))
            assert caught.value.card_status == 0xAE
            login(KEY)
            reader.write_data(0, 0, payload, full)
            assert reader.exchange(Command.read_data(0, 0, SIZE), full).data == payload
            with pytest.raises(CardError) as caught:
                login(bytes([1]) * 16)
            assert caught.value.card_status == 0xAE
            login(KEY)
            assert reader.exchange(Command.read_data(0, 0, SIZE), full).data == payload
