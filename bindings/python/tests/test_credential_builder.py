"""Building credentials from Python values.

Building from what ``model()`` returned must lose nothing, a change must survive it, and a
card made from nothing must work with the reader.
"""

from __future__ import annotations

import dataclasses
from dataclasses import replace
from pathlib import Path

import pytest

from dfc_core import (
    Command,
    Credential,
    CredentialError,
    DfcError,
    InvalidArgumentError,
    Reader,
    VirtualPicc,
)
from dfc_core.models import (
    Application,
    Card,
    CommunicationMode,
    CredentialModel,
    File,
    FileType,
    Key,
    PiccSettings,
)

ROOT = Path(__file__).parents[3]
EXAMPLES = sorted(
    path
    for path in (ROOT / "examples" / "credentials").glob("v*.dfcb")
    if path.stem.split("-", 1)[1] in {"minimal", "maximal", "auth-commands"}
)
APPLICATION_KEY = bytes(range(16))


def rebuild(credential: Credential) -> bytes:
    with Credential.from_model(credential.model()) as built:
        return built.encode()


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.stem)
def test_rebuilding_an_example_loses_nothing(path: Path) -> None:
    with Credential.load(path.read_bytes()) as credential:
        assert rebuild(credential) == credential.encode()


def test_rebuilding_every_replay_credential_loses_nothing() -> None:
    contents = {
        line.partition(" ")[2]
        for path in (ROOT / "tests" / "replay-plans").glob("*.plan")
        for line in path.read_text().splitlines()
        if line.startswith(("credential ", "final "))
    } - {"-"}
    assert len(contents) > 700
    unsupported = 0
    for content in contents:
        try:
            credential = Credential.load(bytes.fromhex(content))
        except DfcError:
            unsupported += 1
            continue
        with credential:
            assert rebuild(credential) == credential.encode()
    assert unsupported < len(contents) // 10


def test_optional_fields_survive() -> None:
    # Extension C0 is optional and unknown to this version.
    minimal = bytearray((ROOT / "examples" / "credentials" / "v8-minimal.dfcb").read_bytes())
    assert minimal[1] < 0x7D
    minimal[1] += 3
    content = bytes(minimal) + bytes.fromhex("C00155")
    with Credential.load(content) as credential:
        assert credential.model().optional_fields
        assert rebuild(credential) == credential.encode() == content


def model() -> CredentialModel:
    return CredentialModel(
        Card(generation=3, storage=8192, uid_provenance=1, uid=bytes.fromhex("04112233445566")),
        PiccSettings(num_keys=1, key_len=16, key_settings_1=0x0F, key_settings_2=0x81),
        (
            Application(
                aid=bytes.fromhex("0A0B0C"),
                num_keys=2,
                key_len=16,
                key_settings_1=0x0F,
                key_settings_2=0x82,
                auth_command=0xAA,
            ),
        ),
        (
            File(
                owner=0,
                number=1,
                type=FileType.STANDARD_DATA,
                comm_settings=0x03,
                access_rights=0x1110,
                data=b"made in Python..",
                declared_size=16,
            ),
        ),
        (Key(-1, 0, bytes(16)), Key(0, 1, APPLICATION_KEY, 7)),
    )


def test_a_card_made_from_nothing_answers_the_reader() -> None:
    with (
        Credential.from_model(model()) as credential,
        VirtualPicc(credential) as picc,
        Reader(picc) as reader,
    ):
        picc.activate()
        reader.exchange(Command.select_application(bytes.fromhex("0A0B0C")))
        reader.authenticate_ev2(1, APPLICATION_KEY)
        answer = reader.exchange(
            Command.read_data(1, 0, 16), comm_mode=CommunicationMode.ENCIPHERED
        )
        assert answer.data == b"made in Python.."


def changed_value(value: object) -> object:
    if isinstance(value, bool):
        return not value
    if isinstance(value, bytes) and value:
        return bytes([value[0] ^ 1]) + value[1:]
    return value ^ 1 if isinstance(value, int) else None


def test_every_changed_setting_survives() -> None:
    with Credential.load((ROOT / "examples" / "credentials" / "v8-maximal.dfcb").read_bytes()) as c:
        start = c.model()
    survived: set[str] = set()
    refused: set[str] = set()
    without_effect: set[str] = set()
    for part in ("card", "picc", "applications", "files", "keys"):
        whole = getattr(start, part)
        for index, source in enumerate(whole if isinstance(whole, tuple) else (whole,)):
            for item in dataclasses.fields(source):
                other = changed_value(getattr(source, item.name))
                if other is None:
                    continue
                new = replace(source, **{item.name: other})
                wanted = replace(
                    start,
                    **{
                        part: (*whole[:index], new, *whole[index + 1 :])
                        if isinstance(whole, tuple)
                        else new
                    },
                )
                name = f"{part}.{item.name}"
                try:
                    built = Credential.from_model(wanted)
                except DfcError:
                    refused.add(name)
                    continue
                with built:
                    if built.model() == wanted:
                        survived.add(name)
                    else:
                        without_effect.add(name)
    # Settings of another file type and of key sets that an application does not have. More
    # keys bring their empty slots along, and a key that moves replaces the one that was there.
    assert without_effect - survived == {
        "applications.key_set_initialized", "applications.key_set_max_size",
        "applications.key_set_types", "applications.num_key_sets", "applications.num_keys",
        "files.max_records", "files.transaction_mac_key_type",
        "keys.key_set", "keys.owner", "keys.slot",
    }  # fmt: skip
    # What others depend on cannot change alone.
    assert refused - survived <= {
        "applications.key_len", "applications.key_set_initialized",
        "applications.key_set_max_size", "applications.key_set_types", "applications.num_keys",
        "applications.preferred_auth_command", "card.generation", "files.max_records",
        "files.transaction_mac_key_type", "keys.key_set", "keys.owner", "keys.slot",
        "picc.auth_commands", "picc.key_len", "picc.num_keys", "picc.preferred_auth_command",
    }  # fmt: skip
    assert len(survived) >= 60


def swap(part: str, **changes: object) -> CredentialModel:
    source = getattr(model(), part)
    if isinstance(source, tuple):
        return replace(model(), **{part: (replace(source[0], **changes), *source[1:])})
    return replace(model(), **{part: replace(source, **changes)})


@pytest.mark.parametrize(
    "wrong",
    [
        swap("card", uid=bytes(11)),
        swap("card", storage=1 << 32),
        swap("card", hardware_version=bytes(6)),
        swap("picc", key_settings_1=256),
        swap("picc", dam_auth_key=bytes(16)),
        swap("picc", atqa=b"\x44"),
        swap("applications", aid=b"\x01\x02"),
        swap("applications", iso_file_id=0x10000),
        swap("applications", num_keys=None),
        swap("files", number=-1),
        swap("files", owner=1),
        swap("files", access_rights=0x11110),
        swap("files", additional_access_rights=(0,) * 8),
        swap("files", values=(0, 0, 0)),
        swap("files", values=(0, 0, 1 << 31, 0)),
        swap("files", sdm=(0, 0)),
        swap("keys", value=bytes(25)),
        swap("keys", value=bytes(8)),
        swap("keys", slot=1),
        swap("keys", version=256),
    ],
)
def test_a_value_that_does_not_fit_is_refused(wrong: CredentialModel) -> None:
    with pytest.raises(InvalidArgumentError):
        Credential.from_model(wrong)


def test_parts_that_do_not_fit_together_are_refused() -> None:
    with pytest.raises(DfcError):
        Credential.from_model(replace(model(), applications=model().applications * 2))
    with pytest.raises(CredentialError):
        Credential.from_model(swap("files", data=bytes(17)))


def test_secrets_stay_out_of_the_text_form() -> None:
    text = repr(model())
    assert repr(APPLICATION_KEY) not in text
    assert "made in Python" not in text
