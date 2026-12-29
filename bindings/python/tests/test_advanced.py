from __future__ import annotations

import threading

import pytest

from dfc_core import (
    AccessKind,
    CommunicationMode,
    DiversificationAlgorithm,
    FileType,
    ResponseDecodeError,
    SdmConfig,
    SdmField,
    SdmVerificationError,
    TransactionMacError,
    TransactionMacVerifier,
    _native,
    decode_application_ids,
    decode_file_settings,
    diversify_key,
    verify_sdm,
)


def test_diversification_and_typed_decoders() -> None:
    master = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    diversifier = bytes.fromhex("04782E21801D803042F54E585020416275")
    assert diversify_key(DiversificationAlgorithm.AES128, master, diversifier) == bytes.fromhex(
        "A8DD63A3B89D54B37CA802473FDA9175"
    )
    assert decode_application_ids(bytes.fromhex("030201CCBBAA")) == (
        bytes.fromhex("010203"),
        bytes.fromhex("AABBCC"),
    )
    settings = decode_file_settings(bytes.fromhex("000312EF800000"))
    assert settings.type is FileType.STANDARD_DATA
    assert settings.communication_mode is CommunicationMode.ENCIPHERED
    assert settings.size == 128
    assert settings.access.read.kind is AccessKind.FREE
    assert settings.access.write.kind is AccessKind.DENIED
    value_settings = decode_file_settings(bytes.fromhex("0200EEEE9CFFFFFF640000000B00000002"))
    assert value_settings.limited_credit_options == 2
    assert value_settings.limited_credit_enabled is False
    with pytest.raises(ResponseDecodeError):
        decode_file_settings(b"\0")


def test_captured_sdm_and_transaction_receipts() -> None:
    message = b"0483B4F2CF1890000001163F0AC4319102F37F4B61FE6BFDE1469CF53E287D682A2E"
    config = SdmConfig(
        mac_input_offset=20,
        mac_offset=52,
        plain_uid=SdmField(0, 7),
        plain_read_counter_offset=14,
        encrypted_file_data=SdmField(20, 32),
    )
    result = verify_sdm(message, config, bytes(16))
    assert result.uid == bytes.fromhex("0483B4F2CF1890")
    assert result.read_counter == 1
    assert result.decrypted_file_data == bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    changed = bytearray(message)
    changed[-1] = ord("F") if changed[-1] != ord("F") else ord("E")
    with pytest.raises(SdmVerificationError):
        verify_sdm(bytes(changed), config, bytes(16))
    with pytest.raises(SdmVerificationError):
        verify_sdm(message, config, bytes([1]) * 16)
    with pytest.raises(ValueError):
        verify_sdm(message, SdmConfig(-1, 52), bytes(16))

    with TransactionMacVerifier(
        bytes(16), bytes.fromhex("0483B4F2CF1890"), counter=1, capacity=64
    ) as verifier:
        verifier.add_value(0x0C, 5, 1)
        assert verifier.verify(bytes.fromhex("352E57ADDA911EDC"))
        assert not verifier.verify(bytes.fromhex("352E57ADDA911EDD"))

    with TransactionMacVerifier(
        bytes(16), bytes.fromhex("0483B4F2CF1890"), counter=2, capacity=64
    ) as wrong_counter:
        wrong_counter.add_value(0x0C, 5, 1)
        assert not wrong_counter.verify(bytes.fromhex("352E57ADDA911EDC"))

    with TransactionMacVerifier(
        bytes(16), bytes.fromhex("0483B4F2CF1890"), counter=1, capacity=64
    ) as changed_value:
        changed_value.add_value(0x0C, 5, 2)
        assert not changed_value.verify(bytes.fromhex("352E57ADDA911EDC"))

    with TransactionMacVerifier(
        bytes([1]) + bytes(15), bytes.fromhex("0483B4F2CF1890"), counter=1, capacity=64
    ) as wrong_key:
        wrong_key.add_value(0x0C, 5, 1)
        assert not wrong_key.verify(bytes.fromhex("352E57ADDA911EDC"))

    expected_ordered = bytes.fromhex("7BEE577D5D8D0C69")
    with TransactionMacVerifier(
        bytes(16), bytes.fromhex("0483B4F2CF1890"), counter=1, capacity=64
    ) as reordered:
        reordered.add_value(0xDC, 5, 2)
        reordered.add_value(0x0C, 5, 1)
        assert not reordered.verify(expected_ordered)

    with (
        TransactionMacVerifier(
            bytes(16), bytes.fromhex("0483B4F2CF1890"), counter=1, capacity=64
        ) as omitted,
        pytest.raises(TransactionMacError),
    ):
        omitted.verify(bytes.fromhex("352E57ADDA911EDC"))

    with pytest.raises(ValueError):
        TransactionMacVerifier(bytes(16), bytes.fromhex("0483B4F2CF1890"), counter=1 << 32)


def _assert_sdm_config_reaches_native(config: SdmConfig, meta_key: bytes | None = None) -> None:
    try:
        verify_sdm(b"0" * 128, config, bytes(16), meta_key)
    except SdmVerificationError:
        pass
    except ValueError as error:
        pytest.fail(f"valid SDM configuration was rejected before native verification: {error}")


def test_sdm_field_lengths_use_slot_specific_units() -> None:
    for length in (7, 10):
        _assert_sdm_config_reaches_native(SdmConfig(80, 96, plain_uid=SdmField(0, length)))
    with pytest.raises(ValueError):
        verify_sdm(b"0" * 128, SdmConfig(80, 96, plain_uid=SdmField(0, 14)), bytes(16))

    _assert_sdm_config_reaches_native(SdmConfig(80, 96, plain_uid=SdmField(108, 10)))
    with pytest.raises(ValueError):
        verify_sdm(b"0" * 128, SdmConfig(80, 96, plain_uid=SdmField(109, 10)), bytes(16))

    for length in (32, 64):
        _assert_sdm_config_reaches_native(
            SdmConfig(80, 96, encrypted_picc_data=SdmField(0, length)), bytes(16)
        )
        _assert_sdm_config_reaches_native(SdmConfig(0, 96, encrypted_file_data=SdmField(0, length)))
    with pytest.raises(ValueError):
        verify_sdm(
            b"0" * 128,
            SdmConfig(80, 96, encrypted_picc_data=SdmField(0, 16)),
            bytes(16),
            bytes(16),
        )
    for length in (0, 16):
        with pytest.raises(ValueError):
            verify_sdm(
                b"0" * 128,
                SdmConfig(0, 96, encrypted_file_data=SdmField(0, length)),
                bytes(16),
            )


def test_transaction_input_helpers_validate_before_native_narrowing() -> None:
    with TransactionMacVerifier(bytes(16), bytes.fromhex("0483B4F2CF1890"), 1, 160) as verifier:
        verifier.add_data(0x3D, 2, 0x030201, 3, bytes.fromhex("A1B2C3"))
        verifier.add_record_update(0xDB, 3, 4, 5, 2, bytes.fromhex("4455"))
        verifier.add_reader_id(bytes([0x66]) * 16, bytes([0x77]) * 16)
        with pytest.raises(ValueError):
            verifier.add_data(0x100, 2, 0, 0, b"")
        with pytest.raises(ValueError):
            verifier.add_record_update(0xDB, 3, 1 << 32, 0, 0, b"")


def test_transaction_verifier_close_waits_for_a_running_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verifier = TransactionMacVerifier(bytes(16), bytes(7), 1)
    library = _native.library()
    entered, release, closed = threading.Event(), threading.Event(), threading.Event()

    def blocked_add(*_: object) -> int:
        entered.set()
        assert release.wait(5)
        return 0

    def close() -> None:
        verifier.close()
        closed.set()

    monkeypatch.setattr(library, "dfc_ffi_transaction_mac_add_clear_record", blocked_add)
    add_thread = threading.Thread(target=verifier.add_clear_record, args=(1,))
    close_thread = threading.Thread(target=close)
    add_thread.start()
    assert entered.wait(5)
    close_thread.start()
    try:
        assert not closed.wait(0.1)
    finally:
        release.set()
        add_thread.join(5)
        close_thread.join(5)
    assert closed.is_set()
