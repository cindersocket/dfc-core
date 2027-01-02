#!/usr/bin/env python3
# SPDX-FileCopyrightText: CinderSocket
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage the small source-only package used by Flipper applications."""

from __future__ import annotations

import argparse
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_README = Path("ports/flipper/README.md")
PACKAGE_HELPER = Path("ports/flipper/dfc_core.fam")
TEXT_CODEC_SOURCES = ("src/dfc_text.c", "src/dfc_text_lines.c")
PORT_HEADERS = (Path("port/dfc_bytebuf.h"), Path("port/dfc_port.h"))
FLIPPER_CDEFINES = [
    ["DFC_FIRMWARE_BUILD", "1"],
    ["DFC_CRYPTO_BACKEND_TINY", "1"],
    ["DFC_BUILD_ROLE", "DFC_ROLE_TARGET"],
    ["DFC_BUILD_PROFILE", "DFC_PROFILE_FULL_EV3"],
    ["DFC_ENABLE_TEXT_CODEC", "1"],
    ["TC_ENABLE_AES", "1"],
    ["TC_AES_ENABLE_ECB", "1"],
    ["TC_AES_ENABLE_CBC", "1"],
    ["TC_AES_ENABLE_CTR", "0"],
    ["TC_AES_ENABLE_CMAC", "1"],
    ["TC_AES_SBOX_MODE", "TC_AES_SBOX_MODE_FAST"],
    ["TC_AES_WIDE_OPS", "1"],
    ["TC_ENABLE_DES", "1"],
    ["TC_DES_ENABLE_ECB", "1"],
    ["TC_DES_ENABLE_CBC", "1"],
    ["TC_DES_ENABLE_CTR", "0"],
    ["TC_DES_ENABLE_CMAC", "1"],
    ["TC_DES_ENABLE_TDES", "1"],
    ["TC_FOOTGUN_SINGLE_DES", "1"],
    ["TC_FOOTGUN_DES_WEAK_KEYS", "1"],
    ["TC_DES_SBOX_MODE", "TC_DES_SBOX_MODE_FAST"],
    ["TC_ENABLE_AN10922", "1"],
    ["TC_AN10922_ENABLE_AES128", "1"],
    ["TC_AN10922_ENABLE_TDEA2", "1"],
    ["TC_AN10922_ENABLE_TDEA3", "1"],
    ["TC_ENABLE_CRC", "1"],
    ["TC_CRC_ENABLE_16", "1"],
    ["TC_CRC_ENABLE_32", "1"],
    ["TC_ENABLE_SHA256", "0"],
    ["TC_ENABLE_TLV", "1"],
    ["TC_TLV_READ_PROFILES", "1"],
    ["TC_TLV_HEADER_PROFILES", "1"],
    ["TC_TLV_CURSOR_PROFILES", "0"],
    ["TC_TLV_WALK_PROFILES", "0"],
    ["TC_TLV_TREE_PROFILES", "0"],
    ["TC_TLV_STREAM_PROFILES", "0"],
    ["TC_TLV_ENCODE_PROFILES", "0"],
]

# A plugin for each kind of card reads and writes `.dfcb` bytes. The text plugin
# turns text into those bytes and back for every card.
MIFARE_SOURCES = (
    "src/dfc_base.c",
    "src/dfc_challenge.c",
    "src/dfc_crypto.c",
    "src/dfc_crypto_disabled.c",
    "src/dfc_file.c",
    "src/dfc_mifare.c",
    "src/dfc_mifare_file.c",
    "src/dfc_tlv.c",
    "src/dfc_type_a.c",
    "src/dfc_type_a_reader.c",
)
# Each *_reader.c is empty until an app sets DFC_ENABLE_READER.
MIFARE_PLUGINS = {
    # An app emulates whatever card was saved, so these build the clones too.
    "classic": (
        ("CLASSIC", "MINI", "CLASSIC_CLONES", "GEN1A"),
        (),
        ("src/dfc_crypto1.c", "src/dfc_mfc.c", "src/dfc_mfc_reader.c"),
    ),
    "gen4": (
        ("GEN4",),
        ("DES",),
        (
            "src/dfc_crypto1.c",
            "src/dfc_gen4.c",
            "src/dfc_gen4_reader.c",
            "src/dfc_mfc.c",
            "src/dfc_mfc_reader.c",
        ),
    ),
    "ultralight": (
        ("ULTRALIGHT", "ULTRALIGHT_EV1", "ULTRALIGHT_CLONES"),
        (),
        ("src/dfc_mfu.c", "src/dfc_mfu_reader.c"),
    ),
    "ultralight_c": (
        ("ULTRALIGHT_C", "ULTRALIGHT_CLONES"),
        ("DES",),
        ("src/dfc_mfu.c", "src/dfc_mfu_reader.c"),
    ),
    "ultralight_aes": (("ULTRALIGHT_AES",), ("AES",), ("src/dfc_mfu.c", "src/dfc_mfu_reader.c")),
    "plus": (
        ("PLUS",),
        ("AES",),
        (
            "src/dfc_crypto1.c",
            "src/dfc_iso_dep_card.c",
            "src/dfc_iso_dep_reader.c",
            "src/dfc_mfc.c",
            "src/dfc_mfc_reader.c",
            "src/dfc_mfp.c",
            "src/dfc_mfp_reader.c",
            "src/dfc_mfp_session.c",
        ),
    ),
}
CIPHER_SOURCES = {
    "AES": ("src/aes_cmac.c", "src/dfc_aes_session.c"),
    "DES": ("src/des_cmac.c", "src/dfc_crypto_des_chain.c"),
}
TEXT_PLUGIN_SOURCES = (
    "src/dfc_base.c",
    "src/dfc_common.c",
    "src/dfc_credential.c",
    "src/dfc_der.c",
    "src/dfc_file.c",
    "src/dfc_mifare_file.c",
    "src/dfc_mifare_text.c",
    "src/dfc_model.c",
    "src/dfc_text.c",
    "src/dfc_text_lines.c",
    "src/dfc_tlv.c",
)
LOADER_SOURCES = ("src/dfc_file.c", "src/dfc_tlv.c")
# DESFire in two halves, for an app that never holds both at once. They pass the model
# itself, see dfc_model.h. The engine has no codec; the codec has no engine.
DESFIRE_CODEC_SOURCES = (
    "src/dfc_base.c",
    "src/dfc_common.c",
    "src/dfc_credential.c",
    "src/dfc_der.c",
    "src/dfc_file.c",
    "src/dfc_model.c",
    "src/dfc_tlv.c",
)
DESFIRE_ENGINE_SOURCES = (
    "src/aes_cmac.c",
    "src/des_cmac.c",
    "src/dfc_aes_session.c",
    "src/dfc_base.c",
    "src/dfc_challenge.c",
    "src/dfc_common.c",
    "src/dfc_credential.c",
    "src/dfc_crypto.c",
    "src/dfc_crypto_des_chain.c",
    "src/dfc_crypto_disabled.c",
    "src/dfc_emulator.c",
    "src/dfc_emulator_access.c",
    "src/dfc_emulator_commands.c",
    "src/dfc_emulator_commands_auth.c",
    "src/dfc_emulator_commands_data.c",
    "src/dfc_emulator_commands_keys.c",
    "src/dfc_emulator_commands_lifecycle.c",
    "src/dfc_emulator_commands_metadata.c",
    "src/dfc_emulator_commands_proximity.c",
    "src/dfc_emulator_commands_records.c",
    "src/dfc_emulator_commands_transactions.c",
    "src/dfc_emulator_crypto.c",
    "src/dfc_ev2.c",
    "src/dfc_ev2_command.c",
    "src/dfc_ev2_crypto.c",
    "src/dfc_file.c",
    "src/dfc_model.c",
    "src/dfc_sdm.c",
    "src/dfc_secure_messaging.c",
    "src/dfc_tlv.c",
    "src/dfc_transaction_mac.c",
    "src/dfc_virtual_picc.c",
)
DESFIRE_READER_SOURCES = (
    "src/aes_cmac.c",
    "src/des_cmac.c",
    "src/dfc_aes_session.c",
    "src/dfc_base.c",
    "src/dfc_challenge.c",
    "src/dfc_command.c",
    "src/dfc_common.c",
    "src/dfc_credential.c",
    "src/dfc_crypto.c",
    "src/dfc_crypto_des_chain.c",
    "src/dfc_crypto_disabled.c",
    "src/dfc_ev2_command.c",
    "src/dfc_ev2_crypto.c",
    "src/dfc_file.c",
    "src/dfc_model.c",
    "src/dfc_reader.c",
    "src/dfc_sdm.c",
    "src/dfc_secure_messaging.c",
    "src/dfc_tlv.c",
)
DESFIRE_ENGINE_CDEFINES = {
    "DFC_ENABLE_TEXT_CODEC": "0",
    "DFC_ENABLE_DER_DECODER": "0",
    "DFC_ENABLE_DER_ENCODER": "0",
    "TC_AES_ENABLE_CMAC": "0",
    "TC_DES_ENABLE_CMAC": "0",
    "TC_ENABLE_AN10922": "0",
}
DESFIRE_READER_CDEFINES = {
    "DFC_ENABLE_TEXT_CODEC": "0",
    "DFC_ENABLE_DER_DECODER": "0",
    "DFC_ENABLE_DER_ENCODER": "0",
    "DFC_ENABLE_EMULATOR": "0",
    "DFC_ENABLE_READER": "1",
    "TC_AES_ENABLE_CMAC": "0",
    "TC_DES_ENABLE_CMAC": "0",
    "TC_ENABLE_AN10922": "0",
}
# The development interface. Both files compile to nothing unless an app sets
# DFC_ENABLE_LOOPBACK: the line part goes with the loader, the card part with
# each card.
LOOPBACK_LINE_SOURCE = "src/dfc_loopback_line.c"
LOOPBACK_CARD_SOURCE = "src/dfc_loopback_card.c"
TINY_SOURCES = ("src/common.c", "src/crc.c", "src/tlv.c")
TINY_CIPHER_SOURCES = {
    "AES": ("src/aes.c", "src/aes_cmac.c", "src/aes_mac.c", "src/aes_modes.c"),
    "DES": ("src/des.c", "src/des_mac.c", "src/des_modes.c"),
}
TINY_CHAIN_SOURCES = ("src/an10922.c", "src/block_modes.c", "src/mac_core.c")
TINY_DESFIRE_SOURCES = (
    "src/aes.c",
    "src/aes_modes.c",
    "src/block_modes.c",
    "src/common.c",
    "src/crc.c",
    "src/des.c",
    "src/des_modes.c",
    "src/tlv.c",
)
UNITY_PLUGINS = ("desfire_engine", "desfire_reader", "desfire_codec", "text")
# Cold command/admin functions placed in a second executable ELF section (.code2)
# in the Flipper unity engine. Stock Flipper firmware allocates each SHF_ALLOC
# section independently, cutting the largest contiguous heap block needed to load
# the engine plugin roughly in half without runtime overhead or firmware changes.
UNITY_COLD_TEXT: dict[str, tuple[tuple[str, str | None], ...]] = {
    "desfire_engine": (
        ("dfc_credential_validate_model", None),
        ("dfc_credential_create_application_desfire_order", None),
        ("dfc_credential_replace_application_desfire_order", None),
        ("dfc_credential_delete_application_at", None),
        ("dfc_credential_format_picc", None),
        ("dfc_credential_create_file", None),
        ("dfc_credential_delete_file", None),
        ("dfc_credential_keys_resize", None),
        ("dfc_credential_keys_release", None),
        ("dfc_credential_set_key", None),
        ("dfc_credential_key_sets_resize", "DFC_ENABLE_KEY_SETS"),
        ("dfc_credential_set_key_in_set", "DFC_ENABLE_KEY_SETS"),
        ("dfc_emulator_command_is_authenticated_as_master", None),
        ("dfc_emulator_command_require_directory_access", None),
        ("dfc_emulator_abort_transaction", None),
        ("dfc_emulator_command_get_key_settings", None),
        ("dfc_emulator_command_get_key_version", None),
        ("dfc_emulator_command_change_key", None),
        ("dfc_emulator_command_change_key_settings", None),
        ("dfc_emulator_command_set_configuration", None),
        ("dfc_emulator_command_free_mem", None),
        ("dfc_emulator_command_df_names_continuation", None),
        ("dfc_emulator_command_get_df_names", None),
        ("dfc_emulator_command_format_picc", None),
        ("dfc_emulator_command_get_file_ids", None),
        ("dfc_emulator_command_get_iso_file_ids", None),
        ("dfc_emulator_command_get_file_settings", None),
        ("dfc_emulator_command_change_file_settings", None),
        ("dfc_emulator_command_get_application_ids", None),
        ("dfc_emulator_command_create_application", None),
        ("dfc_emulator_command_replace_application", None),
        ("dfc_emulator_command_delete_application", None),
        ("dfc_emulator_command_create_std_data_file", None),
        ("dfc_emulator_command_create_value_file", None),
        ("dfc_emulator_command_delete_file", None),
        ("dfc_emulator_command_get_version", None),
        ("dfc_emulator_command_get_version_continuation", None),
        ("dfc_emulator_command_commit_transaction", None),
        ("dfc_emulator_command_abort_transaction", None),
        ("dfc_emulator_command_transaction_snapshot_begin", None),
        ("dfc_emulator_abort_transaction_snapshot", None),
        ("dfc_emulator_command_create_record_file", "DFC_ENABLE_RECORD_FILES"),
        ("dfc_emulator_command_write_record", "DFC_ENABLE_RECORD_FILES"),
        ("dfc_emulator_command_update_record", "DFC_ENABLE_RECORD_FILES"),
        ("dfc_emulator_command_clear_record_file", "DFC_ENABLE_RECORD_FILES"),
        ("dfc_emulator_command_get_value", "DFC_ENABLE_VALUE_FILES"),
        ("dfc_emulator_command_value_delta", "DFC_ENABLE_VALUE_FILES"),
        ("dfc_emulator_command_initialize_key_set", "DFC_ENABLE_KEY_SETS"),
        ("dfc_emulator_command_finalize_key_set", "DFC_ENABLE_KEY_SETS"),
        ("dfc_emulator_command_roll_key_set", "DFC_ENABLE_KEY_SETS"),
        ("dfc_emulator_command_change_key_ev2", "DFC_ENABLE_KEY_SETS"),
        ("dfc_credential_roll_key_set", "DFC_ENABLE_KEY_SETS"),
        ("dfc_credential_key_in_set_const", "DFC_ENABLE_KEY_SETS"),
        ("dfc_credential_key_version_in_set_const", "DFC_ENABLE_KEY_SETS"),
        ("dfc_credential_key_set_version_const", "DFC_ENABLE_KEY_SETS"),
        ("dfc_credential_next_file_in_app", None),
        ("dfc_credential_reset_application", None),
        ("dfc_credential_can_hold_iso_file_id", None),
        ("dfc_credential_forget_delegated_slot", "DFC_ENABLE_DELEGATED_APPLICATIONS"),
        ("dfc_file_resize", None),
        ("dfc_emulator_delete_file", None),
        ("dfc_emulator_publish_transaction", None),
        ("dfc_emulator_des_key_version", None),
        ("dfc_emulator_command_df_name_in_use", None),
        ("dfc_secure_messaging_open_command_at", None),
        ("dfc_aes_wire_mac", None),
        ("dfc_access_rights_are_valid", None),
        ("dfc_transaction_mac_access_rights_are_valid", None),
        ("dfc_emulator_command_read_signature", "DFC_ENABLE_STATIC_SIGNATURE"),
        ("dfc_emulator_command_prepare_proximity_check", "DFC_ENABLE_PROXIMITY_CHECK"),
        ("dfc_emulator_command_proximity_check", "DFC_ENABLE_PROXIMITY_CHECK"),
        ("dfc_emulator_command_verify_proximity_check", "DFC_ENABLE_PROXIMITY_CHECK"),
        ("dfc_emulator_command_get_file_counters", "DFC_ENABLE_SDM"),
        ("dfc_sdm_derive_session_key", "DFC_ENABLE_SDM"),
        ("dfc_emulator_command_create_transaction_mac_file", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_emulator_command_commit_reader_id", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_emulator_command_transaction_mac_add_data", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_emulator_command_transaction_mac_add_zero_data", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_emulator_command_transaction_mac_add_record_update", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_emulator_command_transaction_mac_add_value", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_emulator_command_transaction_mac_add_clear_record", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_transaction_mac_accumulator_init", "DFC_ENABLE_TRANSACTION_MAC"),
        ("dfc_transaction_mac_accumulator_finalize", "DFC_ENABLE_TRANSACTION_MAC"),
    ),
}
# Public API symbols called by plugin glue outside the unity translation unit.
# Everything else becomes TU-local under -fwhole-program so GCC dead-strips
# unused code, runs cross-file IPA, and resolves intra-plugin calls with zero
# .fast.rel.text relocations.
UNITY_EXPORTS: dict[str, tuple[tuple[str, str | None], ...]] = {
    "desfire_engine": (
        ("dfc_crc16_iso14443", None),
        ("dfc_model_accept", None),
        ("dfc_secure_wipe", None),
        ("dfc_virtual_picc_session_alloc", None),
        ("dfc_virtual_picc_session_free", None),
        ("dfc_virtual_picc_scan_iso14443a", None),
        ("dfc_virtual_picc_field_off", None),
        ("dfc_virtual_picc_iso_dep_frame_exchange", None),
        ("dfc_virtual_picc_iso_dep_exchange", None),
        ("dfc_virtual_picc_advance_time", None),
        ("dfc_credential_clear_dirty", None),
        ("dfc_loopback_card_ops", "DFC_ENABLE_LOOPBACK"),
        ("dfc_loopback_card_attach_desfire", "DFC_ENABLE_LOOPBACK"),
        ("dfc_loopback_card_free", "DFC_ENABLE_LOOPBACK"),
        ("dfc_loopback_card_saved", "DFC_ENABLE_LOOPBACK"),
        ("dfc_loopback_random_take", "DFC_ENABLE_LOOPBACK"),
        ("dfc_loopback_random_failed", "DFC_ENABLE_LOOPBACK"),
    ),
    "desfire_reader": (
        ("dfc_model_accept", None),
        ("dfc_secure_wipe", None),
        ("dfc_reader_session_init", None),
        ("dfc_reader_step", None),
        ("dfc_reader_status_name", None),
        ("dfc_reader_result_status", None),
        ("dfc_reader_result_data", None),
        ("dfc_reader_exchange_begin", None),
        ("dfc_reader_authenticate_begin", None),
        ("dfc_reader_authenticate_ev2_begin", None),
        ("dfc_reader_challenge_length", None),
        ("dfc_command_read_data", None),
        ("dfc_command_select_application", None),
        ("dfc_credential_app_auth_commands", None),
        ("dfc_credential_get_primary_application_const", None),
        ("dfc_credential_key_const", None),
        ("dfc_credential_mark_dirty", None),
        ("dfc_file_release", None),
        ("dfc_file_resize", None),
        ("dfc_file_data", None),
    ),
    "desfire_codec": (
        ("dfc_der_decode", None),
        ("dfc_der_encode", None),
        ("dfc_der_encoded_size", None),
        ("dfc_credential_alloc", None),
        ("dfc_credential_free", None),
        ("dfc_credential_clear", None),
        ("dfc_credential_uid_is_detectable", None),
        ("dfc_credential_picc_ats_is_consistent", None),
        ("dfc_credential_key_const", None),
        ("dfc_credential_get_primary_application_const", None),
        ("dfc_credential_validate_model", None),
        ("dfc_model_accept", None),
        ("dfc_secure_wipe", None),
    ),
    "text": (
        ("dfc_text_parse", "!defined(DFC_TEXT_EXPORT_PLUGIN) && !defined(DFC_TEXT_IMPORT_PLUGIN)"),
        ("dfc_text_parse_stream", "!defined(DFC_TEXT_EXPORT_PLUGIN)"),
        ("dfc_text_write", "!defined(DFC_TEXT_EXPORT_PLUGIN) && !defined(DFC_TEXT_IMPORT_PLUGIN)"),
        ("dfc_text_write_stream", "!defined(DFC_TEXT_IMPORT_PLUGIN)"),
        ("dfc_der_decode", "!defined(DFC_TEXT_IMPORT_PLUGIN)"),
        ("dfc_der_encode", "!defined(DFC_TEXT_EXPORT_PLUGIN)"),
        ("dfc_der_encoded_size", "!defined(DFC_TEXT_EXPORT_PLUGIN)"),
        ("dfc_file_probe", "!defined(DFC_TEXT_EXPORT_PLUGIN) && !defined(DFC_TEXT_IMPORT_PLUGIN)"),
        (
            "dfc_card_type_name",
            "!defined(DFC_TEXT_EXPORT_PLUGIN) && !defined(DFC_TEXT_IMPORT_PLUGIN)",
        ),
        (
            "dfc_card_type_is_desfire",
            "!defined(DFC_TEXT_EXPORT_PLUGIN) && !defined(DFC_TEXT_IMPORT_PLUGIN)",
        ),
        (
            "dfc_der_status_name",
            "!defined(DFC_TEXT_EXPORT_PLUGIN) && !defined(DFC_TEXT_IMPORT_PLUGIN)",
        ),
        ("dfc_secure_wipe", None),
    ),
}
TINY_UNITY_UNDEFS = (
    "AES_IV_MODE_VALID",
    "AES_MODE_VALID",
    "DES_IV_MODE_REQUIRE_ARGS",
    "DES_MODE_REQUIRE_ARGS",
    "Nb",
    "Nk",
    "Nr",
    "TC_AES_INLINE",
    "TC_AES_LANES",
    "TC_AES_READ_TABLE",
    "TC_AES_TABLE_STORAGE",
    "TC_AES_WORD_ROUNDS",
    "TC_DES_READ_U32",
    "TC_DES_READ_U8",
    "TC_DES_TABLE_STORAGE",
)


def _plugin(
    sources: tuple[str, ...] | list[str],
    ciphers: tuple[str, ...],
    changes: dict[str, str],
    tiny_sources: tuple[str, ...] | None = None,
    unity_name: str | None = None,
) -> dict[str, object]:
    defines = {name: value for name, value in FLIPPER_CDEFINES}
    for cipher in ("AES", "DES"):
        if cipher not in ciphers:
            defines[f"TC_ENABLE_{cipher}"] = "0"
    if "DES" not in ciphers:
        defines["TC_FOOTGUN_SINGLE_DES"] = "0"
        defines["TC_FOOTGUN_DES_WEAK_KEYS"] = "0"
    if len(ciphers) < 2:
        defines["TC_ENABLE_AN10922"] = "0"
    defines.update(changes)
    if tiny_sources is not None:
        tiny = list(tiny_sources)
    else:
        tiny = [*TINY_SOURCES, *(TINY_CHAIN_SOURCES if ciphers else ())]
        for cipher in ciphers:
            tiny += TINY_CIPHER_SOURCES[cipher]
    entry: dict[str, object] = {
        "sources": sorted(sources),
        "tiny_crypto_sources": sorted(tiny),
        "cdefines": [[name, value] for name, value in defines.items()],
    }
    if unity_name is not None:
        entry["unity_source"] = f"ports/flipper/unity_{unity_name}.c"
    return entry


def plugins(core: list[str]) -> dict[str, dict[str, object]]:
    """Sources and definitions of each plugin, complete without the others."""
    result = {
        "desfire": _plugin(
            [*core, LOOPBACK_CARD_SOURCE], ("AES", "DES"), {"DFC_ENABLE_TEXT_CODEC": "0"}
        ),
        # The loopback card needs the codec, so here that source only refuses the switch.
        "desfire_engine": _plugin(
            [*DESFIRE_ENGINE_SOURCES, LOOPBACK_CARD_SOURCE],
            ("AES", "DES"),
            DESFIRE_ENGINE_CDEFINES,
            tiny_sources=TINY_DESFIRE_SOURCES,
            unity_name="desfire_engine",
        ),
        "desfire_reader": _plugin(
            DESFIRE_READER_SOURCES,
            ("AES", "DES"),
            DESFIRE_READER_CDEFINES,
            tiny_sources=TINY_DESFIRE_SOURCES,
            unity_name="desfire_reader",
        ),
        "desfire_codec": _plugin(
            DESFIRE_CODEC_SOURCES, (), {"DFC_ENABLE_TEXT_CODEC": "0"}, unity_name="desfire_codec"
        ),
        "text": _plugin(
            TEXT_PLUGIN_SOURCES, (), {"DFC_ENABLE_MIFARE_FILES": "1"}, unity_name="text"
        ),
        # What an app needs to choose a plugin. It decodes no card.
        "loader": _plugin(
            (*LOADER_SOURCES, LOOPBACK_LINE_SOURCE), (), {"DFC_ENABLE_TEXT_CODEC": "0"}
        ),
    }
    for name, (cards, ciphers, extra) in MIFARE_PLUGINS.items():
        sources = {*MIFARE_SOURCES, *extra, LOOPBACK_CARD_SOURCE}
        for cipher in ciphers:
            sources.update(CIPHER_SOURCES[cipher])
        changes = {"DFC_ENABLE_DESFIRE": "0", "DFC_ENABLE_TEXT_CODEC": "0"}
        changes.update({f"DFC_ENABLE_MIFARE_{card}": "1" for card in cards})
        result[name] = _plugin(sorted(sources), ciphers, changes)
    return result


def core_sources(root: Path = ROOT) -> list[str]:
    """Read the authoritative source list from CMake."""
    cmake = (root / "CMakeLists.txt").read_text(encoding="utf-8")
    match = re.search(
        r"set\(DFC_CORE_SOURCES\s+(.*?)\)\s*\n\nset\(DFC_DEFINITIONS",
        cmake,
        re.DOTALL,
    )
    if match is None:
        raise ValueError("CMake DFC_CORE_SOURCES block is missing")
    sources = re.findall(r"src/[A-Za-z0-9_]+\.c", match.group(1))
    if len(sources) != len(set(sources)) or not sources:
        raise ValueError("CMake DFC_CORE_SOURCES contains duplicates or is empty")
    if any(not (root / source).is_file() for source in sources):
        raise ValueError("CMake DFC_CORE_SOURCES names a missing file")
    # CMake adds these for the ciphers a build needs, and this one needs both.
    ciphers = {source for group in CIPHER_SOURCES.values() for source in group}
    return sources + sorted(ciphers - set(sources))


def package_manifest(root: Path = ROOT) -> dict[str, object]:
    sources = core_sources(root)
    version = json.loads((root / "release-artifacts.json").read_text(encoding="utf-8"))["version"]
    text_sources = [source for source in sources if source in TEXT_CODEC_SOURCES]
    if len(text_sources) != len(TEXT_CODEC_SOURCES):
        raise ValueError("a text codec source is missing")
    core = [source for source in sources if source not in text_sources]
    return {
        "schema": 1,
        "version": version,
        "include_dirs": ["src", "port"],
        "core_sources": core,
        "text_codec_sources": text_sources,
        "cdefines": FLIPPER_CDEFINES,
        "plugins": plugins(core),
    }


def _regular_file(root: Path, relative: Path) -> Path:
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"unexpected package path: {relative}")
    path = root
    for part in relative.parts:
        path /= part
        if path.is_symlink():
            raise ValueError(f"symlink in package path: {relative}")
    if not path.is_file():
        raise ValueError(f"missing package file: {relative}")
    return path


def stage(destination: Path, root: Path = ROOT) -> dict[str, object]:
    if destination.is_symlink():
        raise ValueError("destination must not be a symlink")
    destination = destination.resolve()
    root = root.resolve()
    if destination == root or root in destination.parents:
        raise ValueError("destination must be outside the source tree")
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("destination must be absent or empty")

    manifest = package_manifest(root)
    destination.mkdir(parents=True, exist_ok=True)
    entries = {
        Path("LICENSE"),
        PACKAGE_README,
        PACKAGE_HELPER,
        *PORT_HEADERS,
        *(Path(name) for name in manifest["core_sources"] + manifest["text_codec_sources"]),
        *(Path(name) for plugin in manifest["plugins"].values() for name in plugin["sources"]),
    }
    for folder in (root / "src",):
        for header in folder.rglob("*"):
            if (
                header.is_file()
                and not header.is_symlink()
                and header.suffix in {".h", ".hpp", ".inc"}
            ):
                entries.add(header.relative_to(root))
    for relative in sorted(entries):
        source = _regular_file(root, relative)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    (destination / "README.md").write_bytes((root / PACKAGE_README).read_bytes())
    for name in UNITY_PLUGINS:
        plugin = manifest["plugins"][name]
        lines = [
            "/* Generated by stage-flipper-package.py: single translation unit for",
            f" * plugin `{name}` compiled with -fwhole-program so unused functions are",
            " * dead-stripped and intra-plugin calls resolve at assembly time without",
            " * .fast.rel.text relocations on Flipper Zero. */",
            "",
        ]
        if name == "desfire_engine":
            lines += [
                "#if defined(__arm__) && defined(__ELF__)",
                '#define DFC_COLD_TEXT __attribute__((section(".code2")))',
                "#endif",
                "#define DFC_BYTEBUF_DEFINE_OPS 1",
                '#include "dfc_bytebuf.h"',
                "#undef DFC_BYTEBUF_DEFINE_OPS",
                "",
            ]
        for source in plugin["sources"]:
            lines.append(f'#include "../../{source}"')
            text = (root / source).read_text(encoding="utf-8")
            defined = sorted(
                set(
                    re.findall(
                        r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE
                    )
                )
            )
            for macro in defined:
                lines.append(f"#undef {macro}")
            lines.append("")
        for source in plugin["tiny_crypto_sources"]:
            if source == "src/crc.c":
                continue
            lines.append(f'#include "{source}"')
            for macro in TINY_UNITY_UNDEFS:
                lines.append(f"#undef {macro}")
            lines.append("")
        lines += [
            "#pragma GCC diagnostic push",
            '#pragma GCC diagnostic ignored "-Wredundant-decls"',
            "#if defined(__GNUC__) && !defined(__clang__)",
        ]
        for symbol, guard in UNITY_EXPORTS[name]:
            if guard:
                lines.append(f"#if {guard}")
            lines.append(
                f"extern __typeof__({symbol}) {symbol} __attribute__((externally_visible));"
            )
            if guard:
                lines.append("#endif")
        lines.append("#endif")
        cold_symbols = UNITY_COLD_TEXT.get(name, ())
        if cold_symbols:
            lines.append("#if defined(__arm__) && defined(__ELF__)")
            for symbol, guard in cold_symbols:
                if guard:
                    lines.append(f"#if {guard}")
                lines.append(
                    f'extern __typeof__({symbol}) {symbol} __attribute__((section(".code2"), noinline));'
                )
                if guard:
                    lines.append("#endif")
            lines.append("#endif")
        lines += ["#pragma GCC diagnostic pop", ""]
        unity_path = destination / plugin["unity_source"]
        unity_path.parent.mkdir(parents=True, exist_ok=True)
        unity_path.write_text("\n".join(lines), encoding="utf-8")
    (destination / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="an absent or empty output directory")
    args = parser.parse_args()
    manifest = stage(args.destination)
    print(
        f"Staged dfc-core Flipper {manifest['version']}: "
        f"{len(manifest['core_sources'])} core sources, "
        f"{len(manifest['text_codec_sources'])} text codec sources"
    )


if __name__ == "__main__":
    main()
