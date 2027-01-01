#!/usr/bin/env python3
"""Keep virtual-PICC authentication secrets on one cleanup path."""

from pathlib import Path
import re

ROOT = Path(__file__).parents[1]


def find_definition(source: str, name: str, start: int = 0) -> int:
    pattern = re.compile(
        r"^(?:static\s+)?(?:[A-Za-z_][A-Za-z0-9_*\s]*?)\b"
        + re.escape(name)
        + r"\(",
        re.MULTILINE,
    )
    match = pattern.search(source, start)
    if match is None:
        raise ValueError(f"definition for {name} not found")
    return match.start()


def function(source: str, name: str, next_name: str) -> str:
    start = find_definition(source, name)
    end = find_definition(source, next_name, start + 1)
    return source[start:end]


def require_cleanup(
    source: str,
    name: str,
    next_name: str,
    first_secret: str,
    label: str,
    wipes: tuple[str, ...],
) -> None:
    body = function(source, name, next_name)
    secret_region = body[body.index(first_secret) :]
    if secret_region.count(label) != 1:
        raise SystemExit(f"{name} must have one {label} label")
    before, cleanup = secret_region.split(label, 1)
    if "return" in before:
        raise SystemExit(f"{name} returns before secret cleanup")
    if cleanup.count("return result;") != 1:
        raise SystemExit(f"{name} must return once after secret cleanup")
    for wipe in wipes:
        if wipe not in cleanup:
            raise SystemExit(f"{name} cleanup is missing {wipe}")


def check(source: str) -> None:
    require_cleanup(
        source,
        "handle_iso_external_authenticate",
        "handle_iso_internal_authenticate",
        "uint8_t clear[",
        "iso_external_cleanup:",
        (
            "dfc_secure_wipe(clear, sizeof(clear))",
            "dfc_secure_wipe(iv, sizeof(iv))",
        ),
    )
    require_cleanup(
        source,
        "handle_iso_internal_authenticate",
        "handle_iso_authenticate",
        "uint8_t clear[",
        "iso_internal_cleanup:",
        (
            "dfc_secure_wipe(clear, sizeof(clear))",
            "dfc_secure_wipe(iv, sizeof(iv))",
            "dfc_secure_wipe(session_key, sizeof(session_key))",
            "dfc_secure_wipe(&candidate, sizeof(candidate))",
        ),
    )
    require_cleanup(
        source,
        "handle_virtual_card_select",
        "handle_virtual_card_external_authenticate",
        "uint8_t virtual_card_challenge[",
        "virtual_card_select_cleanup:",
        (
            "dfc_secure_wipe(virtual_card_challenge, sizeof(virtual_card_challenge))",
            "dfc_secure_wipe(virtual_card_clear_data, sizeof(virtual_card_clear_data))",
            "dfc_secure_wipe(iv, sizeof(iv))",
            "dfc_secure_wipe(encrypted, sizeof(encrypted))",
        ),
    )
    require_cleanup(
        source,
        "handle_virtual_card_external_authenticate",
        "dfc_virtual_picc_session_alloc",
        "uint8_t input[",
        "virtual_card_auth_cleanup:",
        (
            "dfc_secure_wipe(input, sizeof(input))",
            "dfc_secure_wipe(full_mac, sizeof(full_mac))",
            "dfc_secure_wipe(wire_mac, sizeof(wire_mac))",
        ),
    )


def main() -> None:
    source = (ROOT / "src" / "dfc_virtual_picc.c").read_text(encoding="utf-8")
    check(source)
    mutants = (
        source.replace("goto iso_external_cleanup;", "return result;", 1),
        source.replace("goto iso_internal_cleanup;", "return result;", 1),
        source.replace("goto virtual_card_select_cleanup;", "return result;", 1),
        source.replace("goto virtual_card_auth_cleanup;", "return result;", 1),
    )
    for mutant in mutants:
        try:
            check(mutant)
        except SystemExit:
            continue
        raise SystemExit("virtual-PICC cleanup guard failed its mutation self-test")


if __name__ == "__main__":
    main()
