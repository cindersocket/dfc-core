"""Keep authenticator comparisons on the constant-time helper."""

from pathlib import Path

SOURCE_DIR = Path(__file__).parents[1] / "src"


def main() -> None:
    source = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(SOURCE_DIR.glob("dfc_emulator_commands*.c"))
    )
    normalized = " ".join(source.split())
    required = (
        "DfcChallengeResult token = dfc_challenge_open_token(",
        "token = dfc_challenge_open_token( dfc_cipher_for_authentication(cipher)",
        "dfc_challenge_rotation_matches(random_b, rnd_a + challenge_len, challenge_len)",
        "dfc_ct_equal(expected_dam_mac, dam_mac, sizeof(expected_dam_mac))",
    )
    missing = [expression for expression in required if expression not in normalized]
    if missing:
        raise SystemExit("non-constant-time authenticator comparison:\n" + "\n".join(missing))

    # The shared handshake decides every login, so it may not return early.
    challenge = (SOURCE_DIR / "dfc_challenge.c").read_text(encoding="utf-8")
    comparison = challenge.split("bool dfc_challenge_rotation_matches(", 1)[1].split("\n}\n", 1)[0]
    if "difference |=" not in comparison or comparison.count("return") != 2:
        raise SystemExit("the shared challenge comparison is not constant time")

    violations: list[str] = []
    for path in sorted([*SOURCE_DIR.glob("dfc_emulator*.c"), SOURCE_DIR / "dfc_challenge.c"]):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "memcmp(" not in line:
                continue
            if "iso_aid" in line or "DFC_ISO_AID" in line:
                continue
            violations.append(f"{path.name}:{line_number}: {line.strip()}")
    if violations:
        raise SystemExit(
            "non-public emulator comparison still uses memcmp:\n" + "\n".join(violations)
        )


if __name__ == "__main__":
    main()
