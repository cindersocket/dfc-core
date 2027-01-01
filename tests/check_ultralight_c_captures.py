"""Verify Ultralight C capture inventories and binary exports."""

import csv
import hashlib
from collections import Counter

from check_ultralight_ev1_captures import Path
from check_ultralight_ev1_captures import verify as verify_type_a

ROOT = Path(__file__).parent / "vectors" / "ultralight-c" / "hardware"


def last_tag_frame(batch: str, name: str) -> str:
    with (ROOT / batch / f"{name}.tsv").open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    return [row["data_hex"] for row in rows if row["source"] == "Tag"][-1]


def verify_full_batch_uids() -> None:
    for batch, (_, _, expected_uid) in captures.EXPECTED.items():
        for path in (ROOT / batch).glob("*.tsv"):
            if not captures.shows_uid(batch, path):
                continue
            with path.open(newline="") as stream:
                rows = list(csv.DictReader(stream, delimiter="\t"))
            tag_frames = [row["data_hex"] for row in rows if row["source"] == "Tag"]
            assert len(tag_frames) >= 4, path
            first_cascade = "88" + expected_uid[:6]
            second_cascade = expected_uid[6:]
            assert any(frame.startswith(first_cascade) for frame in tag_frames), path
            assert any(frame.startswith(second_cascade) for frame in tag_frames), path


def verify_destructive_transitions() -> None:
    batch = "20261224-04"
    expected = {
        "read-user": "020000100006011011FF0000000000007075",
        "read-after-client-16byte-write-page5": "DEADBEEF000000000000000000000000B244",
        "read-restored-pages4-7": "020000100006011011FF0000000000007075",
        "otp-first-read": "00020304020000100006011011FF00008940",
        "otp-bit0-read": "11121314020000100006011011FF0000F241",
        "otp-bit2-immediate-read": "151213140200001000060110000000007970",
        "read-lock-page4": "ED4810001112131402000010000601108F16",
        "lock-page5-after-block-read": "ED4812001512131402000010000601102DEE",
        "read-locked-otp": "15121314020000100006011011FF00009069",
        "final-read-pages4-7": "020000100006011011FF0000000000007075",
    }
    for name, response in expected.items():
        assert last_tag_frame(batch, name) == response, name


def verify_compatibility_write() -> None:
    for batch, name in (
        ("20261224-05", "corrected-client-compat-write"),
        ("20261224-06", "compat-write-page4"),
    ):
        with (ROOT / batch / f"{name}.tsv").open(newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        frames = [(row["source"], row["data_hex"]) for row in rows]
        assert frames[-5:] == [
            ("Rdr", "A0047BF7"),
            ("Tag", "0A"),
            ("Rdr", "112233445566778899AABBCCDDEEFF004B00"),
            ("Tag", "0A"),
            ("Rdr", "500057CD"),
        ], batch
    assert last_tag_frame("20261224-05", "read-after-corrected-compat-write") == (
        "112233440006011011FF000000000000374C"
    )
    assert last_tag_frame("20261224-05", "final-read-pages4-7") == (
        "020000100006011011FF0000000000007075"
    )
    assert last_tag_frame("20261224-06", "read-restored-page4") == (
        "0AD591CC8481E7204113E80000000000D481"
    )
    assert last_tag_frame("20261224-06", "version-unsupported") == "00"
    assert last_tag_frame("20261224-06", "fast-unsupported") == "00"
    assert last_tag_frame("20261224-07", "otp-first-read").startswith("01020304")
    assert last_tag_frame("20261224-07", "otp-or-read").startswith("11121314")
    assert last_tag_frame("20261224-07", "read-locked-otp").startswith("11121314")
    assert last_tag_frame("20261224-07", "final-read-pages4-7").startswith(
        "0AD591CC0006011011FF0000"
    )


def verify_protected_boundary() -> None:
    assert last_tag_frame("20261224-08", "read-page04").startswith("020000100006011011FF0000")
    for page in ("28", "2b", "2c", "2f", "30", "3f", "40", "ff"):
        assert last_tag_frame("20261224-08", f"read-page{page}") == "00"
    assert last_tag_frame("20261224-09", "read-page00").startswith(
        "04C84E0AE2027C801C480F00534C544F"
    )
    for name in (
        "read-page04",
        "read-page05",
        "read-page28",
        "read-page2b",
        "unauth-write-page04",
        "read-page04-after-write",
    ):
        assert last_tag_frame("20261224-09", name) == "00"
    assert last_tag_frame("20261224-10", "read-page04").startswith("0AD5B9C8085080735813FA00")
    for name in ("read-page28", "read-page2b"):
        assert last_tag_frame("20261224-10", name) == "00"


def verify_authenticated_transitions() -> None:
    batch = "20261224-11"
    for name in (
        "default-key-auth",
        "auth-protected-mode",
        "write-only-auth",
        "new-key-after-change",
        "new-key-after-real-change",
        "default-key-after-restore",
        "auth-after-key-lock",
    ):
        assert len(last_tag_frame(batch, name)) == 22, name
    for name in (
        "wrong-byte-order-auth",
        "zero-key-auth",
        "old-key-after-real-change",
        "changed-key-after-restore",
        "protected-read-page04",
        "protected-write-page04",
        "write-only-unauth-write-page04",
        "counter-overflow-attempt",
        "write-locked-page16",
        "write-locked-page32",
        "write-locked-auth0",
        "write-locked-auth1",
        "write-locked-key-page",
    ):
        assert last_tag_frame(batch, name) == "00", name
    assert last_tag_frame(batch, "old-key-after-change") != "00"
    assert last_tag_frame(batch, "write-only-unauth-read-page04").startswith("02000010")
    assert last_tag_frame(batch, "authenticated-read-written-page04").startswith("11223344")
    assert last_tag_frame(batch, "authenticated-read-restored-page04").startswith("02000010")
    assert last_tag_frame(batch, "write-only-auth-read-written").startswith("55667788")
    assert last_tag_frame(batch, "write-only-auth-read-restored").startswith("02000010")
    assert last_tag_frame(batch, "counter-read-fffe").startswith("FEFF0000")
    assert last_tag_frame(batch, "counter-read-ffff").startswith("FFFF0000")
    assert last_tag_frame(batch, "counter-read-after-overflow").startswith("FFFF0000")
    assert last_tag_frame(batch, "final-high-lock-read").startswith(
        "53FF0000FFFF00003000000000000000"
    )
    assert last_tag_frame(batch, "verify-restored-page04").startswith("02000010")
    assert last_tag_frame(batch, "verify-restored-config").startswith(
        "00000000000000003000000000000000"
    )
    assert last_tag_frame(batch, "final-read-page27").startswith("0000000053FF0000FFFF000030000000")
    assert last_tag_frame(batch, "final-read-page29").startswith("FFFF0000300000000000000004BF6C5F")
    assert last_tag_frame(batch, "final-read-page2b").startswith("0000000004BF6C5FDABF7B809E480000")
    for name in ("final-read-page2c", "final-read-page2f", "final-read-page30"):
        assert last_tag_frame(batch, name) == "00"


def verify_default_key_rejection() -> None:
    batch = "20261224-12"
    assert last_tag_frame(batch, "read-page04").startswith("020000100006011011FF0000")
    assert last_tag_frame(batch, "read-page28") == "00"
    assert last_tag_frame(batch, "read-page2b") == "00"
    assert last_tag_frame(batch, "default-key-fail") == "00"
    with (ROOT / batch / "default-key-fail.tsv").open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    assert any(row["source"] == "Rdr" and row["data_hex"] == "1A004176" for row in rows)
    with (ROOT / batch / "read-without-reselect-after-failure.tsv").open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    assert rows[-1]["source"] == "Rdr" and rows[-1]["data_hex"].startswith("3004")
    assert last_tag_frame(batch, "read-after-reselect").startswith("02000010")


def verify_feiju_protection() -> None:
    batch = "20261224-13"
    assert last_tag_frame(batch, "read-page00").startswith("045A2CFA08B92A811A480F00534C544F")
    for name in (
        "read-page04",
        "read-page27",
        "read-page28",
        "read-page2b",
        "read-page2c",
        "read-page30",
        "default-key-fail",
        "unauth-write-page04",
        "write-locked-otp",
        "read-page04-after-write",
    ):
        assert last_tag_frame(batch, name) == "00", name
    assert last_tag_frame(batch, "verify-otp-and-lock").startswith(
        "045A2CFA08B92A811A480F00534C544F"
    )
    for name in ("get-version", "fast-read"):
        with (ROOT / batch / f"{name}.tsv").open(newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        assert rows[-1]["source"] == "Rdr", name


def verify_nxp_salto_control() -> None:
    batch = "20261224-14"
    assert last_tag_frame(batch, "read-page00").startswith("045ADF09EA027C8014480F00534C544F")
    assert last_tag_frame(batch, "verify-otp-and-lock").startswith(
        "045ADF09EA027C8014480F00534C544F"
    )
    for name in (
        "read-page04",
        "read-page28",
        "read-page2c",
        "read-page30",
        "get-version",
        "fast-read",
        "default-key-fail",
        "unauth-write-page04",
        "write-locked-otp",
    ):
        assert last_tag_frame(batch, name) == "00", name


def verify_feiju_nonce_reuse() -> None:
    batch = "20261224-15"
    assert last_tag_frame(batch, "read-page00").startswith("04DA2C7A08B92A811A480F00534C544F")
    assert last_tag_frame(batch, "default-key-fail") == "00"
    responses = [last_tag_frame(batch, f"nonce-{index:02}") for index in range(64)]
    assert all(response.startswith("AF") and len(response) == 22 for response in responses)
    counts = Counter(responses)
    assert len(counts) == 52
    assert counts["AF6A97B1E8B4E26AE0895D"] == 3
    assert counts["AFBA3816D820052D0500BE"] == 3


def verify_nxp_nonce_control() -> None:
    batch = "20261224-16"
    assert last_tag_frame(batch, "read-page00").startswith("041C8313CAB676808A48000000000000")
    assert last_tag_frame(batch, "read-page04").startswith("0AD5B9C8085080735813FA00")
    assert last_tag_frame(batch, "default-key-fail") == "00"
    responses = [last_tag_frame(batch, f"nonce-{index:02}") for index in range(64)]
    assert all(response.startswith("AF") and len(response) == 22 for response in responses)
    assert len(set(responses)) == 64


def verify_page0d_boundary() -> None:
    batch = "20261224-17"
    assert last_tag_frame(batch, "read-page00").startswith("044C64A48A4878803A48000000000000")
    assert last_tag_frame(batch, "read-page09") == "00000000044C64A48A4878803A480000DDE8"
    for name in (
        "read-page0a",
        "read-page0b",
        "read-page0c",
        "read-page10",
        "read-page27",
        "read-page28",
        "read-page2b",
        "default-key-fail",
        "write-page0c",
        "restore-page0c",
        "write-page0d-unauth",
        "read-page0a-after-denied-write",
    ):
        assert last_tag_frame(batch, name) == "00", name
    assert last_tag_frame(batch, "read-page0c-written") == last_tag_frame(batch, "read-page09")
    assert last_tag_frame(batch, "verify-page0c-restored") == last_tag_frame(batch, "read-page09")


def verify_second_page0d_boundary() -> None:
    batch = "20261225-18"
    initial = "020000100006011011FF0000000000007075"
    assert last_tag_frame(batch, "read-page00").startswith("040EB2306ACF7C805948000000000000")
    assert last_tag_frame(batch, "read-page04") == initial
    assert last_tag_frame(batch, "write-page04") == "0A"
    assert (
        last_tag_frame(batch, "read-page04-after-write") == "112233440006011011FF000000000000374C"
    )
    assert last_tag_frame(batch, "restore-page04") == "0A"
    assert last_tag_frame(batch, "verify-page04-restored") == initial
    assert last_tag_frame(batch, "read-page09") == last_tag_frame(batch, "verify-page0c-unchanged")
    for name in (
        "read-page0a",
        "read-page10",
        "read-page27",
        "read-page28",
        "read-page2b",
        "get-version",
        "fast-read",
        "default-key-fail",
        "write-page0c-unauth",
    ):
        assert last_tag_frame(batch, name) == "00", name


def verify_third_page0d_boundary() -> None:
    batch = "20261225-19"
    assert last_tag_frame(batch, "read-page00").startswith("04459059FACE7C80C848000000000000")
    assert last_tag_frame(batch, "read-page04") == "020000100006011011FF0000000000007075"
    assert last_tag_frame(batch, "read-page04-after-auth-fail") == last_tag_frame(
        batch, "read-page04"
    )
    assert last_tag_frame(batch, "read-page09") == "0000000004459059FACE7C80C84800008313"
    for name in ("read-page0a", "read-page27", "read-page28", "default-key-attempt"):
        assert last_tag_frame(batch, name) == "00", name


def verify_distinct_page04_data() -> None:
    batch = "20261225-20"
    assert last_tag_frame(batch, "read-page00").startswith("04AB391EC2737A804B48000000000000")
    assert last_tag_frame(batch, "read-page04") == "02D7C8000000000000000000000000003081"
    assert last_tag_frame(batch, "read-page04-after-auth-fail") == last_tag_frame(
        batch, "read-page04"
    )
    assert last_tag_frame(batch, "read-page09") == "0000000004AB391EC2737A804B480000730D"
    for name in ("read-page0a", "read-page28", "default-key-attempt"):
        assert last_tag_frame(batch, name) == "00", name


def verify_zero_page04_specimen() -> None:
    batch = "20261225-21"
    assert last_tag_frame(batch, "read-page00").startswith("0468C92DA2AC7B80F548000000000000")
    assert last_tag_frame(batch, "read-page04") == "000000000000000000000000000000003749"
    assert last_tag_frame(batch, "read-page04-after-auth-fail") == last_tag_frame(
        batch, "read-page04"
    )
    assert last_tag_frame(batch, "read-page09") == "000000000468C92DA2AC7B80F5480000CC0A"
    for name in ("read-page0a", "read-page28", "default-key-attempt"):
        assert last_tag_frame(batch, name) == "00", name


def verify_second_d7c8_specimen() -> None:
    batch = "20261225-22"
    assert last_tag_frame(batch, "read-page00").startswith("0487D2D9CA737A804348000000000000")
    assert last_tag_frame(batch, "read-page04") == "02D7C8000000000000000000000000003081"
    assert last_tag_frame(batch, "read-page04-after-auth-fail") == last_tag_frame(
        batch, "read-page04"
    )
    assert last_tag_frame(batch, "read-page09") == "000000000487D2D9CA737A80434800004C4C"
    for name in ("read-page0a", "read-page28", "default-key-attempt"):
        assert last_tag_frame(batch, name) == "00", name


def verify_another_page0d_specimen() -> None:
    batch = "20261225-23"
    assert last_tag_frame(batch, "read-page00").startswith("046011FD32F47B803D48000000000000")
    assert last_tag_frame(batch, "read-page04") == "020000100006011011FF0000000000007075"
    assert last_tag_frame(batch, "read-page04-after-auth-fail") == last_tag_frame(
        batch, "read-page04"
    )
    assert last_tag_frame(batch, "read-page09") == "00000000046011FD32F47B803D48000008C1"
    for name in ("read-page0a", "read-page28", "default-key-attempt"):
        assert last_tag_frame(batch, name) == "00", name


def verify_populated_page0d_specimen() -> None:
    batch = "20261225-24"
    assert last_tag_frame(batch, "read-page00") == "04E086EA729F78801548000000000000A9F5"
    assert last_tag_frame(batch, "read-page04") == "33313237343130383038323431313038FC47"
    assert last_tag_frame(batch, "read-page08") == "323431303030310004E086EA729F78804F39"
    assert last_tag_frame(batch, "read-page09") == "3030310004E086EA729F7880154800000228"
    assert last_tag_frame(batch, "read-page04-after-auth-fail") == last_tag_frame(
        batch, "read-page04"
    )
    assert last_tag_frame(batch, "final-read-page04") == last_tag_frame(batch, "read-page04")
    for name in ("read-page0a", "read-page0c", "read-page28", "default-key-attempt"):
        assert last_tag_frame(batch, name) == "00", name


def verify_page06_boundary_specimen() -> None:
    batch = "20261225-25"
    assert last_tag_frame(batch, "read-page00") == "04FA90E6CA287A801848000004FA90E62FBA"
    assert last_tag_frame(batch, "read-page01") == "CA287A801848000004FA90E6CA287A8071BD"
    assert last_tag_frame(batch, "read-page02") == "1848000004FA90E6CA287A80184800009A18"
    assert last_tag_frame(batch, "final-read-page00") == last_tag_frame(batch, "read-page00")
    for name in (
        "read-page03",
        "read-page04",
        "read-page05",
        "read-page06",
        "read-page07",
        "read-page08",
        "read-page09",
        "read-page0a",
        "read-page28",
        "default-key-attempt",
        "get-version",
        "fast-read",
        "provided-key-attempt",
        "provided-key-swapped-attempt",
    ):
        assert last_tag_frame(batch, name) == "00", name


def verify_second_page06_boundary_specimen() -> None:
    batch = "20261225-26"
    assert last_tag_frame(batch, "read-page00") == "04C4145CDA287A800848000004C4145C62EF"
    assert last_tag_frame(batch, "read-page01") == "DA287A800848000004C4145CDA287A80C99D"
    assert last_tag_frame(batch, "read-page02") == "0848000004C4145CDA287A8008480000F9C1"
    assert last_tag_frame(batch, "final-read-page00") == last_tag_frame(batch, "read-page00")
    for name in (
        "read-page03",
        "read-page04",
        "read-page05",
        "read-page06",
        "read-page07",
        "read-page08",
        "read-page09",
        "read-page0a",
        "read-page28",
        "default-key-attempt",
        "get-version",
        "fast-read",
        "provided-key-attempt",
        "provided-key-swapped-attempt",
    ):
        assert last_tag_frame(batch, name) == "00", name


def verify_damaged_frames() -> None:
    folder = ROOT / "20261228-37"
    with (folder / "analysis" / "parity-errors.tsv").open(newline="") as stream:
        listed = [tuple(row.values()) for row in csv.DictReader(stream, delimiter="\t")]
    found = []
    for name in dict.fromkeys(row[0] for row in listed):
        for index, frame in enumerate(
            captures.trace_frames((folder / f"{name}.trace").read_bytes())
        ):
            damaged = captures.unpack_damaged(frame)
            if damaged:
                octets, wrong = damaged
                found.append((name, str(index), octets.hex().upper(), " ".join(map(str, wrong))))
    assert found == listed and len(listed) == 103


def verify_supplied_key_success(batch: str, uid_prefix: str) -> None:
    folder = ROOT / batch
    assert len(last_tag_frame(batch, "provided-key-attempt")) == 22
    assert last_tag_frame(batch, "provided-key-attempt") != "00"
    read_name = (
        "authenticated-read-page0a-retry" if batch == "20261225-18" else "authenticated-read-page0a"
    )
    assert len(last_tag_frame(batch, read_name)) == 36
    assert last_tag_frame(batch, "authenticated-read-page2c") == "00"
    assert last_tag_frame(batch, "read-page0a-after-auth-reset") == "00"
    dump = (folder / "provided-key-dump.bin").read_bytes()
    assert len(dump) == 248
    assert dump[56:64].hex().upper().startswith(uid_prefix[:6])
    assert dump[56 + 42 * 4 : 56 + 44 * 4] == bytes.fromhex("0A00000000000000")
    manifest = (folder / "DUMP_SHA256SUMS").read_text().splitlines()
    assert set(manifest) == {
        hashlib.sha256((folder / name).read_bytes()).hexdigest() + "  " + name
        for name in ("provided-key-dump.bin", "provided-key-dump.json")
    }
    if batch == "20261225-18":
        diagnostic = folder / "diagnostic"
        files = ("authenticated-read-page0a.trace", "authenticated-read-page0a.tsv")
        assert set((diagnostic / "SHA256SUMS").read_text().splitlines()) == {
            hashlib.sha256((diagnostic / name).read_bytes()).hexdigest() + "  " + name
            for name in files
        }
        with (diagnostic / files[1]).open(newline="") as stream:
            assert len(list(csv.DictReader(stream, delimiter="\t"))) == 5


def verify_key_provenance_indexes() -> None:
    def rows(path):
        with path.open(newline="") as stream:
            return list(csv.DictReader(stream))

    supplied = {row["uid"]: row for row in rows(ROOT / "PROVIDED_ULC_KEYS.csv")}
    review = {row["uid"]: row for row in rows(ROOT / "ULC_PROVENANCE_REVIEW.csv")}
    confirmed = {row["uid"]: row for row in rows(ROOT.parent / "saflok" / "confirmed.csv")}
    rejected = {row["uid"]: row for row in rows(ROOT.parent / "saflok" / "not_saflok_by_key.csv")}
    assert len(supplied) == len(review) == 11
    assert set(supplied) == set(review)
    assert len(confirmed) == 5 and len(rejected) == 2
    assert not (set(confirmed) & set(rejected))
    for uid, key_row in supplied.items():
        key = key_row["key_hex"]
        assert len(uid) == 14 and len(key) == 32
        assert bytes.fromhex(uid) and bytes.fromhex(key)
        row = review[uid]
        batch = row["capture_batch"]
        assert captures.EXPECTED[batch][2] == uid
        assert row["provided_key_status"] == key_row["status"]
        assert row["first_rejected_read_start_hex"] in ("03", "0A")
        if uid in confirmed:
            assert key_row["status"] == "authenticated-confirmed-saflok"
            assert row["issuer_classification"] == "Saflok"
            assert confirmed[uid]["key_hex"] == key and confirmed[uid]["capture_batch"] == batch
            assert confirmed[uid]["auth0_hex"] == "0A" and confirmed[uid]["auth1_hex"] == "00"
            dump = (ROOT / batch / "provided-key-dump.bin").read_bytes()
            supplied_bytes = bytes.fromhex(key)
            stored_bytes = supplied_bytes[:8][::-1] + supplied_bytes[8:][::-1]
            assert dump[56 + 44 * 4 : 56 + 48 * 4] == stored_bytes
        elif uid in rejected:
            assert key_row["status"] == "rejected-both-orders-not-saflok-by-user-rule"
            assert row["issuer_classification"] == "not Saflok by key test"
            assert rejected[uid]["key_hex"] == key and rejected[uid]["capture_batch"] == batch
            assert last_tag_frame(batch, "provided-key-attempt") == "00"
            assert last_tag_frame(batch, "provided-key-swapped-attempt") == "00"
        else:
            assert key_row["status"] == "untested"
            assert row["issuer_classification"] == "unconfirmed"


def verify_zero_data_page0d_specimen() -> None:
    batch = "20261225-27"
    assert last_tag_frame(batch, "read-page00") == "048F434082217A805948000000000000B916"
    assert last_tag_frame(batch, "read-page04") == "000000000000000000000000000000003749"
    assert last_tag_frame(batch, "read-page09") == "00000000048F434082217A805948000027B7"
    assert last_tag_frame(batch, "final-read-page00") == last_tag_frame(batch, "read-page00")
    for name in (
        "read-page0a",
        "read-page0b",
        "read-page0c",
        "read-page28",
        "default-key-attempt",
        "get-version",
        "fast-read",
    ):
        assert last_tag_frame(batch, name) == "00", name
    assert last_tag_frame(batch, "provided-key-attempt") == "00CA18611EFE3A81E2BE56"
    assert (
        last_tag_frame(batch, "authenticated-read-page0a") == "000000000000000000000000000000003749"
    )
    assert (
        last_tag_frame(batch, "authenticated-read-page28") == "00000000000000000A00000000000000E46F"
    )
    for name in ("authenticated-read-page2c", "read-page0a-after-auth-reset"):
        assert last_tag_frame(batch, name) == "00", name
    folder = ROOT / batch
    dump = (folder / "provided-key-dump.bin").read_bytes()
    assert len(dump) == 248
    assert dump[56:64] == bytes.fromhex("048F434082217A80")
    assert dump[56 + 42 * 4 : 56 + 44 * 4] == bytes.fromhex("0A00000000000000")
    manifest = (folder / "DUMP_SHA256SUMS").read_text().splitlines()
    assert set(manifest) == {
        hashlib.sha256((folder / name).read_bytes()).hexdigest() + "  " + name
        for name in ("provided-key-dump.bin", "provided-key-dump.json")
    }


if __name__ == "__main__":
    # The Type A exporter and manifest format are shared with EV1.
    import check_ultralight_ev1_captures as captures

    captures.ROOT = ROOT
    captures.EXPECTED = {
        "20261224-01": (11, 134, "048FDCB6021589"),
        "20261224-02": (9, 112, "049D5042067280"),
        "20261224-03": (9, 108, "044A4662291589"),
        "20261224-04": (61, 733, "04DACF58291589"),
        "20261224-05": (24, 296, "049A7D64291589"),
        "20261224-06": (21, 259, "041E5F1A0C7B80"),
        "20261224-07": (32, 386, "04DC41A2FA7B80"),
        "20261224-08": (11, 134, "04B841A2FA7B80"),
        "20261224-09": (9, 110, "04C84EE2027C80"),
        "20261224-10": (6, 74, "041983CAB67680"),
        "20261224-11": (94, 1255, "04BF6CDABF7B80"),
        "20261224-12": (9, 115, "046921F2EF7B80"),
        "20261224-13": (15, 180, "045A2C08B92A81"),
        "20261224-14": (12, 146, "045ADFEA027C80"),
        "20261224-15": (70, 840, "04DA2C08B92A81"),
        "20261224-16": (71, 854, "041C83CAB67680"),
        "20261224-17": (18, 218, "044C648A487880"),
        "20261225-18": (24, 401, "040EB26ACF7C80"),
        "20261225-19": (15, 293, "044590FACE7C80"),
        "20261225-20": (14, 281, "04AB39C2737A80"),
        "20261225-21": (7, 86, "0468C9A2AC7B80"),
        "20261225-22": (13, 269, "0487D2CA737A80"),
        "20261225-23": (7, 86, "04601132F47B80"),
        "20261225-24": (10, 122, "04E086729F7880"),
        "20261225-25": (18, 222, "04FA90CA287A80"),
        "20261225-26": (18, 222, "04C414DA287A80"),
        "20261225-27": (21, 365, "048F4382217A80"),
        "20261228-28": (217, 3154, "048A2A6AE3C480"),
        "20261228-29": (853, 12583, "04456732C27B80"),
        "20261228-37": (234, 49075, "04456732C27B80"),
    }
    captures.EXACT_BITS = {"20261228-37"}
    count = verify_type_a()
    for batch in ("20261228-28", "20261228-29", "20261228-37"):
        captures.verify_order(batch)
    verify_full_batch_uids()
    verify_destructive_transitions()
    verify_compatibility_write()
    verify_protected_boundary()
    verify_authenticated_transitions()
    verify_default_key_rejection()
    verify_feiju_protection()
    verify_nxp_salto_control()
    verify_feiju_nonce_reuse()
    verify_nxp_nonce_control()
    verify_page0d_boundary()
    verify_second_page0d_boundary()
    verify_third_page0d_boundary()
    verify_distinct_page04_data()
    verify_zero_page04_specimen()
    verify_second_d7c8_specimen()
    verify_another_page0d_specimen()
    verify_populated_page0d_specimen()
    verify_page06_boundary_specimen()
    verify_second_page06_boundary_specimen()
    verify_zero_data_page0d_specimen()
    verify_damaged_frames()
    for batch, uid in (
        ("20261225-18", "040EB26ACF7C80"),
        ("20261225-19", "044590FACE7C80"),
        ("20261225-20", "04AB39C2737A80"),
        ("20261225-22", "0487D2CA737A80"),
    ):
        verify_supplied_key_success(batch, uid)
    verify_key_provenance_indexes()
    print(f"{sum(n for n, _, _ in captures.EXPECTED.values())} sessions, {count} frames")
