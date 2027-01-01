#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 CinderSocket
"""Drive the loopback interface of an emulated card, on a device or a workstation.

    dfc-loopback.py cmd "blank classic-1k" select          one-shot lines
    dfc-loopback.py interactive                            type lines
    dfc-loopback.py install card.dfc                       upload a credential
    dfc-loopback.py replay tests/replay-plans              replay recordings
    dfc-loopback.py replay tests/vectors/classic --session 20261224-01/read04

Without `--port` it talks to the host program (`make -C tests dfc_loopback_host`).
With `--port /dev/cu.usbmodem...` (or `--port auto`) it talks to a Flipper's serial
command line. docs/loopback.md says which recordings can be replayed.
"""

from __future__ import annotations

import argparse
import glob
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "tests/dfc_loopback_host"
PLANS = ROOT / "tests/replay-plans"
# Octets of an upload in one `data` line.
CHUNK = 128


class LoopbackError(Exception):
    """An `ERR` answer, or a link that stopped answering."""


class NotReplayable(Exception):
    """A recording that needs something the link cannot give."""


# ------------------------------------------------------------------ links ---


class Link:
    """One line out, any `data` lines and one `OK` or `ERR` line back."""

    def send(self, line: str) -> None:
        raise NotImplementedError

    def receive(self) -> str:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def run(self, line: str) -> list[str]:
        self.send(line)
        answer: list[str] = []
        while True:
            text = self.receive()
            # A serial console echoes the line and prints prompts around it.
            if text.startswith(("OK", "ERR")):
                answer.append(text)
                return answer
            if text.startswith("data "):
                answer.append(text)

    def command(self, line: str) -> dict[str, str]:
        """Run a line that must succeed and return the fields of its answer."""
        final = self.run(line)[-1]
        if not final.startswith("OK"):
            raise LoopbackError(f"{line.split(' ')[0]}: {final}")
        return fields(final)


def fields(answer: str) -> dict[str, str]:
    """The `name=value` pairs of an answer. `name` runs to the end of the line."""
    head, marker, name = answer.partition(" name=")
    result = dict(word.split("=", 1) for word in head.split()[1:] if "=" in word)
    if marker:
        result["name"] = name
    return result


class HostLink(Link):
    def __init__(self, program: Path = HOST, blanks: Path = ROOT / "examples/credentials"):
        if not program.is_file():
            raise LoopbackError(
                f"{program} is not built: make -C tests CRYPTO_BACKEND=tiny dfc_loopback_host"
            )
        self.process = subprocess.Popen(
            [str(program), "--blanks", str(blanks)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def send(self, line: str) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def receive(self) -> str:
        assert self.process.stdout is not None
        text = self.process.stdout.readline()
        if not text:
            raise LoopbackError("the host program stopped")
        return text.rstrip("\r\n")

    def close(self) -> None:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.close()
        self.process.stdout.close()
        self.process.wait(timeout=10)


def import_serial():
    """pyserial, from this Python or from the Flipper toolchain."""
    try:
        import serial
    except ImportError:
        found = glob.glob(str(Path.home() / ".ufbt/toolchain/current/lib/python3*/site-packages"))
        sys.path.extend(found)
        try:
            import serial
        except ImportError as error:
            raise LoopbackError("pyserial is not installed and ufbt has none") from error
    return serial


class SerialLink(Link):
    def __init__(self, port: str, timeout: float = 30.0):
        if port == "auto":
            found = sorted(glob.glob("/dev/cu.usbmodemflip*") + glob.glob("/dev/ttyACM*"))
            if len(found) != 1:
                raise LoopbackError(f"--port auto needs exactly one device, found {found}")
            port = found[0]
        self.serial = import_serial().Serial(port, 230400, timeout=timeout)
        # Whatever was half typed goes, and the console's greeting with it.
        self.serial.write(b"\x03")
        self.serial.read_until(b">: ")
        self.serial.reset_input_buffer()

    def send(self, line: str) -> None:
        self.serial.write(f"dfc {line}\r".encode("ascii"))

    def receive(self) -> str:
        text = self.serial.readline()
        if not text.endswith(b"\n"):
            raise LoopbackError("no answer from the device")
        return text.decode("ascii", "replace").strip()

    def close(self) -> None:
        self.serial.close()


# ----------------------------------------------------------------- upload ---


def upload(link: Link, credential: bytes) -> dict[str, str]:
    """Install `.dfcb` bytes with `put` and `data` lines."""
    link.command(f"put {len(credential)} {zlib.crc32(credential):08X}")
    answer: dict[str, str] = {}
    for offset in range(0, len(credential), CHUNK):
        answer = link.command(f"data {offset} {credential[offset : offset + CHUNK].hex().upper()}")
    return answer


def dump(link: Link) -> bytes:
    lines = link.run("dump")
    if not lines[-1].startswith("OK"):
        raise LoopbackError(f"dump: {lines[-1]}")
    content = bytearray()
    for line in lines[:-1]:
        _, offset, octets = line.split()
        if int(offset) != len(content):
            raise LoopbackError("dump: a line is missing")
        content += bytes.fromhex(octets)
    check = fields(lines[-1])
    if len(content) != int(check["len"]) or zlib.crc32(content) != int(check["crc32"], 16):
        raise LoopbackError("dump: length or CRC differs")
    return bytes(content)


def binary_of(path: Path, host: Path = HOST) -> bytes:
    """A credential file as `.dfcb`. Text is converted by the host program."""
    content = path.read_bytes()
    if content[:1] == b"\x60":
        return content
    link = HostLink(host)
    try:
        link.command(f"open {path.resolve()}")
        return dump(link)
    finally:
        link.close()


# ---------------------------------------------------------------- results ---


class Report:
    def __init__(self) -> None:
        self.replayed = 0
        self.failures: list[str] = []
        self.skipped: dict[str, list[str]] = {}
        self.timings: list[tuple[int, str]] = []
        self.unchecked = 0
        # Mismatches that a skipped session before them may explain.
        self.diverged: list[str] = []

    def skip(self, name: str, reason: str) -> None:
        self.skipped.setdefault(reason, []).append(name)

    def timed(self, answer: dict[str, str], label: str) -> None:
        if "us" in answer:
            self.timings.append((int(answer["us"]), label))

    def print(self, slowest: int) -> None:
        print(
            f"{self.replayed} replayed, {len(self.failures)} failures, "
            f"{sum(map(len, self.skipped.values()))} skipped, "
            f"{len(self.timings)} exchanges, {self.unchecked} assertions not observable"
        )
        if self.diverged:
            print(
                f"{len(self.diverged)} sessions differ after a skipped session of the same "
                "card, which may have written to it; they prove nothing either way"
            )
        for reason, names in self.skipped.items():
            print(f"  skipped {len(names)}: {reason}: {', '.join(names[:3])}")
        for failure in self.failures[:20]:
            print(f"  FAIL {failure}")
        if self.timings and slowest:
            print("slowest exchanges:")
            for microseconds, label in sorted(self.timings, reverse=True)[:slowest]:
                print(f"  {microseconds:8d} us  {label}")


# ---------------------------------------------------------- DESFire plans ---


def matches(actual: bytes, expected: str, tolerances: list[str]) -> bool:
    """Compare with the `??` wildcards and `tol=offset+length:delta` clauses of a plan."""
    want = [] if expected == "-" else [expected[i : i + 2] for i in range(0, len(expected), 2)]
    if len(actual) != len(want):
        return False
    tolerated: set[int] = set()
    for clause in tolerances:
        span, _, delta = clause.removeprefix("tol=").partition(":")
        offset, length = map(int, span.split("+"))
        tolerated.update(range(offset, offset + length))
        got = int.from_bytes(actual[offset : offset + length], "little")
        recorded = bytes.fromhex(expected[2 * offset : 2 * (offset + length)])
        if abs(got - int.from_bytes(recorded, "little")) > int(delta):
            return False
    return all(
        index in tolerated or token == "??" or actual[index] == int(token, 16)
        for index, token in enumerate(want)
    )


def parse_hex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def plan_of(vector: Path) -> Path:
    """The replay plan of a `.vec` file (`make -C tests replay-plans`)."""
    return PLANS / f"{vector.parent.parent.name}-{vector.parent.name}-{vector.stem}.plan"


def replay_plan(link: Link, path: Path, report: Report) -> None:
    keys: dict[str, str] = {}
    steps: list[list[str]] = []
    for line in path.read_text().splitlines():
        key, _, rest = line.partition(" ")
        if key == "step":
            steps.append(rest.split(" "))
        else:
            keys[key] = rest
    name = path.stem
    if "skip" in keys:
        report.skip(name, keys["skip"])
        return
    try:
        upload(link, parse_hex(keys["credential"]))
    except LoopbackError as error:
        report.skip(name, f"the card does not open: {error}")
        return
    scripted = keys.get("random") == "finite"
    failures = len(report.failures)
    link.command("random clear" if scripted else "random off")
    powered = True
    identity: dict[str, str] = {}
    for number, (op, *args) in enumerate(steps, 1):
        where = f"{name} step {number} ({op})"
        if op in {"scan", "exchange", "frame", "error"} and not powered:
            link.command("field on")
            powered = True
        if op == "scan":
            identity = link.command("select norats")
        elif op == "field-off":
            link.command("field off")
            powered, identity = False, {}
        elif op == "clear-dirty":
            # A device forgets changes only when it saves them.
            report.unchecked += 1
        elif op == "random-clear":
            link.command("random clear")
        elif op == "random-inject":
            link.command(f"random {args[0]}")
        elif op == "advance-time":
            link.command(f"advance {args[0]}")
        elif op in {"exchange", "frame"}:
            verb = "apdu" if op == "exchange" else "frame"
            final = link.run(f"{verb} {args[0]}")[-1]
            answer = fields(final)
            report.timed(answer, f"{where} {args[0][:40]}")
            if not final.startswith("OK"):
                report.failures.append(f"{where}: {final}")
            elif not matches(bytes.fromhex(answer["rx"]), args[1], args[2:]):
                report.failures.append(f"{where}: expected {args[1]} got {answer['rx'] or '-'}")
        elif op == "error":
            kind, target = args[0], args[1]
            line = {"scan": "select norats", "exchange": "apdu", "frame": "frame"}[target]
            if target != "scan":
                line = f"{line} {args[2]}"
            final = link.run(line)[-1]
            silent = final.startswith("OK") and fields(final).get("silent") == "1"
            if not (final.startswith("ERR") if kind == "random-source" else silent):
                report.failures.append(f"{where}: expected a {kind} error, got {final}")
        elif op == "assert":
            path_name, value = args
            if path_name == "credential.dirty":
                actual = link.command("info")["dirty"]
                # The plan may have cleared the mark, which the link cannot.
                if any(step[0] == "clear-dirty" for step in steps[:number]):
                    report.unchecked += 1
                elif actual != value:
                    report.failures.append(f"{where}: {path_name} expected {value}")
            elif path_name in {
                "activation.uid",
                "activation.sak",
                "activation.atqa",
                "activation.ats",
            }:
                actual = identity.get(path_name.removeprefix("activation."), "")
                want = f"{int(value, 0):02X}" if path_name.endswith("sak") else value.upper()
                if identity and actual != want:
                    report.failures.append(f"{where}: {path_name} expected {want} got {actual}")
            else:
                report.unchecked += 1
        else:
            report.failures.append(f"{where}: unknown plan step")
    if (
        "final" in keys
        and len(report.failures) == failures
        and dump(link) != parse_hex(keys["final"])
    ):
        report.failures.append(f"{name}: the card differs from the recording at the end")
    link.command("random off")
    report.replayed += 1


# ------------------------------------------------------- MIFARE recordings ---

CLASSIC_TYPES = {"mini": (0x10, 20), "1k": (0x11, 64), "4k": (0x12, 256)}
ULTRALIGHT_TYPES = {
    "original": (0x20, 16),
    "c": (0x21, 48),
    "ev1-48": (0x22, 20),
    "ev1-128": (0x22, 41),
    "aes": (0x23, 60),
}
# The words of sessions.txt and the flags a file holds for them.
BEHAVIORS = {
    "key-b-reads": 0x4,
    "challenge-past-end": 0x8,
    "set-mod-type": 0x10,
    "refuses-failed-login": 0x20,
    "ignores-unknown": 0x40,
    "refuses-signature": 0x100,
    "full-counter-takes-zero": 0x200,
    "refuses-with-5": 0x400,
    "gen1a": 0x800,
    "silent-on-damage": 0x1000,
    "hidden-sectors": 0x4000,
    "loose-opcodes": 0x8000,
    "refuses-in-clear": 0x10000,
    "fm11rf32n": 0x20000,
    "sak-in-cascade": 0x40000,
    "originality-sectors": 0,
}


def tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        length = bytes([len(value)])
    else:
        octets = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + length + value


def integer(value: int) -> bytes:
    return value.to_bytes(value.bit_length() // 8 + 1, "big")


def tlv_fields(data: bytes) -> dict[int, bytes]:
    result, offset = {}, 0
    while offset < len(data):
        tag, length = data[offset], data[offset + 1]
        offset += 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[offset : offset + count], "big")
            offset += count
        result[tag] = data[offset : offset + length]
        offset += length
    return result


class MifareCard:
    """The card a session list builds up, and its credential file."""

    def __init__(self, arguments: str):
        words = arguments.split()
        self.classic = words[0] in CLASSIC_TYPES
        if not self.classic and words[0] not in ULTRALIGHT_TYPES:
            raise NotReplayable(f"a `{words[0]}` card, which this client cannot build")
        self.type, units = (CLASSIC_TYPES if self.classic else ULTRALIGHT_TYPES)[words[0]]
        self.uid = bytes.fromhex(words[1])
        self.fields: dict[int, bytes] = {
            0x80: integer(self.type),
            0x82: self.uid,
            0x83: integer(2),
            0x89: bytes.fromhex(words[2]),
            0x8A: bytes.fromhex(words[3]),
        }
        behavior = 0
        rest = words[4:]
        self.nonce = "random"
        if self.classic:
            self.nonce, rest = rest[0], rest[1:]
            if self.nonce == "weak":
                behavior |= 0x1
            elif self.nonce.startswith("static="):
                behavior |= 0x2
                first, _, second = self.nonce.removeprefix("static=").partition("/")
                nonce = bytes.fromhex(first.zfill(8))
                other = bytes.fromhex(second.zfill(8)) if second else nonce
                self.fields[0x8C] = nonce if nonce == other else nonce + other
        for word in rest:
            if word.startswith("backdoor-key="):
                behavior |= 0x2000
                self.fields[0x92] = bytes.fromhex(word.partition("=")[2])
            else:
                behavior |= BEHAVIORS[word]
                if word in {"originality-sectors", "hidden-sectors"}:
                    units += 8
        if behavior:
            self.fields[0x8B] = integer(behavior)
        self.unit = 16 if self.classic else 4
        self.memory = bytearray(units * self.unit)
        self.hidden = "hidden-sectors" in words
        # A session that may have written to the card was left out.
        self.stale = False
        if not self.classic:
            # The manufacturer pages follow from the UID.
            uid = self.uid
            self.memory[0:3] = uid[0:3]
            self.memory[3] = 0x88 ^ uid[0] ^ uid[1] ^ uid[2]
            self.memory[4:8] = uid[3:7]
            self.memory[8] = uid[3] ^ uid[4] ^ uid[5] ^ uid[6]
            self.memory[9] = 0x48
        self.state = bytearray(25)

    def encode(self) -> bytes:
        card = dict(self.fields)
        card[0x8E] = bytes(self.memory)
        if self.type in {0x22, 0x23}:
            card[0x90] = bytes(self.state)
        # A file leaves a signature of zeros out.
        if not any(card.get(0x84, b"")):
            card.pop(0x84, None)
        content = b"".join(tlv(tag, card[tag]) for tag in sorted(card))
        return tlv(0x60, tlv(0x80, integer(8)) + tlv(0xA1, content))

    def read_back(self, credential: bytes) -> None:
        """Take over what the running card changed."""
        root = tlv_fields(tlv_fields(credential)[0x60])
        card = tlv_fields(root[0xA1])
        self.memory = bytearray(card.pop(0x8E))
        if 0x90 in card:
            self.state = bytearray(card.pop(0x90))
        self.fields = card

    def apply(self, word: str, arguments: str, hardware: Path) -> None:
        """Apply one entry of a session list that is not a recording."""
        if word == "blank":
            trailer = bytes.fromhex("FFFFFFFFFFFFFF078069FFFFFFFFFFFF")
            block = 3
            while block < len(self.memory) // 16:
                self.memory[16 * block : 16 * block + 16] = trailer
                block += 4 if block < 127 else 16
            self.memory[0:16] = bytes.fromhex(arguments)
        elif word == "dump":
            content = (hardware / arguments).read_bytes()
            # Hidden sectors come from the card's blocks, so a dump stops before them.
            self.memory[: len(content) if self.hidden else len(self.memory)] = content
        elif word in {"block", "page"}:
            number, octets = arguments.split()
            offset = int(number, 10 if word == "block" else 16) * self.unit
            content = bytes.fromhex(octets)
            self.memory[offset : offset + len(content)] = content
            if word == "block" and offset == 0:
                self.uid = bytes(self.memory[0 : len(self.uid)])
                self.fields[0x82] = self.uid
        elif word == "nested":
            self.fields[0x93] = b"".join(
                int(seed, 16).to_bytes(2, "big") for seed in arguments.split()
            )
            blocks = len(self.memory) // 16
            sectors = blocks // 4 if blocks <= 128 else 32 + (blocks - 128) // 16
            self.fields[0x93] = self.fields[0x93].ljust(2 * sectors, b"\0")[: 2 * sectors]
        elif word == "key":
            key = bytes.fromhex(arguments)
            part, page = (8, 0x2C) if self.type == 0x21 else (16, 0x30)
            stored = bytes(key[i - i % part + part - 1 - i % part] for i in range(16))
            self.memory[4 * page : 4 * page + 16] = stored
        elif word == "version":
            self.state[0:8] = bytes.fromhex(arguments)
        elif word == "signature":
            self.fields[0x84] = bytes.fromhex(arguments)
        elif word in {"expect", "expect-masked"}:
            self.expect(hardware / arguments, word == "expect-masked")
        else:
            raise NotReplayable(f"entry `{word}`")

    def expect(self, path: Path, masked: bool) -> None:
        recorded = path.read_bytes()
        if self.classic:
            plain = len(self.memory) - (8 * 16 if self.hidden else 0)
            held = bytearray(self.memory[0 if len(recorded) == plain else plain :][: len(recorded)])
            if masked:
                for i in range(len(held)):
                    if i % 64 >= 48 and (i % 16 < 6 or i % 16 >= 10):
                        held[i] = 0
        else:
            # The Proxmark3 client puts what it knows of the card in front.
            recorded, held = recorded[56:], self.memory
        if bytes(held) != recorded:
            raise LoopbackError(f"memory differs from {path.name}")


class Frame:
    def __init__(self, from_card: bool, data: bytes, parity: bytes, start: int, duration: int):
        self.from_card, self.data, self.parity = from_card, data, parity
        self.start, self.duration = start, duration

    def air_bits(self) -> int:
        """The bits on air, parity included, from how long the frame took."""
        if self.duration == 0xFFFF:
            return 9 * len(self.data)
        return (self.duration + 64) // 128 - 1

    def packed(self) -> bool:
        """Sent with parity of the reader's choosing, and stored as it went."""
        bits = self.air_bits()
        return len(self.data) == (bits + 7) // 8 and len(self.data) != (bits - bits // 9 + 7) // 8


def read_trace(path: Path) -> list[Frame]:
    content, offset, frames = path.read_bytes(), 0, []
    while offset < len(content):
        start, duration, flags = struct.unpack_from("<IHH", content, offset)
        length = flags & 0x7FFF
        data = content[offset + 8 : offset + 8 + length]
        parity = content[offset + 8 + length : offset + 8 + length + (length + 7) // 8]
        frames.append(Frame(bool(flags & 0x8000), data, parity, start, duration))
        offset += 8 + length + (length + 7) // 8
    return frames


def bit(data: bytes, index: int) -> int:
    return data[index // 8] >> (index % 8) & 1


def parity_bit(parity: bytes, index: int) -> int:
    return parity[index // 8] >> (7 - index % 8) & 1


def odd_parity(value: int) -> int:
    return 1 ^ value.bit_count() & 1


def request_on_air(frame: Frame) -> tuple[bytes, int, bytes]:
    """Octets, data bits and parity octets of a recorded reader frame."""
    bits = frame.air_bits()
    if frame.packed():
        data = bytearray((bits + 7) // 8)
        parity = bytearray((len(data) + 7) // 8)
        for i in range(bits):
            if i % 9 == 8:
                parity[i // 9 // 8] |= bit(frame.data, i) << (7 - i // 9 % 8)
            else:
                data[i // 9] |= bit(frame.data, i) << (i % 9)
        count = bits - bits // 9 - (1 if bits % 9 == 8 and bits > 8 else 0)
        return bytes(data[: (count + 7) // 8]), count, bytes(parity[: (count // 8 + 7) // 8])
    count = bits - bits // 9
    return frame.data, count, frame.parity[: (count // 8 + 7) // 8]


def reply_matches(
    recorded: Frame,
    request: tuple[bytes, int, bytes],
    answer: dict[str, str],
    expected: Frame | None,
) -> bool:
    data = bytes.fromhex(answer["rx"])
    bits = int(answer.get("bits", 8 * len(data)))
    if "parity" in answer:
        parity = bytes.fromhex(answer["parity"])
    else:
        parity = bytearray((len(data) + 7) // 8)
        for i, value in enumerate(data):
            parity[i // 8] |= odd_parity(value) << (7 - i % 8)
    if expected is None:
        return bits == 0
    selects = request[0][:1] in (b"\x93", b"\x95", b"\x97")
    if selects and (request[1] % 8 or (bits % 8 and bits != 4)):
        # The rest of the octet that anticollision stopped in, its parity bit and
        # the whole octets after it, recorded from the first of those bits on.
        if not bits % 8:
            return False
        sent: list[int] = []
        for i, value in enumerate(data):
            width = bits % 8 if i == 0 else 8
            sent += [value >> j & 1 for j in range(width)] + [parity_bit(parity, i)]
        if len(sent) != expected.air_bits() or len(sent) > 9 * len(expected.data):
            return False
        # The recorder stores that run as it went: octets and parity in turn.
        return all(
            sent[i]
            == (
                expected.data[i // 9] >> (i % 9) & 1
                if i % 9 < 8
                else parity_bit(expected.parity, i // 9)
            )
            for i in range(len(sent))
        )
    if expected.air_bits() == 4:
        return bits == 4 and data[0] == expected.data[0] & 0x0F
    if recorded.packed():
        air = bits // 8 * 9 if expected.duration == 0xFFFF else expected.air_bits()
        if bits % 8 or air != bits // 8 * 9 or len(expected.data) != (air + 7) // 8:
            return False
        return all(
            (data[i // 9] >> (i % 9) & 1 if i % 9 < 8 else parity_bit(parity, i // 9))
            == bit(expected.data, i)
            for i in range(air)
        )
    return (
        bits == 8 * len(expected.data)
        and data == expected.data
        and all(parity_bit(parity, i) == parity_bit(expected.parity, i) for i in range(len(data)))
    )


def successor(value: int, count: int) -> int:
    """The card's 16-bit challenge generator, `count` steps on."""

    def swap(word: int) -> int:
        return int.from_bytes(word.to_bytes(4, "big"), "little")

    value = swap(value)
    for _ in range(count):
        feed = (value >> 16 ^ value >> 18 ^ value >> 19 ^ value >> 21) & 1
        value = value >> 1 | feed << 31
    return swap(value)


def draws_of(card: MifareCard, frames: list[Frame]) -> dict[int, bytes]:
    """The random octets the card must draw before each reader frame, by index.

    Raises NotReplayable where they cannot be told from the recording alone.
    """
    draws: dict[int, bytes] = {}
    logged_in = False
    logins = 0
    random_uid = next(
        (f.data[1:4] for f in frames if f.from_card and len(f.data) == 5 and f.data[0] == 0x08),
        bytes(3),
    )
    for index, frame in enumerate(frames):
        if frame.from_card:
            continue
        expected = frames[index + 1] if index + 1 < len(frames) else None
        if expected is None or not expected.from_card:
            continue
        data, bits, _ = request_on_air(frame)
        if not card.classic:
            if (
                frame.air_bits() == 7
                and frame.data[0] in (0x26, 0x52)
                and card.type in (0x22, 0x23)
            ):
                draws[index] = random_uid
            if card.type in (0x21, 0x23) and data[:1] == b"\x1a":
                raise NotReplayable("an Ultralight C or AES login: its challenge needs DES or AES")
            continue
        answered = request_on_air(expected)
        if bits != 32 or answered[1] != 32:
            continue
        if logged_in:
            # A card with static challenges has a fixed one for its first nested
            # login too, and one with nested seeds for every one. Others draw.
            logins += 1
            if card.nonce.startswith("static=") and (logins == 2 or 0x93 in card.fields):
                continue
            raise NotReplayable("a nested login: its challenge needs the Crypto1 session state")
        if data[0] & 0xFE not in (0x60, 0x64):
            continue
        logged_in = True
        logins = 1
        nonce = int.from_bytes(answered[0], "big")
        if card.nonce == "weak":
            draws[index] = (successor(nonce, 65535 - 32) & 0xFFFF).to_bytes(2, "big")
        elif card.nonce == "random":
            draws[index] = answered[0]
    return draws


def replay_session(
    link: Link, card: MifareCard, root: Path, name: str, odd: set[int], report: Report
) -> None:
    frames = read_trace(root / "hardware" / f"{name}.trace")
    draws = draws_of(card, frames)
    # A new field, with the script empty unless a frame needs octets.
    link.command("field off")
    link.command("field on")
    link.command("random off")
    powered = False
    hears_from = 0
    index = 0
    while index < len(frames):
        request = frames[index]
        expected = None
        if index + 1 < len(frames) and frames[index + 1].from_card:
            expected = frames[index + 1]
        wake = request.air_bits() == 7 and request.data[0] in (0x26, 0x52)
        # The reader calls until the field has brought the card up.
        if expected is None and wake and (not powered or request.start < hears_from):
            index += 1
            continue
        powered = powered or expected is not None
        sent = request_on_air(request)
        if index in draws:
            link.command("random clear")
            link.command(f"random {draws[index].hex().upper()}")
        line = f"frame {sent[0].hex().upper()}"
        if sent[1] % 8:
            line += f"/{sent[1]}"
        if sent[2]:
            line += f" parity={sent[2].hex().upper()}"
        final = link.run(line)[-1]
        if not final.startswith("OK"):
            report.failures.append(f"{name} frame {index}: {final}")
            return
        answer = fields(final)
        report.timed(answer, f"{name} frame {index} {sent[0].hex().upper()[:40]}")
        same = reply_matches(request, sent, answer, expected)
        if same == (index in odd):
            report.failures.append(
                f"{name} frame {index}: sent {sent[0].hex().upper()}, captured "
                f"{expected.data.hex().upper() if expected else 'silence'}, got {answer['rx'] or 'silence'}"
            )
            return
        if expected is not None:
            refusal = (
                expected.air_bits() == 4 and answer.get("bits") == "4" and expected.data[0] != 0x0A
            )
            # A genuine Ultralight hears nothing for a while after a refusal.
            hears_from = (
                expected.start + expected.duration + 18800 if refusal and not card.classic else 0
            )
            index += 1
        index += 1
    report.replayed += 1


def replay_mifare(link: Link, root: Path, sessions: list[str], report: Report) -> None:
    """Replay the list of `root`, or the named sessions with what comes before them."""
    listed = root / "replay/sessions.txt"
    if not listed.is_file():
        raise LoopbackError(f"{root} has no replay/sessions.txt")
    wanted = set(sessions)
    card: MifareCard | None = None
    running = False  # The card on the other end is `card`, and newer than it.
    for line in listed.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        word, _, arguments = line.partition(" ")
        if sessions and not wanted:
            break
        try:
            if word == "card":
                running = False
                card = None
                card = MifareCard(arguments)
            elif word in {"run", "except"}:
                name, _, extra = arguments.partition(" ")
                if card is None:
                    report.skip(name, "a card this client cannot build")
                    continue
                if not running:
                    upload(link, card.encode())
                    running = True
                wanted.discard(name)
                odd = (
                    {int(i) for i in extra.split(" ")[0].split(",")} if word == "except" else set()
                )
                before = len(report.failures)
                try:
                    replay_session(link, card, root, name, odd, report)
                except NotReplayable as reason:
                    card.stale = True
                    if not sessions or name in sessions:
                        report.skip(name, str(reason))
                if card.stale:
                    report.diverged += report.failures[before:]
                    del report.failures[before:]
            elif word == "skip":
                report.skip(arguments.split(" ")[0], "the list leaves it out")
            elif word != "prefix" and card is not None:
                if running:
                    card.read_back(dump(link))
                    running = False
                card.apply(word, arguments, root / "hardware")
        except NotReplayable as reason:
            report.skip(line, str(reason))
            card, running = None, False
        except (LoopbackError, KeyError, ValueError) as error:
            if card is not None and card.stale and word in {"expect", "expect-masked"}:
                report.diverged.append(f"{line[:60]}: {error}")
                continue
            report.failures.append(f"{line[:60]}: {error}")
            card, running = None, False
    for name in wanted:
        report.failures.append(f"{name} is not listed")


def replay(link: Link, targets: list[Path], sessions: list[str], report: Report) -> None:
    for target in targets:
        if (target / "replay/sessions.txt").is_file():
            replay_mifare(link, target, sessions, report)
        elif target.is_dir():
            for plan in sorted(target.glob("*.plan")):
                replay_plan(link, plan, report)
        elif target.suffix == ".plan":
            replay_plan(link, target, report)
        elif target.suffix == ".vec":
            plan = plan_of(target.resolve())
            if plan.is_file():
                replay_plan(link, plan, report)
            else:
                report.skip(target.name, "no replay plan: see tests/vectors/desfire/cut-points.txt")
        else:
            raise LoopbackError(f"{target}: not a plan, a vector or a recording directory")


# ------------------------------------------------------------------- main ---


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--host", type=Path, default=HOST, help="the host program")
    where.add_argument("--port", help="serial port of a Flipper, or `auto`")
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("cmd", help="run each argument as a line").add_argument("lines", nargs="+")
    modes.add_parser("interactive", help="read lines from the terminal")
    modes.add_parser("install", help="upload a .dfc or .dfcb file").add_argument("file", type=Path)
    replaying = modes.add_parser("replay", help="replay recordings and compare the answers")
    replaying.add_argument("targets", nargs="+", type=Path)
    replaying.add_argument("--session", action="append", default=[], help="of a MIFARE directory")
    replaying.add_argument("--slowest", type=int, default=5)
    args = parser.parse_args(argv)

    try:
        credential = binary_of(args.file, args.host) if args.mode == "install" else b""
        link = SerialLink(args.port) if args.port else HostLink(args.host)
        try:
            if args.mode == "cmd":
                status = 0
                for line in args.lines:
                    answer = link.run(line)
                    print("\n".join(answer))
                    status |= answer[-1].startswith("ERR")
                return status
            if args.mode == "interactive":
                while True:
                    try:
                        line = input("dfc> ").strip()
                    except EOFError:
                        return 0
                    if line in {"quit", "exit"}:
                        return 0
                    if line:
                        print("\n".join(link.run(line)))
            if args.mode == "install":
                print(upload(link, credential))
                return 0
            report = Report()
            replay(link, args.targets, args.session, report)
            report.print(args.slowest)
            return 1 if report.failures else 0
        finally:
            link.close()
    except (LoopbackError, OSError) as error:
        print(f"dfc-loopback: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
