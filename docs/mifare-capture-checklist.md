# MIFARE capture checklist

What each card on order must supply before its emulation can be finished. The
[hardware evidence](mifare-family-hardware-evidence.md) records what is already
captured; nothing here repeats it. A command stays refused by the emulator until
its row is captured.

## Every batch

- Put the batch in `tests/vectors/<family>/hardware/<yyyymmdd-nn>/` with its
  original `.trace` files, one TSV per trace, a `SHA256SUMS`, and a `README.md`
  carrying `origin`, `capture-batch` and `capture-status`.
- Record the UID, ATQA, SAK, ATS, version bytes and signature first, where the
  card has them. Check the full UID again immediately before any permanent step.
- Dump the card before and after, and note every key in use. Lab keys only.
- Save the trace after each client command. The client can clear the trace buffer
  before its own final read, which has already cost the Classic value exchanges.
- Send one malformed frame of each kind per family: bad CRC, short, long,
  unknown opcode.
- Note a missing reply as missing. The trace stores a short reply as an octet,
  but its duration shows the width: 576 or 640 ticks for four bits.

**Permanent** marks steps that cannot be undone. Do them last, one card at a
time, and keep a spare that has not taken the step.

## MIFARE Plus X, S and SE, delivered in level 0

Use one card per level so that lower levels stay available.

- [ ] Level 0: identity, refused commands, and personalization writes of the card
      keys, level-switch keys, sector keys and configuration blocks. Include a
      wrong length and an invalid block number.
- [ ] Commit with a required key missing, then a valid commit. **Permanent.**
- [ ] Level 1: Classic login, read, write and value commands; the optional AES
      login with the right and wrong key; whether Classic access still works after
      each outcome.
- [ ] Try level 1 directly to level 3, and level 1 to 2 to 3, on separate cards.
      Sources disagree on whether level 2 can be skipped. **Permanent.**
- [ ] Level 2 (X only): login, session key change, and multi-block commands.
- [ ] Level 3: first login, following login, following login after reads and
      writes (this shows what happens to the counters), wrong key, wrong token,
      and a login interrupted by another command.
- [ ] Level 3: every read and write variant, plain and encrypted, with and without
      a MAC in each direction; one block, several blocks, and a range that crosses
      a sector trailer.
- [ ] Level 3: increment, decrement, restore, transfer and the combined forms, on
      valid and invalid value blocks.
- [ ] Level 3: wrong MAC, replayed counter, denied access, and a read under a key
      for another sector. Record the status and whether the session survives.
- [ ] Trailer writes that change AES keys and access bits.
- [ ] Proximity check and virtual card selection, where the card has them.
- [ ] The same set on S or SE, noting only what differs.

## MIFARE Plus EV1, 2K and 4K, delivered in level 0

- [ ] Version, signature, and the default and changed ATS.
- [ ] One sector raised alone, then Classic and AES sectors used in one session.
      **Permanent.**
- [ ] Reads, writes and value commands in both secure-messaging modes. Published
      examples cover login in the newer mode but no traffic.
- [ ] Transaction MAC: configuration, commit, the counter and value read back, and
      a transaction abandoned by loss of field.
- [ ] Proximity check, virtual card selection, and the 2K and 4K upper limits.

## MIFARE Plus EV2, 2K or 4K, delivered in level 0

- [ ] Version, signature and activation parameters.
- [ ] The Plus EV1 list again, noting only what differs.
- [ ] Each command its datasheet adds over EV1, including refusals.

## MIFARE Classic EV1 4K, 7-byte UID

- [ ] Both cascade levels, a partial UID at each, and a wrong UID at each.
- [ ] Login using the UID bytes the card really uses, with both keys.
- [ ] Reads, writes and trailers either side of blocks 127 and 128, and at 255.
- [ ] Value commands with the full exchange in the trace, in a small and a large
      sector.
- [ ] The signature sectors, with their published keys.
- [ ] UID usage personalization. **Permanent**, one card per option.

## MIFARE Classic Mini, writable

- [ ] Writes and value commands in the first and last sectors.
- [ ] Trailer key and access changes, then access under the new rules.
- [ ] Login, read and write at block 20 and above.

## MIFARE Ultralight AES

Batch 20261228-01 covers this card. What it leaves open:

- [ ] A correct login after exactly as many failures as AUTH_LIM allows. The
      emulator accepts it, following the datasheet. **Permanent** if it fails.
- [ ] How far one success lowers the failure count (the datasheet says 16).
- [ ] The session MAC counter at its end, which takes 65,535 commands.

## Original MIFARE Ultralight

- [ ] Writes and compatibility writes to user pages, including one interrupted
      between its two parts.
- [ ] OTP: set one bit, set another, then try to clear one. **Permanent.**
- [ ] Each lock bit and each block-locking bit, followed by a refused write to the
      page and to the lock itself. **Permanent.**
