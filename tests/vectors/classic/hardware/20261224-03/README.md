# Factory Classic, authenticated sessions

    origin: physical-card
    capture-batch: 20261224-03
    capture-status: provisional

Same specimen and RDV4 as batch 01. The operator confirmed factory A and B keys for ordinary sectors. Only blocks 4 and 5 received write data. No sector trailer or originality sector was changed.

## Block 0 rejection

In write-zero-a and write-zero-b the client reported 0A for authentication and 04 for the initial WRITE command. No data phase was sent. repeat-zero-0 and repeat-zero-1 repeat A and B respectively. Compare before-a with after-a, after-b and final-zero. All four Key A reads returned identical bytes. Key B also failed the control read, so its rejection alone does not establish manufacturer protection. Key A succeeded in the ordinary write control on block 4.

## Reading the evidence

Each binary is the device recording. Its matching TSV preserves the client trace listing's timing, direction, displayed bit count and bytes. client.tsv records the separate host commands and outputs in acquisition order, with output lines joined by slashes. The authentication shortcut's 0A is a client status. Encrypted bytes in the recording differ from the client output. The reader sometimes annotated encrypted short responses as three bits even when the stored byte needs four. Keep the raw annotation provisional pending independent RF measurement. Do not derive a three-bit card protocol or interpret client silence as a card error.

## Other cases

* initial-4 through initial-7 and final-4 through final-7 bracket the scratch sector. abort-write stops after the first acknowledgment. check-abort reads zeros. write-pattern and read-pattern establish persistence.
* read-b, write-b and the four denied value commands record Key B behavior. cross-sector rejects a read outside the authenticated sector. reauth records successful sector change. auth-halt ends without a tag frame.
* The three nonvalue sessions reject the command before the operand. A subsequent reader frame has no client reply. The transfer-unstaged and reset-transfer sessions reject transfers without pending data.
* value-init starts at 100. value-inc and transfer commit 110. abort-dec leaves 110 unchanged. value-dec and transfer commit 105. copy-value restores and transfers to block 5, preserving the source address byte. Interrupted increment and restore precede the reset and final checks.
* clear-4 and clear-5 restore zero bytes. Readback matches the initial sector, including the visible trailer bytes.

Still needed for full coverage are separate access configurations, capacity and UID variants, independent short-frame measurements and applicable EV1 configuration cases on dedicated specimens. Do not treat a denied data command as failed authentication.
