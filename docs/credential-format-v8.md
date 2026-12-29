# DFC credential format, version 8

Writers emit version 8. Readers accept versions 4 through 8. The fields of a
DESFire credential are those of [version 7](credential-format-v7.md), listed with
their tags in the [v7 schema](credential-schema-v7.md). Version 8 adds two things:
a card type that tells a loader what a file holds, and room for later additions.

## Card type

The type is near the start of every file, so a loader can choose the code for a
card before it reads the rest. `dfc_file_probe` does this from the first octets.
It allocates nothing and needs no card support in the build.

In text, the first line is `Filetype: DFC Credential`, the second the
version, and the third the card. In binary, the type is field `80` of component
`A1`. It always ends within the first 14 octets.

| Binary | Text |
| --- | --- |
| `01`, `02`, `03` | `Card Generation: EV1`, `EV2` or `EV3` |

Files of versions 4 through 7 always hold a DESFire card. A type that a reader does
not know is reported as unsupported, together with its value.

## Extensions

An optional addition gets an extension field and leaves the version number alone.
A reader that does not know the field ignores it, and must write it again when it
saves the credential.

- In binary, extensions end the root component `60`, in ascending tag order. Their
  tags are `C0` to `DE` and `E0` to `FE`. Each tag appears once.
- In text, the same octets, tags and lengths included, follow the other keys as
  hexadecimal rows: `Extension Data 00`, `Extension Data 01` and so on.
- All extensions of a file take at most 1,024 octets.

A build may keep fewer, down to none (`DFC_EXTENSION_CAPACITY`, zero by default in
a target build). It still loads the file. It refuses to save it, because that would
drop the extensions.

An addition that a reader must understand raises the version number. Older readers
refuse such a file, and `dfc_file_probe` still reports its version and type.

## Older readers

Releases that write version 7 report a version 8 file as unsupported. If the file
has extensions, their binary reader calls it malformed instead.
