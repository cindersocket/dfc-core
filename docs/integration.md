# Integration

This document explains how to add DFC core to a C project.

Use a C11 compiler and
[tiny-crypto-c](https://github.com/mistial-dev/tiny-crypto-c) 5.0.0. It can do
the cryptography too, or mbedTLS 3.x can.

## 1. Add the source files

Add these include directories:

```text
dfc-core/src
dfc-core/port
```

Compile all `.c` files in `dfc-core/src`. Each file compiles to nothing when
the build role or profile leaves its feature out, so the source list never
changes with the configuration.

## 2. Add a platform port

Implement the interfaces in these headers:

- `port/dfc_port.h` provides assertions, logging, random data, memory, and user
  notifications.
- `port/dfc_bytebuf.h` provides an append-only byte buffer.

Do not use a predictable random generator. DESFire authentication requires
unpredictable random data.

For a hosted build, compile these example files:

```text
port/host/dfc_port_host.c
port/host/dfc_bytebuf_host.c
```

## 3. Add the TLV reader

Binary credentials are read with the DER reader of tiny-crypto-c, whichever
library does the cryptography. Compile its `src/tlv.c` and define, for it and for
DFC:

```sh
-I/path/to/tiny-crypto-c/src \
-DTC_ENABLE_TLV=1 -DTC_TLV_READ_PROFILES=1 -DTC_TLV_HEADER_PROFILES=1 \
-DTC_TLV_CURSOR_PROFILES=0 -DTC_TLV_WALK_PROFILES=0 -DTC_TLV_TREE_PROFILES=0 \
-DTC_TLV_STREAM_PROFILES=0 -DTC_TLV_ENCODE_PROFILES=0
```

With mbedTLS, turn the ciphers of tiny-crypto-c off:

```sh
-DTC_ENABLE_AES=0 -DTC_ENABLE_DES=0 -DTC_ENABLE_AN10922=0 \
-DTC_ENABLE_CRC=0 -DTC_ENABLE_SHA256=0
```

A build that leaves out the binary codecs needs none of this.

## 4. Select a crypto backend

For mbedTLS 3.x, compile with:

```sh
-DDFC_CRYPTO_BACKEND_MBEDTLS=1
```

Link `libmbedcrypto`, or compile the target's mbedTLS AES and DES sources.
mbedTLS 4 removed DES, so DFC requires mbedTLS 3.x.

For tiny-crypto-c 5.0.0, compile `src/common.c`, `src/block_modes.c`,
`src/mac_core.c`, `src/an10922.c`, `src/crc.c`, `src/aes.c`, `src/aes_cmac.c`,
`src/aes_mac.c`, `src/aes_modes.c`, `src/des.c`, `src/des_mac.c`, and
`src/des_modes.c` and use:

```sh
-DDFC_CRYPTO_BACKEND_TINY=1 -I/path/to/tiny-crypto-c/src \
-DTC_ENABLE_AES=1 -DTC_AES_ENABLE_CBC=1 -DTC_AES_ENABLE_CTR=0 \
-DTC_AES_ENABLE_CMAC=1 -DTC_AES_CMAC_GENERATE_STREAM_WIDTHS=1 \
-DTC_ENABLE_DES=1 -DTC_DES_ENABLE_ECB=1 -DTC_DES_ENABLE_CBC=1 \
-DTC_DES_ENABLE_CTR=0 -DTC_DES_ENABLE_CMAC=1 -DTC_DES_ENABLE_TDES=1 \
-DTC_FOOTGUN_SINGLE_DES=1 -DTC_FOOTGUN_DES_WEAK_KEYS=1 \
-DTC_ENABLE_AN10922=1 -DTC_AN10922_ENABLE_AES128=1 \
-DTC_AN10922_ENABLE_TDEA2=1 -DTC_AN10922_ENABLE_TDEA3=1 \
-DTC_ENABLE_CRC=1 -DTC_CRC_ENABLE_16=1 -DTC_CRC_ENABLE_32=1 \
-DTC_ENABLE_SHA256=0
```

Select exactly one backend. The tiny-crypto-c feature macros must match across
DFC and the library sources because they affect context layouts.

`src/dfc_an10922.h` exposes allocation-free key diversification for AES-128,
two-key TDEA, and three-key TDEA through `dfc_an10922_diversify`. It preserves
DESFire key-version bits in TDEA outputs. The tiny-crypto-c backend delegates
the derivation to its shared AN10922 implementation. The mbedTLS backend keeps
the local implementation. Both clear intermediate key material and zero the
output on failure. The code lives in its own translation unit, so static links
do not retain it unless the application calls it.

## 5. Select a feature profile

Set `DFC_BUILD_PROFILE` to one value from `src/dfc_build_config.h`. The default
value is `DFC_PROFILE_FULL_EV3`.

Example:

```sh
-DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV2
```

You can override individual `DFC_ENABLE_*` macros. The header checks invalid
feature combinations during compilation.

`DFC_ENABLE_ISO7816_AUTH` controls standard ISO 7816 mutual authentication
and defaults to the profile's ISO 7816 support. Set it to `0` when a small
target does not need that command sequence. `DFC_ENABLE_SPECIAL_KEY_STATUS`
controls EV3 responses for disabled DAM and virtual-card key slots; it defaults
on only in the full EV3 profile. Static IC signatures use
`DFC_ENABLE_STATIC_SIGNATURE` and do not require symmetric originality keys.

`DFC_ENABLE_GENERATION_*` and `DFC_ENABLE_STORAGE_*` describe the card profile
accepted by the build and reported by the emulator. They do not remove code;
use the feature gates below to omit implementations. `DFC_ENABLE_VALUE_FILES`
controls value-file command dispatch and credential decoding. A credential
containing a value file is reported as unsupported when that gate is off.

## 6. Select a build role

Set `DFC_BUILD_ROLE` to choose which parts of the library a build carries. The
role is independent of the profile: the profile selects a card generation, and
the role selects the halves of the library.

| Role | Carries | Use |
|---|---|---|
| `DFC_ROLE_TARGET` | Emulator, `.dfcb` decoder and encoder | The card itself, on a device |
| `DFC_ROLE_HOST` | Reader, command encoder, `.dfc` and `.dfcb` | A client that drives a card |
| `DFC_ROLE_SIMULATOR` | Everything | A workstation that runs the card and drives it |

The default value is `DFC_ROLE_SIMULATOR`.

A target never parses text. A host compiles `.dfc` to `.dfcb` with
`dfc_text_parse` and `dfc_der_encode`, then loads the octets onto the target,
which reads them with `dfc_der_decode`. A target that never dumps its
credential can also drop the encoder:

```sh
-DDFC_BUILD_ROLE=DFC_ROLE_TARGET -DDFC_ENABLE_DER_ENCODER=0
```

These macros override single parts of a role:

| Macro | Part |
|---|---|
| `DFC_ENABLE_EMULATOR` | The emulated side of every card in the build, and the virtual PICC |
| `DFC_ENABLE_READER` | The readers of every card in the build, and the DESFire command encoder |
| `DFC_ENABLE_DER_DECODER` | `dfc_der_decode` and `dfc_der_length` |
| `DFC_ENABLE_DER_ENCODER` | `dfc_der_encode` and `dfc_der_encoded_size` |
| `DFC_ENABLE_TEXT_CODEC` | `dfc_text_*` and `dfc_credential_load`. It requires both directions of `.dfcb` |
| `DFC_ENABLE_BINARY_CODEC` | Both directions of `.dfcb` at once. It is kept for older builds |

Every card technology has both sides, so any of them can be built to be a card, to talk
to one, or for both:

| Card | Being one | Talking to one |
|---|---|---|
| DESFire | `dfc_virtual_picc.h` | `dfc_reader.h` |
| MIFARE Classic, Mini | `dfc_mfc.h` | `dfc_mfc_reader.h` |
| MIFARE Ultralight family | `dfc_mfu.h` | `dfc_mfu_reader.h` |
| MIFARE Plus | `dfc_mfp.h` | `dfc_mfp_reader.h` |
| Ultimate Magic Card | `dfc_gen4.h` | `dfc_gen4_reader.h`, then as the card it poses as |
| Selection (ISO/IEC 14443-3) | `dfc_type_a.h` | `dfc_type_a_reader.h` |
| ISO-DEP (ISO/IEC 14443-4) | part of each card | `dfc_iso_dep_reader.h` |

A reader owns no radio. Begin an operation, then pass each answer of the card to the
step function and send what it returns, for as long as it returns `DfcReaderPending`. The
selection and ISO-DEP readers serve front ends that only send and receive frames.
Others select the card themselves and need neither.

A declaration is visible only when its part is built, so a call into an omitted
part fails at compile time.

Storage for the credential model is fixed at compile time. Override
`DFC_FILE_POOL_SIZE`, `DFC_KEY_POOL_SIZE`, `DFC_MAX_APPS`, `DFC_MAX_FILES`, and
`DFC_MAX_KEYS` in the same way to trade memory against card capacity.

## 7. Build the shared library

The CMake build produces the core as a static archive, `dfc_core`, and as the
shared library `dfc`. The shared library carries the flat interface in
`ffi/dfc_ffi.h` for foreign runtimes and a platform port that draws randomness
from the operating system or from a callback per virtual PICC:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build
```

`ctest` checks the configured CMake products. The complete native unit suite
and capture replay contract run through `make -C tests test`.

These cache variables select the build:

| Variable | Default | Values |
|---|---|---|
| `DFC_ROLE` | `simulator` | `target`, `host`, `simulator` |
| `DFC_PROFILE` | `full_ev3` | `minimal_ev1`, `full_ev1`, `full_ev2`, `full_ev3`, `minimal_ev3` |
| `DFC_CRYPTO` | `tiny` | `tiny` fetches tiny-crypto-c at a pinned commit; `mbedtls` uses an installed mbedTLS 3.x |
| `DFC_TINY_CRYPTO_DIR` | empty | A local tiny-crypto-c checkout to build from instead |
| `DFC_HOST_CAPACITY` | `OFF` for target, `ON` otherwise | Sizes the credential model for a workstation |
| `DFC_BUILD_SHARED` | `OFF` for target, `ON` otherwise | Builds the flat interface shared library |
| `DFC_BUILD_STATIC_FFI` | `OFF` | Builds the hosted flat interface as `libdfc.a` for static language packages |
| `DFC_BUILD_RUST_TARGET_BRIDGE` | `OFF` | Builds the allocation-neutral target bridge; requires `DFC_ROLE=target` |
| `DFC_FEATURE_DEFINITIONS` | empty | Semicolon-separated `DFC_ENABLE_*` values ending in `=0` or `=1` |
| `DFC_MAX_APPS`, `DFC_MAX_FILES`, `DFC_MAX_KEYS`, `DFC_FILE_POOL_SIZE`, `DFC_KEY_POOL_SIZE`, `DFC_MAX_FILE_DATA` | profile defaults | Set fixed model and transfer buffers for the device |

Shared and JNI libraries enable position-independent code. Static core, static
FFI, and Rust target libraries use the toolchain's native code model. Set
`CMAKE_POSITION_INDEPENDENT_CODE=ON` when a downstream static-library consumer
requires position-independent objects.

For a small embedded card build with only the binary decoder:

```sh
cmake -S . -B build-target -DDFC_ROLE=target -DDFC_PROFILE=minimal_ev1 \
  -DDFC_CRYPTO=tiny -DDFC_FEATURE_DEFINITIONS=DFC_ENABLE_DER_ENCODER=0 \
  -DDFC_MAX_FILE_DATA=512
cmake --build build-target
```

Target objects place each function and data item in its own section. Add
`--gc-sections` to the final firmware linker options to discard unreachable
features; the static archive deliberately does not control the consumer's link.

For a reader-only mobile native library:

```sh
cmake -S . -B build-mobile -DDFC_ROLE=host -DDFC_PROFILE=full_ev3 \
  -DDFC_CRYPTO=tiny -DDFC_HOST_CAPACITY=OFF -DDFC_BUILD_TESTS=OFF
cmake --build build-mobile
```

The .NET package uses a simulator-role native library so it can expose both
reader and virtual-card APIs. Its native builds use tiny-crypto-c. A host-role
library is suitable when an app only uses the reader.

The interface uses fixed layouts and opaque handles only, so a binding does not
depend on the features or pool sizes a library was built with.
`dfc_ffi_capabilities` reports both. Before constructing a handle, every hosted
binding requires the ABI version and `dfc_ffi_layout_fingerprint` to match. The
fingerprint covers every public struct size and field offset, plus the numeric
constants bindings pass across the interface. `scripts/generate-ffi-layout.py`
keeps each language's expected layout registry synchronized with
`ffi/dfc_ffi.h`; the test and formatting gates reject stale generated files.

The Rust target bridge is separate from the hosted flat interface. Rust owns
the exact-size credential and wrapper allocations reported by the bridge; the
native engine keeps its existing fixed capacities and uses the platform port
for the protocol session. This avoids a second credential model and leaves file
and application capacity unchanged.

## 8. Measure the embedded footprint

For the Tiny-Crypto backend, CMake exposes `DFC_TINY_AES_SBOX_MODE` and
`DFC_TINY_DES_SBOX_MODE`. Host builds default to constant-time implementations;
target builds default DES to `fast` to preserve EV1 response timing. Fast mode
uses secret-indexed lookup tables, so use it only when the target timing
constraint outweighs that side-channel risk. AES remains constant-time by
default.

The `runtime` and `runtime_words` AES modes keep their generated S-box tables
in shared RAM. Call `TC_AES_init_sbox()` once during startup, before any AES or
AN10922 operation and before sharing crypto across threads. These modes return
errors until initialized; dfc-core does not initialize the shared tables
implicitly.

Measured Cortex-M4 costs at `-Os` (64 MHz):

| Operation | Constant-time | Fast |
|---|---:|---:|
| 3DES-CBC, 256 bytes | 2,855,451 cycles | 124,757 cycles |
| D40 authenticate, step 2 | 658,415 cycles | 182,041 cycles |
| AES-CBC, 256 bytes | 2,843,898 cycles | 77,498 cycles |
| AuthenticateEV2First, step 2 | 2,159,561 cycles | 76,065 cycles |

The default ATS frame-wait budget is about 77 ms. A target build prints the
selected modes during CMake configuration. Set either cache option explicitly
to select another supported mode.

The Cortex-M4 CI job configures the full EV3 target through CMake at `-Os` with
Arm GNU Toolchain 13.3.Rel1 and the pinned tiny-crypto-c revision. It records
linked and per-object text, data, and BSS sizes, the largest static stack
frames, public model sizes, and configured storage capacities. Linked text must
equal the core and tiny-crypto-c text totals. A missing stack-usage record or a
dynamically sized stack frame fails the gate.

Run the same gate with a clean checkout of the pinned tiny-crypto-c revision:

```sh
TINY_CRYPTO_DIR=/path/to/tiny-crypto-c ./scripts/check-embedded-footprint.sh
```

The report is written to `build-embedded-footprint/report.txt`. The capacity
assertions hold the target defaults at 28 applications, 32 files, 14 keys,
8,192 file-pool bytes, 4,096 key-pool bytes, and 2,048 bytes per file.

## 9. Verify the integration

Run the host tests before you build for the target:

```sh
make -C tests test
```

On the target, verify these items:

- The random-data function returns unpredictable data.
- Allocation failures have the required product behavior.
- Assertions have the required product behavior.
- AES, DES, 2-key 3DES, and 3-key 3DES authentication pass known vectors.
- Sensitive log output is disabled in production.

## Load the codec apart from the engine

The sources that read and write DESFire `.dfcb` files and those that emulate the card
share only the model, `DfcCredential`, which holds no pointers. A target short of RAM can
load them one at a time: decode into memory it owns, unload the decoder, and hand the
memory to the emulator. The receiving side calls `dfc_model_accept` with the sender's
`DFC_MODEL_LAYOUT` before it uses the model, and reads `dirty` to learn whether there is
anything to save. The [Flipper package](../ports/flipper/README.md) has both as plugins
and lists the steps.

## Decode and verify reader responses

Successful reader responses remain available as raw bytes. To read named
fields, pass the clear payload to an allocation-free decoder in
[`dfc_response.h`](../src/dfc_response.h).

```c
DfcResponseFileSettings settings;
if(dfc_response_decode_file_settings(data, data_len, &settings) ==
   DfcResponseDecodeOk) {
    printf("file type %u, communication mode %u\n",
           settings.type,
           settings.communication_mode);
}
```

List decoders write to caller-owned arrays and report the required item count
when capacity is insufficient.

[`dfc_sdm.h`](../src/dfc_sdm.h) verifies ASCII Secure Dynamic Messaging
responses without heap allocation. It authenticates the configured external
byte range before returning mirrored card data or decrypted file bytes.
Applications store read-counter history and reject replayed messages.

[`dfc_transaction_mac.h`](../src/dfc_transaction_mac.h) builds authenticated
transaction input from typed operations and verifies the returned counter and
MAC. It documents the supported commands, fields, padding, and operation
order. Applications retain counter history and reject duplicate receipts.

The [binding guides](../README.md#install) link to examples that send commands
to a virtual card, decode replies, and verify SDM or Transaction MAC output.
