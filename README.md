# DFC core

DFC core is a portable DESFire-compatible engine. It provides these parts:

- A credential data model
- `.dfc` text encoding and decoding
- `.dfcb` binary encoding and decoding
- Secure messaging
- A virtual card emulator
- A reader with command encoding and secure messaging
- A flat interface for foreign runtimes, with .NET, Java/Android, Python, and Rust libraries over it

See the [changelog](CHANGELOG.md) for release notes. Report suspected
vulnerabilities through the private process in the [security policy](SECURITY.md).
The [credential format](docs/credential-format-v7.md) defines
`.dfc` and `.dfcb` versions 4 through 7. The
[full v7 schema](docs/credential-schema-v7.md) lists every field and binary
tag. Start with the [v7 example credentials](examples/credentials/README.md),
then use the [migration guide](docs/credential-migration.md) when updating
stored credentials.

It is suitable for hosted systems and freestanding C targets. A build role
selects the parts one product carries. A card carries the emulator and the
`.dfcb` codec. A host-side client carries the reader and both encodings. A
simulator carries everything.

## Consumers

- [Chameleon Ultra Phreakbyte Edition](https://github.com/nieldk/ChameleonUltra)
- [dfc-flipper](https://github.com/cindersocket/dfc-flipper)

## Requirements

Use a C11 compiler and select either mbedTLS 3.x or
[tiny-crypto-c](https://github.com/mistial-dev/tiny-crypto-c). See
[Integration](docs/integration.md) for compiler options.

Installable artifacts and their release contract are documented in
[Packages and releases](docs/packages.md).

The [dependency graph guide](docs/dependency-graph.md) documents dependency
inventory and submission coverage.

## Run the tests

With mbedTLS 3.x installed:

```sh
make -C tests test
```

With tiny-crypto-c checked out:

```sh
make -C tests test CRYPTO_BACKEND=tiny TINY_CRYPTO_DIR=/path/to/tiny-crypto-c
```

Run the suite under a sanitizer. AddressSanitizer and UndefinedBehaviorSanitizer
work with gcc or clang on any host; MemorySanitizer needs clang on Linux:

```sh
make -C tests test SANITIZE=address,undefined
make -C tests test CC=clang SANITIZE=memory
```

To reproduce an Ubuntu pull-request job through Docker, use the repository
wrapper. It builds the compact local runner image with the tools that GitHub's
hosted Ubuntu image already supplies:

```sh
./scripts/act-ci.sh pull_request -j format-docs
```

The test command builds and runs every unit suite and checks that each
reduced build profile compiles.

The test suite also replays the public DESFire conformance-vector corpus. The
corpus includes byte-exact physical-card captures and synthetic protocol cases.
See [DESFire conformance vectors](tests/vectors/desfire/README.md) for the
format, provenance, and focused test commands.

Fuzz accepted text and binary credentials through validation, copying, and
both canonical round trips with Clang's address and undefined-behavior
sanitizers:

```sh
make -C tests fuzz CC=clang FUZZ_TIME=300
```

## Integrate the library

Add `src/` and `port/` to the compiler include path. Compile all files in
`src/`. Also compile one platform implementation and the crypto libraries.

For a complete procedure, see [Integration](docs/integration.md).

Use `port/dfc_port.h` to implement the platform services. Use
`port/dfc_bytebuf.h` to implement the response buffer. The `port/host/`
directory contains workstation implementations that you can use as examples.

Use `src/dfc_build_config.h` to select a feature profile. A reduced profile
rejects a known feature when the profile does not support that feature. It does
not silently discard data.

Use `dfc_an10922_diversify` from `src/dfc_an10922.h` to derive AES-128,
two-key TDEA, or three-key TDEA keys from a master key and diversification
input. The helper allocates no heap storage and preserves DESFire key-version
bits in TDEA outputs.

Successful reader responses remain available as raw bytes. Applications that
want named fields can pass the clear payload to the allocation-free decoders in
`src/dfc_response.h`:

```c
DfcResponseFileSettings settings;
if(dfc_response_decode_file_settings(data, data_len, &settings) ==
   DfcResponseDecodeOk) {
    printf("file type %u, communication mode %u\n",
           settings.type,
           settings.communication_mode);
}
```

The list decoders use caller-owned arrays and report the required item count
when capacity is insufficient.

`src/dfc_sdm.h` verifies ASCII Secure Dynamic Messaging responses without heap
allocation. It authenticates the configured external byte range before
publishing mirrored card data or decrypted file bytes. Applications remain
responsible for storing read-counter history and rejecting replayed messages.

`src/dfc_transaction_mac.h` builds authenticated transaction input from typed
operations and verifies the returned transaction counter and MAC. Applications
remain responsible for retaining counter history and rejecting duplicate
receipts. The header is the canonical contract for supported commands, encoded
fields, padding, and operation order.

The Python, Rust, Java, Android, and .NET bindings expose these APIs with typed
results. Their examples transceive commands through a virtual card, decode
responses, and verify SDM or Transaction MAC output.

## Build the shared library

The CMake build produces the core as a static archive and as a shared library
that exports `ffi/dfc_ffi.h`:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build
```

`ctest` runs the CMake integration smoke tests. Run `make -C tests test` for
the complete native unit suite, including the capture replay contract.

## Use it from .NET

`bindings/dotnet` holds the `Dfc` library, which runs every rule in native code.
It provides the credential records and codec, `DfcVirtualPicc` and
`DfcReader`. See its [README](bindings/dotnet/README.md).

## Use it from Java or Android

`bindings/java` provides a Java 17 API for the credential codec, virtual PICC,
command builders, and blocking reader secure messaging. `bindings/android`
packages that API and the native core as a four-ABI AAR, adds an Android
`IsoDep` transport, and includes a sample application. See the
[Java README](bindings/java/README.md) and
[Android README](bindings/android/README.md).

## Use it from Python

`bindings/python` provides a blocking Python 3.11+ API for credentials, virtual
cards, and reader secure messaging. Wheels carry the matching native library
and reject incompatible ABI layouts while loading. See the
[Python README](bindings/python/README.md).

## Use it from Rust

`bindings/rust` contains generated raw declarations and an idiomatic safe API.
Hosted builds provide credentials, virtual cards, and readers. Target-role
builds are `no_std`, retain normal target capacities, and use caller-owned
credential and wrapper storage so binding bookkeeping does not consume the
firmware protocol-session allocation. See the [Rust README](bindings/rust/README.md).

## Check formatting and documentation

Run `scripts/check-format.sh` to verify Java, C#, Python, Rust, and the maintained
C sources and headers under `src/`, `ffi/`, `port/`, `bindings/jni/`, and `tests/`.
Vendored sources under `tests/munit/` and generated bindings are excluded. Run
`python3 scripts/check-docs.py` to verify repository-local links in the Markdown
documentation.

## License

DFC core is licensed under the GNU General Public License, version 2 or (at
your option) any later version (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
