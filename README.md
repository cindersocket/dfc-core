# DFC core

DFC core is a portable C library for talking to DESFire cards and emulating
them. Use the reader with a physical card or point it at a virtual card to run
the same exchange in a test.

The core handles authentication, secure messaging, and credentials in `.dfc`
text and `.dfcb` binary formats. It builds for hosted systems and
freestanding targets. Firmware can build just the emulator and binary codec.

## Install

| Platform | Package | How to use it |
| --- | --- | --- |
| C and C++ | [Source archives and native builds](https://github.com/cindersocket/dfc-core/releases/latest) | [Integration guide](docs/integration.md) |
| .NET | [`CinderSocket.Dfc` on NuGet](https://www.nuget.org/packages/CinderSocket.Dfc) | [.NET guide](bindings/dotnet/README.md) |
| Java | [`com.cindersocket:dfc-core` on Maven Central](https://central.sonatype.com/artifact/com.cindersocket/dfc-core) | [Java guide](bindings/java/README.md) |
| Android | [`com.cindersocket:dfc-core-android` on Maven Central](https://central.sonatype.com/artifact/com.cindersocket/dfc-core-android) | [Android guide](bindings/android/README.md) |
| Python | [`dfc-core` on PyPI](https://pypi.org/project/dfc-core/) | [Python guide](bindings/python/README.md) |
| Rust | [`dfc-core`](https://docs.rs/crate/dfc-core/latest) and [`dfc-core-sys`](https://docs.rs/crate/dfc-core-sys/latest) | [Rust guide](bindings/rust/README.md) |

Java uses a native classifier for your OS and architecture. The binding guides
include install commands and examples. See the [package guide](docs/packages.md)
for platform coverage and the [changelog](CHANGELOG.md) for release notes.

## Credentials

Start with the [example credentials](examples/credentials/README.md). The
[format guide](docs/credential-format-v8.md) covers versions 4 through 8, the
[v7](docs/credential-schema-v7.md) and [v8](docs/credential-schema-v8.md) schemas
list the fields and binary tags of DESFire and of the other MIFARE cards, and the
[migration guide](docs/credential-migration.md) explains what happens when you
load or save an earlier credential.

## Work on the library

Start with the card exchange. When a change affects protocol behavior, find
or capture a physical-card vector, turn it into a regression test, then change
the code. The native suite and language bindings replay the same corpus.

See [AGENTS.md](AGENTS.md) for the workflow and the
[development guide](docs/development.md) for test commands.

[dfc-flipper](https://github.com/cindersocket/dfc-flipper) and
[Chameleon Ultra Phreakbyte Edition](https://github.com/nieldk/ChameleonUltra)
use DFC core.

## License and security

DFC core is licensed under [GPL-2.0-or-later](LICENSE). Report suspected
vulnerabilities privately using the [security policy](SECURITY.md).
