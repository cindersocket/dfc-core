# Development

See [AGENTS.md](../AGENTS.md) for the vector-first workflow and the
[integration guide](integration.md) for C11 build requirements, crypto
backends, and platform ports.

## Native tests

With mbedTLS 3.x installed, run the full native suite and reduced-profile
build checks from the repository root.

```sh
make -C tests test
```

To use a pinned [tiny-crypto-c](https://github.com/mistial-dev/tiny-crypto-c)
checkout, pass its path to the test build.

```sh
make -C tests test CRYPTO_BACKEND=tiny TINY_CRYPTO_DIR=/path/to/tiny-crypto-c
```

Use GCC or Clang for AddressSanitizer and UndefinedBehaviorSanitizer. Run
MemorySanitizer with Clang on Linux. Run `make -C tests clean` before changing
the backend or sanitizer so the Makefile rebuilds the test binaries.

```sh
make -C tests test SANITIZE=address,undefined
make -C tests test CC=clang SANITIZE=memory
```

The CMake integration smoke tests run through `ctest`. The Makefile runs the
complete native unit suite, including capture replay. See the
[vector corpus](../tests/vectors/desfire/README.md) for focused replay commands
and coverage checks.

Fuzz text and binary credential round trips with Clang.

```sh
make -C tests fuzz CC=clang FUZZ_TIME=300
```

## Bindings and CI

The [binding guides](../README.md#install) show how to run the language suites
and examples. The repository wrapper runs Ubuntu pull-request jobs in Docker.

```sh
./scripts/act-ci.sh pull_request -j format-docs
```

Run the formatting gate and check repository-local Markdown links.

```sh
./scripts/check-format.sh
python3 scripts/check-docs.py
```

See the [dependency graph guide](dependency-graph.md) for inventory and
submission coverage and the [release guide](../RELEASING.md) for preflight.
