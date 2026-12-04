# Working on DFC core

## 1. Vectors first

For protocol changes, start with the
[DESFire vectors](tests/vectors/desfire/README.md). Find the capture that
exercises the exact case. If a genuine card can reproduce an uncovered case,
capture it before changing protocol code. Capture the failure response as well
as the successful exchange when both matter to the change. Record the card
variant, setup, transport, and provenance in the
[vector format](docs/conformance-vector-format.md).

Use the measured behavior of the relevant card and transport as the source of
truth. If captures disagree, record the conditions and investigate the
difference before generalizing. Keep existing physical captures byte-exact.
Add a new capture to record another observation and preserve the original
exchange. Follow the [capture batch process](docs/capture-batches.md) for
provisional evidence.

Use synthetic cases for conditions the hardware cannot exercise reliably, such as
allocation failure. Label those cases as synthetic. When hardware is unavailable,
record the capture gap and any assumptions in the change. Keep the expected
wire behavior open until it can be measured.

## 2. Tests second

Replay the capture and demonstrate the regression before editing the
implementation. Add focused assertions for state, error handling, or internal
invariants where the wire transcript leaves a gap. Preserve existing behavioral
coverage. Use the shared corpus for cross-language replay and regenerate the
plans when the corpus changes.

```sh
python3 tests/check_desfire_vectors.py
make -C tests replay-plans
make -C tests check-replay-plans
```

## 3. Code third

Make the smallest change that passes the regression. Reuse the core behavior
across bindings and expose it through each binding's idioms. Exercise the
affected public APIs, native build profiles, and binding suites. See the
[development guide](docs/development.md) for the local checks and
[RELEASING.md](RELEASING.md) for the release preflight.
