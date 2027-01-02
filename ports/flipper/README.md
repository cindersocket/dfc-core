# dfc-core Flipper package

This source-only package contains the core files needed by an external Flipper
application. It omits tests, vectors, bindings, examples, and development tools.

The `flipper` branch and `flipper-vX.Y.Z` tags are generated from a release
commit. Pin a package tag as a submodule so the checkout contains only these
files:

```sh
git submodule add https://github.com/cindersocket/dfc-core.git lib/dfc-core
git -C lib/dfc-core checkout --detach flipper-v2.2.1
```

Keep tiny-crypto-c as its own pinned Flipper submodule at
`lib/tiny-crypto-c`. The package helper configures the target role and full EV3
profile, shares the Tiny-Crypto definitions with every core source, and returns
the text codec as a separate optional library for import/export plugins.

An application manifest can load the helper and register the core library:

```python
app_root = Path(app_manifest_path).parent
helper = app_root / "lib/dfc-core/ports/flipper/dfc_core.fam"
dfc = {"Lib": Lib}
exec(helper.read_text(encoding="utf-8"), dfc)
DFC_CDEFINES, DFC_CORE_LIBRARY = dfc["dfc_core"](app_root)
```

Use `dfc_core_text_codec(app_root)` for a text plugin and pass the same
`DFC_CDEFINES` list to both the application and plugin.

An application that loads one card at a time can build a plugin for each kind
instead. `dfc_core_plugin(app_root, name)` returns the definitions and private
libraries of one, tiny-crypto-c included:

| Name | Cards |
| --- | --- |
| `desfire` | DESFire EV1 to EV3 |
| `desfire_engine` | DESFire emulation, without the `.dfcb` codec |
| `desfire_reader` | DESFire reader, without the card emulator or `.dfcb` codec |
| `desfire_codec` | DESFire `.dfcb` files: reading, writing and checking, no emulation |
| `classic` | MIFARE Classic 1K and 4K, and Mini |
| `ultralight` | MIFARE Ultralight and Ultralight EV1 |
| `ultralight_c` | MIFARE Ultralight C |
| `ultralight_aes` | MIFARE Ultralight AES |
| `plus` | MIFARE Plus |
| `gen4` | The Ultimate Magic Card, a clone; no official card needs it |
| `text` | Converts `.dfc` text to and from `.dfcb` for all of them |
| `loader` | For the application itself: recognises files, decodes none |

```python
defines, libraries = getattr(dfc, "dfc_core_plugin")(app_root, "classic")
```

Pass `unity=True` for `desfire_engine`, `desfire_reader`, `desfire_codec`, or `text`
to build a single whole-program translation unit (`-fwhole-program
-fno-function-sections`). This removes intra-plugin `.fast.rel` relocation overhead at
load time, and on `desfire_engine` places cold ISO-7816 and virtual-card handlers in
`.code2` so stock Flipper firmware loads the plugin in two smaller contiguous chunks
without firmware changes. All Flipper builds enable `TC_AES_WIDE_OPS=1` alongside
table-driven AES and DES S-boxes, and `.dfc` importers can stream through a small line
window with `dfc_text_parse_stream` instead of buffering the whole text file in RAM.

Each plugin is complete on its own. Exchange `.dfcb` octets with it and never a model,
except between `desfire_codec` and `desfire_engine` as below. `dfc_file_probe` tells
from the first octets of a file which plugin it needs.
A Flipper answers the wake-up and anticollision in hardware. Call
`dfc_mifare_select` to bring a MIFARE card to the same point and to learn the UID,
ATQA and SAK to set. Its radio does not report the parity of received frames, so set
`parity_unknown` in each request.

### Loading the DESFire codec and engine one at a time

`desfire_codec` and `desfire_engine` share the model, `DfcCredential`, so that an
application never holds both in memory. The model has no pointers. The application owns
its memory and passes it from one plugin to the other. Each plugin's entry point, which
the application writes, also reports `DFC_MODEL_LAYOUT` from `dfc_model.h`.

1. Load the codec plugin. Note its `DFC_MODEL_LAYOUT`, allocate `sizeof(DfcCredential)`
   as the plugin reports it, and fill it with `dfc_der_decode`. Unload the plugin.
2. Load the engine plugin and pass it the memory and the codec's layout value. It calls
   `dfc_model_accept` first and goes on only for `DfcModelOk`. `DfcModelUnsupported`
   means that the two plugins were built with different switches or capacities; the
   model is then not read. `DfcModelMalformed` means that the model breaks a rule.
3. Allocate the session, `dfc_virtual_picc_session_alloc`, and run the card.
4. Free the session. This rolls back an unfinished transaction. If
   `credential->dirty` is clear, the card is as it was loaded and there is nothing to
   save.
5. Unload the engine, load the codec, and write the card with `dfc_der_encode`.

The codec runs every check while it decodes. `dfc_model_accept` runs
`dfc_credential_validate_model` again on the engine's side. Build both plugins and the
application with the same capacity overrides and feature switches. The layout value
covers the structures, the switches that add members to them and the capacities; it does
not tell one version of dfc-core from another, so build both plugins from one checkout.

The engine plugin can be built with `DFC_ENABLE_LOOPBACK`. It then drives an attached
card, `dfc_loopback_card_attach_desfire`; it cannot open a card from `.dfcb` octets, and
`encode` answers `DfcLoopbackUnsupported`. Use the `desfire` plugin for a loopback card
that loads and saves by itself.

Add application capacity overrides to that list before creating the app. The package does not
provide a Flipper hardware port; the consuming app supplies the `DfcPort` and
byte buffer implementations for its firmware and NFC callbacks.

To inspect the exact files without a full development checkout, stage the
package into an empty directory:

```sh
python3 scripts/stage-flipper-package.py /tmp/dfc-core-flipper
```
