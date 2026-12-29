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

Each plugin is complete on its own, so exchange `.dfcb` octets with it and never a
model. `dfc_file_probe` tells from the first octets of a file which plugin it needs.
A Flipper answers the wake-up and anticollision in hardware. Call
`dfc_mifare_select` to bring a MIFARE card to the same point and to learn the UID,
ATQA and SAK to set. Its radio does not report the parity of received frames, so set
`parity_unknown` in each request.

Add application capacity overrides to that list before creating the app. The package does not
provide a Flipper hardware port; the consuming app supplies the `DfcPort` and
byte buffer implementations for its firmware and NFC callbacks.

To inspect the exact files without a full development checkout, stage the
package into an empty directory:

```sh
python3 scripts/stage-flipper-package.py /tmp/dfc-core-flipper
```
