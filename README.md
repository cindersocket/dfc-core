# dfc-core Flipper package

This source-only package contains the core files needed by an external Flipper
application. It omits tests, vectors, bindings, examples, and development tools.

The `flipper` branch and `flipper-vX.Y.Z` tags are generated from a release
commit. Pin a package tag as a submodule so the checkout contains only these
files:

```sh
git submodule add https://github.com/cindersocket/dfc-core.git lib/dfc-core
git -C lib/dfc-core checkout --detach flipper-v2.2.0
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
DFC_CDEFINES, DFC_CORE_LIBRARY = getattr(dfc, "dfc_core")(app_root)
```

Use `dfc_core_text_codec(app_root)` for a text plugin and pass the same
`DFC_CDEFINES` list to both the application and plugin. Add application
capacity overrides to that list before creating the app. The package does not
provide a Flipper hardware port; the consuming app supplies the `DfcPort` and
byte buffer implementations for its firmware and NFC callbacks.

To inspect the exact files without a full development checkout, stage the
package into an empty directory:

```sh
python3 scripts/stage-flipper-package.py /tmp/dfc-core-flipper
```
