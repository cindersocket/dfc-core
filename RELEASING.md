# Release procedure

dfc-core releases are cut from a clean `master` checkout. Source archives and
every supported binding package are built from the same validated commit. The
complete contract is in `release-artifacts.json`.

## Version 2.2 artifact contract

The GitHub release contains the complete verified artifact bundle, including:

- `dfc-core-$version.tar.gz`
- `dfc-core-$version.zip`
- `SHA256SUMS`
- native archives for every supported desktop target;
- Python wheels and a source distribution;
- Rust crate archives;
- Java, JNI classifier, and Android artifacts; and
- the NuGet package and symbols.

The repository version governs every build. CI produces the following
artifacts from both source archives and exercises their consumer entry points:

- native libraries through CMake on the platforms in the `native` CI matrix;
- the four-ABI Android AAR and sample APK through the checked-in Gradle wrapper;
- the NuGet package through `dotnet pack`;
- the Python wheel through `uv build`;
- Java/JNI classes and the native JNI library through CMake and JDK 17; and
- both Rust crates, the hosted workspace, and the Rust example through Cargo.

## 1. Prepare the release commit

1. Confirm that every intended change is on `master`, the worktree is clean,
   and the version agrees across all package metadata.
2. Replace `(Unreleased)` in the first `CHANGELOG.md` heading with the release
   date in strict `YYYY-MM-DD` form. Review the notes as a user-facing summary
   of every change since the preceding release.
3. Run the complete local release contract. This command fetches and verifies
   the pinned native dependency, then runs formatting, metadata, native,
   sanitizer, footprint, binding, example, Android, and documentation gates:

   ```sh
   ./scripts/release-preflight.sh
   ```

   Set `ANDROID_HOME` to the installed Android SDK before running the check.
   Install the NDK version listed in `bindings/android/gradle.properties`.

4. Push the signed release commit. The full GitHub Actions matrix for that
   exact commit is the authoritative Java JNI, cross-platform native,
   package-construction, Rust 1.85, embedded `no_std`, example, and fuzz
   validation. Require every matrix entry to pass.

Required CI jobs (exact IDs):

- `vector-provenance`
- `format-docs`
- `source-archives`
- `source-archive-smoke`
- `fuzz`
- `native-coverage`
- `cmake-configuration`
- `embedded-footprint`
- `feature-gates`
- `tiny-sbox-modes`
- `unit`
- `native`
- `dotnet-macos-arm64`
- `native-32-bit`
- `mismatch-native`
- `dotnet`
- `java`
- `android`
- `python`
- `rust`
- `rust-msrv`
- `pack`

## 2. Sign and verify the tag

Set the release version explicitly, and ensure the target is the validated
release commit:

```sh
version=$(python3 -c 'import json; print(json.load(open("release-artifacts.json"))["version"])')
python3 scripts/release-notes.py "$version" > release-notes.md
git tag -s -a "v$version" -m "dfc-core $version"
git tag -v "v$version"
git push origin "v$version"
```

Verify that the pushed tag resolves to the same commit before publishing any
release assets.

## 3. Build and publish packages

Run the release workflow against the signed tag with `publish` disabled first.
It builds the source archives once, exercises every source entry point, builds
and installs every package, checks the complete artifact inventory, creates
checksums and provenance, and uploads one immutable validation bundle. Do not
build a second local copy of the release archives.

After that run passes, approve the protected release environments and rerun the
same tag with `publish` enabled. Registry jobs publish the already verified
artifacts. PyPI, NuGet, and crates.io use trusted publishing. Maven Central
credentials are scoped to its own environment. The workflow publishes the
verified Rust crate archives in dependency order and uploads one signed Maven
Central bundle.

Start both passes explicitly against the signed tag:

```sh
gh workflow run release.yml --ref "v$version" -f publish=false
gh run watch --exit-status
gh workflow run release.yml --ref "v$version" -f publish=true
gh run watch --exit-status
gh release view "v$version"
```

For the first release of the two new crates.io packages only, place a
crate-scoped token in the protected `crates-io` environment as
`CARGO_BOOTSTRAP_TOKEN` and add `-f bootstrap_crates=true` to the publishing
run. crates.io requires this initial publication before its trusted publisher
can be registered. Remove the token and register `release.yml` for both crates
immediately afterward. All later releases leave `bootstrap_crates=false` and
use the short-lived identity token.

Download and verify the published bundle before announcing the release:

```sh
mkdir -p "dist/verify-v$version"
gh release download "v$version" --dir "dist/verify-v$version"
python3 scripts/checksums.py check "dist/verify-v$version/SHA256SUMS"
```
