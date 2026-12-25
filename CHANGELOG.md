# Changelog

The three crates are versioned together. Public constants, serialized forms,
errors, layouts, selection results, and features are semver-significant.

## [0.2.4] - 2026-12-25

Dependency maintenance release. No public API changes, no migration
required, and no change to the proposed external-mu additions.

### Changed

- `pkcs11-module`: `libloading` 0.9.0 to 0.9.1.
- `pkcs11-types`: `serde` 1.0.229 (since yanked) to 1.0.230, `toml` 1.1.8 to
  1.2.3, `tracing` 0.1.44 to 0.1.45, and `zeroize` 1.9.1 to 1.9.2.
- Lockfile refreshed to the latest semver-compatible transitive
  dependencies. Dependency version requirements are unchanged.
- CI/release workflows: packaging and compatibility tests on Rust 1.98.0 to
  1.101.0, Kani 0.68.0 to 0.69.0, cargo-deny 0.20.2 to 0.22.3, Miri nightly
  2026-09-17 to 2026-12-25, and the pinned `dtolnay/rust-toolchain` revision
  updated. The minimum supported Rust version remains 1.88.

## [0.2.3] - 2026-11-02

Bug-fix release. `select()` now walks the exact 68-slot legacy layout for
function lists stamped with a published PKCS#11 3.x version (3.0 through
3.2). No migration required, and no change to the proposed external-mu
additions.

### Fixed

- `pkcs11-abi`: a legacy `CK_FUNCTION_LIST` stamped 3.0, 3.1 or 3.2 (for
  example SoftHSM 2.7, which reports PKCS#11 3.2) selects
  `Selection::Exact(68)` instead of `Selection::KnownPrefix(68)`. OASIS
  PKCS#11 3.0, 3.1 and 3.2 (§3.6 in each) freeze the legacy list at the
  2.40 layout ending at `C_WaitForSlotEvent`: the version "must be set to
  0x02 and 0x28" and modules "must not add new functions at the end".
  New functions arrive only in `CK_FUNCTION_LIST_3_0`/`_3_2`, obtained
  through `C_GetInterfaceList`/`C_GetInterface`. Selection for 2.x stamps
  and for 3.x stamps outside 3.0-3.2 is unchanged.

## [0.2.2] - 2026-11-02

Dependency maintenance release. No public API changes, no migration
required, and no change to the proposed external-mu additions.

### Changed

- `pkcs11-types`: `toml` 1.1.6 to 1.1.8 for mechanism registry configuration.
- `pkcs11-types`: `zeroize` 1.9.0 to 1.9.1.
- Lockfile refreshed to the latest semver-compatible transitive
  dependencies.
- CI/release workflows: `actions/upload-artifact` 7.0.1 to 7.0.2,
  `rust-lang/crates-io-auth-action` 1.0.5 to 1.0.6, and the pinned
  `dtolnay/rust-toolchain` revision updated.

## [0.2.1] - 2026-09-27

Dependency maintenance release. No public API changes, no migration
required, and no change to the proposed external-mu additions.

### Changed

- `pkcs11-module`: `libloading` 0.8 to 0.9 for provider acquisition.
- `pkcs11-types`: `toml` 0.8 to 1.1 for mechanism registry configuration.
- `pkcs11-types`: `zeroize` 1.8.2 to 1.9.0.

## [0.2.0] - 2026-09-26

First crates.io release candidate.

### Crates

- `pkcs11-abi`: function-table catalogs, little-endian Linux LP64/ILP32 layouts,
  version/provenance selection, checked readers, and optional native tables.
- `pkcs11-module`: raw pre-initialization provider acquisition and ABI reexports.
  Acquisition does not call `C_Initialize`.
- `pkcs11-types`: owned identifiers, metadata, parameter models, mechanism
  configuration, width conversion, and caller input/output shapes.

### Changes for existing Git users

- `translate_ulong_len` now returns `Result<u64, WidthError>`. Handle
  `UnsupportedWidth` and `Overflow`; arithmetic no longer divides by zero,
  panics on overflow, or wraps. Native unavailable lengths must first be
  canonicalized; `~0UL` remains all ones at the destination width.
- `CkAttributeType::UNIQUE_ID` is `0x04`, replacing the incorrect `0x2e`.
  `LOCAL.is_bool()` now returns true.
- Correct 22 key-type values: `SHA512_224`/`SHA512_256` denote the HMAC
  identifiers `0x43`/`0x44`; `SEED` through `HKDF` use their standard values
  `0x2f` through `0x42`. Public Rust names are retained. Persisted identifiers
  from the initial Git revision may need migration; numeric values cannot
  identify whether a caller used an erroneous constant or the real standard
  mechanism/key type occupying that value.
- GOST derivation uses mechanism `0x1204`, not signing mechanism `0x1201`.
  RC5 ECB/MAC use `rc5`, CBC/CBC_PAD use `rc5_cbc`, and MAC_GENERAL uses
  `rc5_mac_general`. SSL3 MD5/SHA1 MAC use `mac_general`.
- Remove false parameterless registrations for SSL3/TLS premaster generation
  (`0x0370`, `0x0374`) and DSA generators (`0x2003`–`0x2005`), whose required
  parameter structures are not modeled. Filtered discovery excludes them
  unless caller configuration supplies a shape. Transparent discovery and
  `check_operation`'s representability policy are unchanged.

### Additions

- Corrected native `CK_X9_42_MQV_DERIVE_PARAMS` with `pOtherInfo`,
  `pPublicData`, and `pPublicData2`, available through ABI/module `params` and
  root exports under the existing `native` feature. Its layout matches the
  older native binding; it is a distinct Rust type with corrected names.
- Native `CK_MU_GEN_PARAMS`, pointer aliases, and
  `CKM_ML_DSA_EXTERNAL_MU_GEN` (`0x403b`) / `CKM_ML_DSA_EXTERNAL_MU` (`0x403c`).
  The existing owned `MuGenParams` now has matching named mechanism constants
  and default registry metadata. These are **proposed PKCS#11 3.3** additions.
- Per-crate documentation and licenses, explicit package file lists, LP64/ILP32
  tests, Miri, Kani proofs, dependency checks, package verification, staging
  publishing tests and a release workflow with environment approval.

## [0.1.0]

Initial version.
