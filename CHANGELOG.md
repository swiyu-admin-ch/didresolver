# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Next

### Added
- Added small tolerance for versionTime of DID logs to be at most 1 minute in the future `(#1519)`

### Fixed
- Fixed version time check to enforce time increase between log entries `(#1519)`
- Fixed DID document kid check circumvention through subdomains `(#1519)`

### Changed
- Calling resolve on Webvh / TDW specific classes fails for deactivated logs with the same message as the did wrapper `(#1519)`
- Enforce proof purpose `assertionMethod` in vc data integrity proof for did:webvh `(#1519)`
- Stricter did:key validation and Ed25519 DID:KEY parsing `(#1519)`
- Stricter SCID validation, enforcing exactly 46 characters (including prefix) `(#1519)`

### Removed

## [2.11.0] - 2026-11-27

### Added
- Support for more fields in JWKs (`x5u`, `x5c`, `x5t`, & `x5t#S256`) `(#1602)`

### Fixed
- DID:WEBVH now also takes into account unsupported fields when calculating the entry hash `(#1208)`

### Changed
- Ed25519 JWK must have "Ed25519"  as "alg" `(#1602)`

## [2.10.1] - 2026-11-06

### Fixed
- Regression regarding SCID linkage between webvh and did document `(#1516)`

## [2.10.0] - 2026-10-21

### Added
- Support for verification method type `JsonWebKey` `(#1293)`

### Fixed
- Checksum mismatch in Kotlin bindings on aarch64 `(#1324)`
- Improved performance in `DidDocNormalized` to `DidDoc` conversion to prevent potential attacks `(#1209)`
- Properly validate empty parameter list in webvh `(#1233)`

### Changed
- Disallow usage of pre-rotation in DID:TDW logs `(#1206)`
- Improved binary size of the library `(#1047)`

## [2.9.0] - 2026-07-30

### Added
- Resolver now supports Ed25519 public keys as JWK as verification methods.

### Fixed

### Changed
- id of verification method must now be of the DID log.

## [2.8.3] - 2026-07-03

### Fixed
- Update Uniffi to 31.2 to include the fix for checksum mismatch on ARM32 devices.

## [2.8.2] - 2026-06-11

### Fixed
- No longer accept forged signatures for DID:TDW

## [2.8.1] - 2026-06-08

### Fixed
- Restore support for both kid and did in the `Did` constructor.

## [2.8.0] - 2026-06-03

### Added
- Validates DID log size, which must NOT exceed 1MiB.

### Fixed
- `DidDocExtended::get_did_method_parameters` no longer stores the value of `deactivated` in `portable`.
- No longer allows of DID log parameter `nextKeyHashes` to be the hashes of current `updateKeys`, enforcing update keys to change when using key-pre-rotation.
- Error messages can no longer include unlimited characters from user input.
- DID log parameter `updateKeys` can now be set in log entries other than the genesis entry without using key-pre-rotation.
- Fixed DidResolver crash due to recursive function call.
- Add validation for the DID log parameter `portable` to always be set to `false`.

### Changed
- When resolving a deactivated did, the resolver returns an error.
> [!CAUTION]
> When resolving a did, the provided did string must equal the id of the did document exactly.
> This change in behavior was reverted in the next release.
> If this change affects you, the recommended course of action is to directly switch to the next version.
> The snippet below shows the problem with solutions only needed for this specific version.
> ```swift
> // kid with fragment which causes issues
> let kid = "did:webvh:QmWrXWFEDenvoYWFXxSQGFCa6Pi22Cdsg2r6weGhY2ChiQ:example.com#fragment"
> // Old, doesn't work anymore
> let did = try? Did(did: kid);
> // Fix #1 works for kid and did ids
> let didId = String(kid.split(separator: "#")[0])
> let did = try? Did(did: didId)
> // Fix #2 works only for kids
> let did = try? getDidFromAbsoluteKid(absoluteKid: kid)
> ```

## Older Versions

| Version | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
|---------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 2.7.0   | **FEATURE**: Added support for controller in did document and verification method. Loosened schema validation for DID logs. Field `@context` in DID document is now optional. Added function `get_did_from_absolute_kid`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 2.6.0   | **FEATURE**: Further UniFFI language bindings added                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 2.5.0   | **FEATURE**: Added UniFFI language bindings for all types required for (VC data integrity) proof [creation/verification](https://www.w3.org/TR/vc-di-eddsa/#eddsa-jcs-2022)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 2.4.0   | **FEATURE**: Large scale workspace-based refactoring (further `did_*` crates added) to enable build automation. New UniFFI-compliant method added: `DidDoc::to_json(&self) -> Result<String, DidSidekicksError>`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| 2.3.0   | **FEATURE**: Added support for [Key Pre-Rotation](https://identity.foundation/didwebvh/next/#term:key-pre-rotation) for did:webvh. New UniFFI-compliant method added: `DidDoc::get_key(&self, key_id: String) -> Result<Jwk, DidSidekicksError>`. Various linting rule violations fixed w.r.t. `[lints.clippy]` config in `Cargo.toml`. <br><br>**BUGFIX**: Stricter URL validation for KeyIDs.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| 2.2.0   | **FEATURE**: Added support for [DID Web + Verifiable History (`did:webvh:1.0`)](https://identity.foundation/didwebvh/v1.0/). <p/>Reusing _GitHub Action_ [workflows](https://github.com/swiyu-admin-ch/github-actions-workflows).<p/>Refactoring - using new deps `did_tdw`, `did_sidekicks` and `did_webvh`, instead od `didtoolbox`. <p/>Using the latest UniFFI ([0.29.4](https://mozilla.github.io/uniffi-rs/0.29/)). Added [UniFFI bindings testcase](https://docs.rs/uniffi/latest/uniffi/macro.build_foreign_language_testcases.html) for Kotlin. <p/>Added UniFFI-compliant methods: `Did::get_method` and `Did::get_scid`. <p/>`Did::resolve` method **deprecated** in favor of new and more potent `Did::resolve_all` method delivering map of `DidMethodParameter` along side `DidDoc`.<p/>`DID::get_url` method **deprecated** in favor of new `DID::get_https_url`. |
| 2.1.3   | **IMPROVEMENT**: [`jsonschema`](https://github.com/swiyu-admin-ch/didtoolbox/tree/main/src/embed/jsonschema) (e-ID-conform only) relaxed a bit for the sake of backward compatibility with some legacy (rather ancient) versions of [DID Toolbox (Java)](https://github.com/swiyu-admin-ch/didtoolbox-java)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 2.1.2   | **FEATURE**: Language bindings for further Intel x86_64 platforms made available, more specifically <ul><li>Java/Kotlin bindings for macOS on Intel x86 CPUs</li><li>Swift bindings for Apple iOS Simulator on 64-bit x86</li></ul>                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 2.1.1   | **IMPROVEMENT/FIX**: [`jsonschema`](https://github.com/swiyu-admin-ch/didtoolbox/tree/main/src/embed/jsonschema) enhanced to support DID URLs feat. port number                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| 2.1.0   | **FEATURE**: Using [`jsonschema`](https://github.com/swiyu-admin-ch/didtoolbox/tree/main/src/embed/jsonschema) to ensure DID log conformity                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 2.0.0   | **BREAKING CHANGE**: The `Did` constructor features `DidResolveError` now. Furthermore, Both `TrustDidWebId::parse_did_tdw` and `TrustDidWeb::read` constructors have been simplified thus supporting no `allow_http` flag anymore. Various **security fixes** implemented and overall **error handling** enhancements introduced.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 1.0.1   | **IMPROVEMENT/FIX (security)**: Rectify faulty proof verification for DID log updates. It fixes a faulty proof verification that allowed to use updateKeys contained in a to be added DID log line for generating valid proofs. Proper error handling (no panics) impl. across all modules                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 1.0.0   | **IMPROVEMENT/FIX** Fixed interop issue. Final attempt to ensure conformity with [Trust DID Web - did:tdw - v0.3](https://identity.foundation/trustdidweb/v0.3/)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| 0.0.6   | **IMPROVEMENT/FIX** Ensured conformity with [Trust DID Web - did:tdw - v0.3](https://identity.foundation/trustdidweb/v0.3/)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 0.0.5   | **BUGFIX** Large `*.jsonl` files handled properly                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| 0.0.4   | **BREAKING CHANGE** `TrustDidWebProcessor` discontinued. <br/>Signature of the `resolve` method now requires a DID log (as string). <br/>It may also throw new `TrustDidWebError`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| 0.0.3   | Upgrade didresolver dependency to version 0.0.2 to add missing jwk model properties                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |


