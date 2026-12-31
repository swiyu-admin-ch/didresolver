![Public Beta banner](https://github.com/swiyu-admin-ch/swiyu-admin-ch.github.io/blob/main/assets/images/github-banner.jpg)

# DID resolver

[![Build and Test](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/build-and-test.yml)
[![CodeQL Analysis](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/codeql-analyze.yml/badge.svg)](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/codeql-analyze.yml)
[![OSV-Scanner](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/osv-scanner.yml/badge.svg)](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/osv-scanner.yml)
[![Clippy Analysis](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/clippy.yml/badge.svg)](https://github.com/swiyu-admin-ch/didresolver/actions/workflows/clippy.yml)

> Latest version of the DID methods might not be supported yet

An official Swiss Government project made by the [Federal Office of Information Technology, Systems and Telecommunication FOITT](https://www.bit.admin.ch/)
as part of the electronic identity (e-ID) project.

This project contains a DID resolver which allows to resolve the following DID methods:
- [DID Web + Verifiable History (`did:webvh`) - v1.0](https://identity.foundation/didwebvh/v1.0/) (default)
- [Trust DID Web (`did:tdw`) - v0.3](https://identity.foundation/didwebvh/v0.3/) (deprecated)

## Table of contents

- [Overview](#overview)
- [Using the library](#using-the-library)
- [Example](#example)
- [Crate's hierarchical structure](#crates-hierarchical-structure)
- [Internal dependencies](#internal-dependencies)
- [Benchmarks](#benchmarks)
- [Missing Features and Known Issues](#missing-features-and-known-issues)
- [Contributions and feedback](#contributions-and-feedback)
- [License](#license)

## Overview

This repository is part of the [swiyu ecosystem](https://swiyu.admin.ch/de/oekosystem) developed for the future official Swiss E-ID.
The goal of this repository is to engage with the community and collaborate on developing the Swiss ecosystem for E-ID and other credentials.
We warmly encourage you to engage with us by creating an issue in the repository.

For more information about the project please refer to [the technical documentation](https://swiyu-admin-ch.github.io/). There you find an overview of all components, specifications, and standards of the swiyu Trust Infrastructure. You can find further community-related content in the [Open Source Community](https://github.com/swiyu-admin-ch/community) repository.

## Using the library

The library can be used either directly in rust as is or through the different built bindings which are published in different submodules

### Rust

The library can be used directly in rust by adding the following dependency to your `Cargo.toml`:
```toml
[dependencies]
# Alternatively, feel free to so use tag=<ANY_EXISTING_VERSION> instead of branch="main"
didresolver = { git="https://github.com/swiyu-admin-ch/didresolver.git", branch="main" }
# For retrieving the did log from the registry
ureq = "3.0.12"

# Optional: For manipulating the json content in the example
serde_json = "1.0.215"
```

### Additional language bindings

> General information how the bindings are generated can be found in the [UniFFI user guide](https://mozilla.github.io/uniffi-rs/latest/)

The library is also available in other languages. Please consult the documentation of the subsequent repositories for more information:
- [Kotlin / Java](https://github.com/swiyu-admin-ch/didresolver-kotlin)
- [Kotlin for android](https://github.com/swiyu-admin-ch/didresolver-kotlin-android)
- [Swift](https://github.com/swiyu-admin-ch/didresolver-swift)

## Example

In the example the following steps are shown:
1. Convert supplied DID string into the standard did representation, if possible
2. Fetch a raw DID log, using the url embedded in the did object created previously, if available 
3. Try resolving the raw DOD log into a DID doc
4. Explore different parts of the received DID doc
```rust
use didresolver::did::Did;

fn main() {
    let did = Did::new(String::from("did:webvh:QmXi8p2LNXA6kbc2brwdpXwGETHCrPoFk15yPbLaAu27Pj:gist.githubusercontent.com:vst-bit:20c3f59d8179e324a6e29aef45240db4:raw:7870280f80dfcfb7459ee1488df4ab33f2bcf709"))
        .expect("invalid DID supplied");

    let url = did.get_https_url();

    let did_log = ureq::get(&url)
        .call()
        .expect("Failed to call did url")
        .into_body()
        .read_to_string()
        .expect("Failed to read DID to string");

    let did_doc_extended = match did.resolve_all(did_log) {
        Ok(v) => v,
        Err(reason) => panic!("Error occurred during resolution: {}", reason),
    };

    did_doc_extended.get_did_doc().get_verification_method().iter().for_each(|method| {
        println!(
            "id: {}, publicKey: {:?}, publicKeyJwk: {:?}",
            method.id, method.public_key_multibase, method.public_key_jwk
        )
    });
}
```

## Crate's hierarchical structure

Such structure may be easily obtained by simply running `cargo-modules structure --lib --package did`:

```text
crate didresolver
└── mod did: pub
    ├── struct Did: pub
    │   ├── fn as_string: pub
    │   ├── fn get_https_url: pub
    │   ├── fn get_method: pub
    │   ├── fn get_parts: pub
    │   ├── fn get_scid: pub
    │   ├── fn get_url: pub
    │   ├── fn new: pub
    │   ├── fn new_with_allowed_registries: pub
    │   ├── fn resolve: pub
    │   └── fn resolve_all: pub
    ├── enum DidMethod: pub
    │   ├── fn get_https_url: pub
    │   ├── fn get_scid: pub
    │   └── fn new_did_resolver_impl: pub(self)
    ├── enum DidResolveError: pub
    │   └── const fn kind: pub
    ├── enum DidResolveErrorKind: pub
    ├── struct FRAGMENT_REGEX: pub(self)
    │   └── fn initialize: pub(self)
    └── fn get_did_from_absolute_kid: pub
```

## Internal dependencies

![Dependencies](/images/dependencies.png)

The graph is also available in other layouts: [circo](/images/dependencies-circo.png), [dot](/images/dependencies-dot.png), [fdp](/images/dependencies-fdp.png), [neato](/images/dependencies-neato.png), [sfdp](/images/dependencies-sfdp.png), [twopi](/images/dependencies-twopi.png)  

## Benchmarks

All the relevant reports are available [here](criterion/README.md).

## Missing Features and Known Issues

The swiyu Sandbox Trust Infrastructure was deliberately released at an early stage to enable future ecosystem participants. The [feature roadmap](https://github.com/orgs/swiyu-admin-ch/projects/1/views/7) shows the current discrepancies between Sandbox and the targeted productive Trust Infrastructure. There may still be minor bugs or security vulnerabilities in the test system. These are marked as [‘KnownIssues’](../../issues) in each repository.

## Contributions and feedback

We welcome any feedback on the code regarding both the implementation and security aspects. Please follow the guidelines for contributing found in [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

This project is licensed under the terms of the MIT license. See the [LICENSE](LICENSE.md) file for details.
