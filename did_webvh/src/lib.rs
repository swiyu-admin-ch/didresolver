// SPDX-License-Identifier: MIT

//! This project implements the following things:
//!
//! - General util structs reused by other libraries of swiyu-admin-ch
//! - DID Web + Verifiable History (did:webvh) as [specified](https://identity.foundation/didwebvh/v1.0/)

extern crate core;

pub mod did_webvh;

pub mod did_webvh_jsonschema;
pub mod errors;

#[macro_use]
extern crate lazy_static;

// CAUTION All structs required by UniFFI bindings generator (declared in UDL) MUST also be "used" here
#[allow(unused_imports, reason = "required by the UniFFI compiler!")]
#[expect(clippy::allow_attributes, reason = "..")]
use did_sidekicks::did_doc::*;
#[allow(unused_imports, reason = "required by the UniFFI compiler!")]
#[expect(clippy::allow_attributes, reason = "..")]
use did_sidekicks::errors::DidResolverError;
#[allow(unused_imports, reason = "required by the UniFFI compiler!")]
#[expect(clippy::allow_attributes, reason = "..")]
use did_webvh::*;
#[allow(unused_imports, reason = "required by the UniFFI compiler!")]
#[expect(clippy::allow_attributes, reason = "..")]
use did_webvh_jsonschema::*;
use did_webvh_method_parameters::*;
#[allow(unused_imports, reason = "required by the UniFFI compiler!")]
#[expect(clippy::allow_attributes, reason = "..")]
use errors::*;
#[allow(unused_imports, reason = "required by the UniFFI compiler!")]
#[expect(clippy::allow_attributes, reason = "..")]
use method_parameters as did_webvh_method_parameters; // rename for backwards compatibility

uniffi::include_scaffolding!("did_webvh");

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "unwrap calls are panic-safe as long as test case setup is correct"
)]
#[expect(
    clippy::panic,
    reason = "no panic expected as long as test case setup is correct"
)]
mod test {
    use super::did_webvh::*;
    use crate::errors::*;
    use core::panic;
    use did_sidekicks::did_doc::*;
    use did_sidekicks::errors::{DidResolverError, DidResolverErrorKind};
    use rand::Rng as _;
    use rand::distributions::Alphanumeric;
    use rstest::{fixture, rstest};
    use serde_json::Value as JsonValue;
    use std::fs;
    use std::path::Path;

    #[fixture]
    fn unique_base_url() -> String {
        let random_thing: String = rand::thread_rng()
            .sample_iter(Alphanumeric)
            .take(7)
            .map(char::from)
            .collect();
        format!("https://localhost:8000/{random_thing}")
    }

    // The first 5 cases come from https://identity.foundation/didwebvh/v1.0/#example-3
    #[rstest]
    #[case( // domain/did:web-compatible
        "did:webvh:{SCID}:example.com",
        "https://example.com/.well-known/did.jsonl"
    )]
    #[case( // subdomain
        "did:webvh:{SCID}:issuer.example.com",
        "https://issuer.example.com/.well-known/did.jsonl"
    )]
    #[case( // path
        "did:webvh:{SCID}:example.com:dids:issuer",
        "https://example.com/dids/issuer/did.jsonl"
    )]
    #[case( // path with port
        "did:webvh:{SCID}:example.com%3A3000:dids:issuer",
        "https://example.com:3000/dids/issuer/did.jsonl"
    )]
    #[case( // internationalized domain
        "did:webvh:{SCID}:jp納豆.例.jp:用户",
        "https://xn--jp-cd2fp15c.xn--fsq.jp/%E7%94%A8%E6%88%B7/did.jsonl"
    )]
    #[case( // path with null
        "did:webvh:{SCID}:example.com:\0:test",
        "https://example.com/%00/test/did.jsonl"
    )]
    #[case( // path with accents
        "did:webvh:{SCID}:example.com:ar̷̠̗̠͙̜̘͚̼͖̗̯̥̥͙̜͊̈́͆́̽̆̔̏̓͌͑t",
        "https://example.com/ar%CC%B7%CC%A0%CC%97%CC%A0%CD%99%CC%9C%CC%98%CD%9A%CC%BC%CD%96%CC%97%CC%AF%CC%A5%CC%A5%CD%99%CC%9C%CD%8A%CC%88%CC%81%CD%86%CC%81%CC%BD%CC%86%CC%94%CC%8F%CC%93%CD%8C%CD%91t/did.jsonl"
    )]
    #[case( // domain accents
        "did:webvh:{SCID}:ar̷̠̗̠͙̜̘͚̼͖̗̯̥̥͙̜͊̈́͆́̽̆̔̏̓͌͑t.com",
        "https://xn--art-ldca4al3dubi2aam9cc3db7ga2r5fte5a8stdvcxh5erdiy.com/.well-known/did.jsonl"
    )]
    #[case( // domain with emoji
        "did:webvh:{SCID}:I❤You.com",
        "https://xn--iyou-lw4b.com/.well-known/did.jsonl"
    )]
    #[case( // ip v4 address
        "did:webvh:{SCID}:0.0.0.0",
        "https://0.0.0.0/.well-known/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:example%2Ecom",
        "https://example.com/.well-known/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:ampl.com%3A",
        "https://ampl.com/.well-known/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:localhost%3A8000:123:456",
        "https://localhost:8000/123/456/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:localhost%3A8000",
        "https://localhost:8000/.well-known/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:localhost",
        "https://localhost/.well-known/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:admin.ch%3A8000:123:456",
        "https://admin.ch:8000/123/456/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:admin.ch%3A8000",
        "https://admin.ch:8000/.well-known/did.jsonl"
    )]
    #[case("did:webvh:QMySCID:admin.ch", "https://admin.ch/.well-known/did.jsonl")]
    #[case(
        "did:webvh:QMySCID:sub.admin.ch",
        "https://sub.admin.ch/.well-known/did.jsonl"
    )]
    #[case(
        "did:webvh:QMySCID:sub.admin.ch:mypath:mytrala",
        "https://sub.admin.ch/mypath/mytrala/did.jsonl"
    )]
    #[case("did:webvh:QMySCID:localhost:%2A", "https://localhost/%2A/did.jsonl")]
    #[case(
        "did:webvh:QMySCID:localhost:.hidden",
        "https://localhost/.hidden/did.jsonl"
    )]
    fn test_webvh_to_url_conversion(#[case] webvh: String, #[case] url: String) {
        let webvh_id = WebVerifiableHistoryId::parse_did_webvh(webvh).unwrap();
        let resolved_url = webvh_id.get_url();
        assert_eq!(resolved_url, url)
    }

    #[rstest]
    #[case("did:webvh:QMySCID::test")]
    #[case("did:webvh:QMySCID:.")]
    #[case("did:webvh:QMySCID:\0:test")]
    #[case("did:webvh:QMySCID:example\0:test")]
    #[case("did:webvh:QMySCID:example.")]
    #[case("did:webvh:QMySCID:my\0invalid.url:test")]
    #[case("did:webvh:QMySCID:0.0.0.256:test")]
    #[case("did:webvh:QMySCID:ampl.com%3B")]
    #[case("did:webvh:QMySCID:ampl.com%2Ftest")]
    #[case("did:webvh:{SCID}:[0:0::1]")] // ip v6 address
    fn test_webvh_to_url_conversion_invalid(#[case] webvh: String) {
        let res = WebVerifiableHistoryId::parse_did_webvh(webvh);
        assert!(
            res.is_err(),
            "URL '{}' should be invalid",
            res.unwrap().get_url()
        );
    }

    #[rstest]
    #[case("did:xyz:QMySCID:localhost%3A8000:123:456")]
    #[case("did:tdw:QMySCID:localhost%3A8000:123:456")]
    #[case("url:webvh:QMySCID:localhost%3A8000:123:456")]
    fn test_webvh_to_url_conversion_error_kind_method_not_supported(#[case] webvh: String) {
        match WebVerifiableHistoryId::parse_did_webvh(webvh) {
            Err(e) => assert_eq!(
                e.kind(),
                WebVerifiableHistoryIdResolutionErrorKind::MethodNotSupported
            ),
            _ => panic!(
                "Expected error kind: {:?}",
                WebVerifiableHistoryIdResolutionErrorKind::MethodNotSupported
            ),
        }
    }

    #[rstest]
    #[case("did:webvh")] // method only
    #[case("did:webvh::")] // method only
    #[case("did:webvh:::")] // method only
    #[case("did:webvh::::")] // method only
    #[case("did:webvh:SCID")] // no fully qualified domain
    #[case("did:webvh:SCID:::")] // no fully qualified domain
    #[case("did:webvh:SCID::123:")] // no fully qualified domain
    #[case("did:webvh::localhost%3A8000:123:456")] // empty/missing SCID
    fn test_webvh_to_url_conversion_error_kind_invalid_method_specific_id(#[case] webvh: String) {
        match WebVerifiableHistoryId::parse_did_webvh(webvh) {
            Err(e) => assert_eq!(
                e.kind(),
                WebVerifiableHistoryIdResolutionErrorKind::InvalidMethodSpecificId
            ),
            _ => panic!(
                "Expected error kind: {:?}",
                WebVerifiableHistoryIdResolutionErrorKind::InvalidMethodSpecificId
            ),
        }
    }

    /// A rather trivial assertion helper around WebVerfiableHistoryError.
    pub fn assert_trust_did_web_error<T>(
        res: Result<T, DidResolverError>,
        expected_kind: DidResolverErrorKind,
        error_contains: &str,
    ) {
        assert!(res.is_err());
        let err = res.err();
        assert!(err.is_some());
        let err = err.unwrap();
        assert_eq!(err.kind(), expected_kind, "{}", err.to_string());

        let err_to_string = err.to_string();
        assert!(
            err_to_string.contains(error_contains),
            "expected '{}' is not mentioned in '{}'",
            error_contains,
            err_to_string
        );
    }

    #[rstest]
    #[case(
        "test_data/manually_created/single_update_key.jsonl",
        "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com"
    )]
    #[case(
        "test_data/manually_created/2_log_entries.jsonl",
        "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com"
    )]
    #[case(
        "test_data/manually_created/key_prerotation.jsonl",
        "did:webvh:QmYDETZ8E1Sj3FiXubkw2D3XRa7Fxz26ykE8JFDZFUHzNU:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/key_prerotation.jsonl",
        "did:webvh:QmT7NSSW37EWkXnhiYCzdUSZJ27af6RuJtgkYsX5nhtmjt:example.com"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/single_update_key.jsonl",
        "did:webvh:QmQqco6RKGLje7JdQpwsPsM5qyuVou9NmiHTs5S3dqu78a:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/multiple_update_keys.jsonl",
        "did:webvh:Qmdcnp8gJuuFhkh6JpyVCiywenKMzfUhwEhQ7GyhE428ud:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-1.6.0.jsonl",
        "did:webvh:QmbaKJvtKkTcCauESXS4gUAAASzzXtqrdeNvoQnWwjok8s:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-1.7.0.jsonl",
        "did:webvh:Qmcgqn6eefobPML8QKjs4wh12MiS1SR59qGsK9i5rctcQb:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-1.8.0.jsonl",
        "did:webvh:QmPRik9GioF9zrVTF82UCqgcukXCXMo1o9nnPoGZ1TfCNC:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:86cf5e74-f378-4685-8ace-52b5ec121bed"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-1.9.0.jsonl",
        "did:webvh:QmUwKKQdRTYkqiBHT9iHszqfbEbFiEV8Bn8TQ6AeW74SXR:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-1.9.1.jsonl",
        "did:webvh:QmfFqZxgYVhDJERRVbJ56w7NC1g6ZLvVwnd7nJHMU4oBcs:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-2.0.0.jsonl",
        "did:webvh:QmVS5e48wgp9pw3j1fjgn2KAY5zDMvUVPrRyn4cvAYChTR:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-2.1.0.jsonl",
        "did:webvh:QmYne15WFcv77YcDWYjkQQekkWQ26nL2nyq16VMuqVe49a:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-2.2.1.jsonl",
        "did:webvh:QmdtFB4cP6Mxr1ezVUku2sYp8vxgHd3vEisNMLqdN65y9B:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/legacy/did-2.3.0.jsonl",
        "did:webvh:QmZNvzYdkYxFQXgfGxa9zQJzmTrTHT8iPWB7wp1nxoWTkB:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/v400_did.jsonl",
        "did:webvh:QmeA7hNfbEJDi9htMh6c5nzNGH22TpLKa8c74UjCzBkXjk:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:a372d4a2-b073-4b12-aeaa-a3b02f2de9a6"
    )]
    #[case(
        "test_data/manually_created/log_with_profile_version.jsonl",
        "did:webvh:QmQUfyXM2U979BVTitj8ysi88i3Ay6PrJjCEkwdAmfAJeY:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/generated_by_didtoolbox_java/did.jsonl",
        "did:webvh:Qmb8aoucR7eBFKyZHJgKivUTQhYmzSoi8mM1eDZoQYzefo:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/manually_created/change_update_key_without_keyprerotation.jsonl",
        "did:webvh:QmQG4LEzoF7HWJCVcQgiCGQF8F6UgDUzjCp6iEoZAQTWc5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/manually_created/eddsa25519_alg_ed25519.jsonl",
        "did:webvh:QmTkJ3r2i5aRTrmQierZmBZECxWe3N8y9zRfQeLyMXy2ew:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case( // Related with below case to test file size validation, this log is between 1MB and 1MiB
        "test_data/generated_by_didtoolbox_java/v475_did.jsonl",
        "did:webvh:QmT3TR3M4yj9UQ4QtkNPtNthTrJTDxFcufD5bCq1T6zUah:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    fn test_read_did_webvh(#[case] did_log_raw_filepath: String, #[case] did_url: String) {
        let did_log_raw = fs::read_to_string(Path::new(&did_log_raw_filepath)).unwrap();

        // Read the newly did doc
        let webvh_v1 = WebVerifiableHistory::resolve(did_url.clone(), did_log_raw).unwrap();
        let did_doc_v1: JsonValue = serde_json::from_str(&webvh_v1.get_did_doc()).unwrap();
        let did_doc_obj_v1 = DidDoc::from_json(&webvh_v1.get_did_doc()).unwrap();

        assert!(!did_doc_v1["@context"].to_string().is_empty());
        match did_doc_v1["id"] {
            JsonValue::String(ref doc_v1) => {
                assert!(doc_v1.eq(did_url.as_str()))
            }
            _ => panic!("Invalid did doc"),
        }
        assert!(!did_doc_v1["verificationMethod"].to_string().is_empty());
        assert!(!did_doc_v1["authentication"].to_string().is_empty());
        assert!(!did_doc_v1["controller"].to_string().is_empty());

        assert_eq!(did_doc_obj_v1.id, webvh_v1.get_did());
        assert!(!did_doc_obj_v1.verification_method.is_empty());
        assert!(!did_doc_obj_v1.authentication.is_empty());
        assert!(did_doc_obj_v1.controller.is_none());
    }

    #[rstest]
    #[case(
        include_str!("../test_data/manually_created/unhappy_path/change_update_key_keep_using_old.jsonl"),
        "did:webvh:QmQG4LEzoF7HWJCVcQgiCGQF8F6UgDUzjCp6iEoZAQTWc5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "Proof signed with unauthorized key",
    )]
    #[case( // Related to above case to test file size validation, this log exceeds the limit
        include_str!("../test_data/generated_by_didtoolbox_java/v500_did.jsonl"),
        "did:webvh:QmT3TR3M4yj9UQ4QtkNPtNthTrJTDxFcufD5bCq1T6zUah:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "DID log must not be bigger than"
    )]
    #[case(
       include_str!("../test_data/generated_by_didtoolbox_java/unhappy_path/scid_mismatch.jsonl"),
      "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01",
      "supplied inside the document id does not match the webvh SCID",

    )]
    #[case( // key pre-rotation is active: entry 2 rotates to the announced next key (valid signature) but sets no new nextKeyHashes
        include_str!("../test_data/manually_created/unhappy_path/missing_next_key_hashes_during_prerotation.jsonl"),
        "did:webvh:QmT43hYjMsj9jXXd9iKePusJBvQjopN21fCHsfpiyWqChC:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "Illegal next key hash detected",
    )]
    #[case(
        include_str!("../test_data/manually_created/eddsa25519_alg_eddsa.jsonl"),
        "did:webvh:Qmey4wiY6dqiJSzJruRaEdA1ZjaL6WkP6aqSWkYTCiZvvP:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "the supplied JSON instance is not a valid DID log",
    )]
    #[case( // Update time must be larger than previous entry
        include_str!("../test_data/manually_created/same_update_time.jsonl"),
        "did:webvh:QmaNSqLbWeLSVnWhgwahRp9UYN5zuPUaCWBYsyiKCuCKiQ:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:a372d4a2-b073-4b12-aeaa-a3b02f2de9a6",
        "`versionTime` must be greater than the `versionTime` of the previous entry.",
    )]
    #[case( // Has invalid verification method in proof
        include_str!("../test_data/generated_by_didtoolbox_java/unhappy_path/invalid_verification_method_for_proof.jsonl"),
        "did:webvh:Qmey4wiY6dqiJSzJruRaEdA1ZjaL6WkP6aqSWkYTCiZvvP:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        r#""authentication" is not one of "assertionMethod""#,
    )]
    fn test_read_invalid_did_webvh(
        #[case] did_log: &str,
        #[case] did_url: &str,
        #[case] error_message: String,
    ) {
        // Read the did doc
        let Err(error) = WebVerifiableHistory::resolve(did_url.into(), did_log.into()) else {
            panic!(
                "Expected resolving of did {} to fail, but it worked.",
                did_url
            );
        };
        let message = format!("{error}");
        if !message.contains(&error_message) {
            panic!("Expected message to contain: {error_message}\n but got instead: {message}")
        }
    }

    #[rstest]
    // deactivated with invalid parameter
    #[case( r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmNj3yor85T17dnGSb8Z8t2ZkqUYd8RWymfqCEks4a5s5N","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"invalidProperty":"some value","updateKeys":[]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z2wjBty2wmQxvpANyycEdrioA3hDYFrtsWeYsuVGAx8ZKXEB6arZrsrYqZ9eQ5bbG9YQSMCe7LPBE9Q9SsDQhUu8B"}]}
        "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "the supplied JSON instance is not a valid DID log",
    )]
    // deactivated with invalid signature
    #[case( r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmcoRm3d3xHiBmrogZSkin3VjoonnBU5Mqvsrty8ppmGxr","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"updateKeys":[]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z3InvalidProofValueInvalidProofValueInvalidProofValueInvalidProofValueInvalidProofValueIn"}]}
        "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "Failed to verify proof due to",
    )]
    // deactivated with invalid document
    #[case( r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmdCrCNFWooFHtkFAZfdeNgALkZuuLAo8kbdBJqKs4irpF","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"updateKeys":[]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:somethingelse","profile_version":"swiss-profile-anchor:1.0.0","assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:somethingelse#key"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:somethingelse#key","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:somethingelse","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"key","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z5sXa7eYQGQU1pF2SVj2ebg6SC9qjyi3qwsLTq97D5do65z736exJ4zp6TFSrCJKhKvhxv9e8VP3FQg1diqRym3Db"}]}
        "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "'id' of DID document may only change when",
    )]
    // deactivated signature for invalid data
    #[case( r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmcoRm3d3xHiBmrogZSkin3VjoonnBU5Mqvsrty8ppmGxr","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"updateKeys":[]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z4G3KpWVjKTAdW2t5WKsb3gPY6Y2fURpANcHMDqJnX41t2XU1amMbstgC9dhSnFuuLFb32fdxg6crBTqBpe2WWa4"}]}
        "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        "Failed to verify proof due to",
    )]
    fn test_read_invalid_deactivated_did_webvh(
        #[case] did_log: &str,
        #[case] did_url: &str,
        #[case] error_message: String,
    ) {
        // Read the newly did doc
        let Err(error) = WebVerifiableHistory::resolve(did_url.into(), did_log.into()) else {
            panic!(
                "Expected resolving of did {} to fail, but it worked.",
                did_url
            );
        };
        let message = format!("{error}");
        if !message.contains(&error_message) {
            panic!("Expected message to contain: {error_message}\n but got instead: {message}")
        }
    }

    #[rstest]
    // deactivated
    #[case( r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmcoRm3d3xHiBmrogZSkin3VjoonnBU5Mqvsrty8ppmGxr","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"updateKeys":[]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z3VoDdQLEdmQh9VRnM7nR7ceXmnVddP9FwFKpdiBfQk5k76hC4nmmmy6mmyNrJKBECyZpPGWN46wfKcMYcaPp3b7h"}]}
       "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
    )]
    // deactivated with verification method
    #[case(r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmYD6g7nnSGMDk4p483PjgRZz4fmsZcK5grJi6vw6cBGQr","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"updateKeys":[]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#key"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#key","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"key","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z45j94Len6oyDxmspPUDiuqAtBkB1mTCUoRDax6aEhK5m6XqvvGN6UEbUrs5StFBuomkd9wqR9gQxG2YNNMmdC8zm"}]}
        "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085")]
    // deactivated with nextKeyHashes set, should fails
    #[case( r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmUWH8QYYxuV5XJG2bDADbZQoJJoBxihSdaTPKuHdbMtPk","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"nextKeyHashes":["QmY22u8yVoNgWqwcTPsGhKPkwfFvJC2kYBJoywHFDScfto"],"updateKeys":[]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z3NFk8ajn6er8qUWXtUXYupgSFHV7rayBXw22qLryoTqH21PuaSVHFZNHMzyE3dhEMqyARViz23T12ZJ4gLkHFiJT"}]}
        "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
    )]
    // deactivated with update keys
    #[case( r#"
{"versionId":"1-QmSck9HJS4CJfnPZQW496L12E48Js81cYfk9EVDoyKZLEY","versionTime":"2012-12-12T12:12:12Z","parameters":{"method":"did:webvh:1.0","scid":"QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso","portable":false,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"-MUDoZjNImUbo0vNmdAqhAOPdJoptUC0tlK9xvLrqDg","y":"Djlu_TF69xQF5_L3px2FmCDQksM_fIp6kKbHRQLVIb0"}},{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"wdET0dp6vq59s1yyVh_XXyIPPU9Co7PlcTPMRRXx85Y","y":"eThC9-NetN-oXA5WU0Dn0eed7fgHtsXs2E3mU82pA9k"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:12Z","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2","proofPurpose":"assertionMethod","proofValue":"z3G6yaJW1yMsfRgN1HKAHXtWRHVCZksTsDGL5KjU8rQTQ174waaatGcz3sVH7JMnBF4wYU9t6QexRuDEmQ2yXXoFE"}]}
{"versionId":"2-QmNV7YVBcMXNu5y4wxWDyTwWcJis6e7wKm57Ezstwu3NT8","versionTime":"2012-12-12T12:12:13Z","parameters":{"deactivated":true,"updateKeys":["z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP"]},"state":{"id":"did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","profile_version":"swiss-profile-anchor:1.0.0"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2012-12-12T12:12:13Z","verificationMethod":"did:key:z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP#z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP","proofPurpose":"assertionMethod","proofValue":"z3bxEE9XN5jY8reunvm7YRZMQcptoZApFB48sLo17vCsupqdndnPQhQN9XfmxpJoZ4PzBQ8pJvoy78HwDBFjzYoiS"}]}
        "#,
        "did:webvh:QmcKVwjN7y5H8yZQYDacYyju29nhVaeyxT5Q8BVt3Wfdso:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
    )]
    fn test_read_deactivated_did_webvh(
        #[case] did_log: &str,
        #[case] did_url: &str,
    ) {
        let error_message = "Document has been deactivated.";
        // Read the newly did doc
        let Err(error) = WebVerifiableHistory::resolve(did_url.into(), did_log.into()) else {
            panic!(
                "Expected resolving of did {} to fail, but it worked.",
                did_url
            );
        };
        let message = format!("{error}");
        if !message.contains(&error_message) {
            panic!("Expected message to contain: {error_message}\n but got instead: {message}")
        }
    }
}
