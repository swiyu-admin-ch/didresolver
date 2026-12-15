// SPDX-License-Identifier: MIT

//! Implementation a data integrity proof according to [vc-di-eddsa](https://www.w3.org/TR/vc-di-eddsa/).

use crate::ed25519::*;
use crate::errors::DidSidekicksError;
use crate::errors::DidSidekicksError::{
    InvalidDataIntegrityProof, VCDataIntegrityProofGenerationError,
    VCDataIntegrityProofTransformationError, VCDataIntegrityProofVerificationError,
};
use crate::jcs_sha256_hasher::JcsSha256Hasher;
use crate::multibase::MultiBaseConvertible as _;
use chrono::{DateTime, SecondsFormat, Utc, serde::ts_seconds};
use core::ops::Deref as _;
use serde::{Deserialize, Serialize};
use serde_json::{
    Value as JsonValue, Value::Array as JsonArray, Value::Null as JsonNull,
    Value::String as JsonString, from_str as json_from_str, json,
};

/// List of crypto suites.
#[derive(Clone, Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "further enum variants may be added in the future"
)]
pub enum CryptoSuiteType {
    Bbs2023,
    EcdsaRdfc2019,
    EcdsaJcs2019,
    EcdsaSd2019,
    EddsaRdfc2022,
    EddsaJcs2022,
}

impl core::fmt::Display for CryptoSuiteType {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match *self {
            Self::Bbs2023 => write!(f, "bbs-2023"),
            Self::EcdsaRdfc2019 => write!(f, "ecdsa-rdfc-2019"),
            Self::EcdsaJcs2019 => write!(f, "ecdsa-jcs-2019"),
            Self::EcdsaSd2019 => write!(f, "ecdsa-sd-2019"),
            Self::EddsaRdfc2022 => write!(f, "eddsa-rdfc-2022"),
            Self::EddsaJcs2022 => write!(f, "eddsa-jcs-2022"),
        }
    }
}

/// As specified by <https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-jcs-2022>.
#[derive(Clone)]
#[expect(clippy::exhaustive_structs, reason = "..")]
pub struct CryptoSuiteProofOptions {
    pub proof_type: String,
    pub crypto_suite: CryptoSuiteType,
    pub created: DateTime<Utc>,
    pub verification_method: String,
    pub proof_purpose: String,
    pub context: Option<Vec<String>>,
    pub challenge: Option<String>,
}

impl CryptoSuiteProofOptions {
    /// The UniFFI-compliant empty (default) constructor, aligned with `eddsa-jcs-2022`, hence:
    ///
    /// - `proof_type: "DataIntegrityProof"`
    /// - `crypto_suite: "eddsa-jcs-2022"`
    /// - `created: <current datetime>`
    /// - `proof_purpose: "authentication"`
    ///
    /// eddsa-jcs-2022` proof-configuration <https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-jcs-2022>.
    #[inline]
    pub fn build() -> Self {
        Self::default()
    }

    /// The only (super-potent) non-empty constructor.
    ///
    /// As nearly all arguments are optional, see [`Self::default()`] constructor for default values.
    #[inline]
    pub fn new(
        crypto_suite_type: Option<CryptoSuiteType>,
        created_dt: Option<DateTime<Utc>>,
        verification_method: String,
        proof_purpose: Option<String>,
        context: Option<Vec<String>>,
        challenge: Option<String>,
    ) -> Self {
        let mut options = Self::default();
        if let Some(crypto_suite) = crypto_suite_type {
            options.crypto_suite = crypto_suite;
        }
        if let Some(created) = created_dt {
            options.created = created; // otherwise take current time
        }

        options.verification_method = verification_method;
        if let Some(purpose) = proof_purpose {
            options.proof_purpose = purpose;
        }

        options.context = context;
        if let Some(ch) = challenge {
            options.challenge = ch.into();
        }
        options
    }

    /// The only UniFFI-compliant (super-potent) non-empty constructor.
    ///
    /// As nearly all arguments are optional - see [`Self::default()`] constructor for default values.
    #[inline]
    pub fn new_eddsa_jcs_2022(
        created_dt_rfc3339: Option<String>,
        verification_method: String,
        proof_purpose: Option<String>,
        context: Option<Vec<String>>,
        challenge: Option<String>,
    ) -> Result<Self, DidSidekicksError> {
        let mut options = Self::default();
        if let Some(created_dt) = created_dt_rfc3339 {
            // Parses the supplied RFC 3339 date-and-time string
            match DateTime::parse_from_rfc3339(&created_dt) {
                Ok(created) => {
                    options.created = created.to_utc();
                }
                Err(err) => {
                    // According to https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-jcs-2022:
                    // 3) If proofConfig.created is set to a value that is not a valid [XMLSCHEMA11-2] datetime,
                    //    an error MUST be raised and SHOULD convey an error type of PROOF_GENERATION_ERROR.
                    return Err(VCDataIntegrityProofGenerationError(format!("{err}")));
                }
            };
        }

        options.verification_method = verification_method;
        if let Some(purpose) = proof_purpose {
            options.proof_purpose = purpose;
        }

        options.context = context;
        if let Some(ch) = challenge {
            options.challenge = ch.into();
        }

        Ok(options)
    }
}

impl Default for CryptoSuiteProofOptions {
    /// The default constructor aligned with `eddsa-jcs-2022`, hence:
    ///
    /// - `proof_type: "DataIntegrityProof"`
    /// - `crypto_suite: "eddsa-jcs-2022"`
    /// - `created: <current datetime>`
    /// - `proof_purpose: "authentication"`
    ///
    /// eddsa-jcs-2022` proof-configuration: <https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-jcs-2022>.
    #[inline]
    fn default() -> Self {
        Self {
            proof_type: "DataIntegrityProof".to_owned(),
            crypto_suite: CryptoSuiteType::EddsaJcs2022,
            created: Utc::now(), // fallback to current datetime
            verification_method: String::from(""),
            proof_purpose: "authentication".to_owned(),
            context: None,
            challenge: None,
        }
    }
}

/// See <https://www.w3.org/TR/vc-data-integrity/#dataintegrityproof>.
///
/// For EdDSA Cryptosuites v1.0 suites, see <https://www.w3.org/TR/vc-di-eddsa/#dataintegrityproof>.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[expect(clippy::exhaustive_structs, reason = "..")]
pub struct DataIntegrityProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    #[serde(rename = "cryptosuite")]
    pub crypto_suite: String,
    #[serde(skip)]
    pub crypto_suite_type: Option<CryptoSuiteType>,
    #[serde(with = "ts_seconds")]
    // with = "ts_seconds" requires (in Cargo.toml):
    // chrono = { version = "0.4.39", features = ["serde"] }
    pub created: DateTime<Utc>,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
    #[serde(rename = "proofPurpose")]
    pub proof_purpose: String,
    pub context: Option<Vec<String>>,
    pub challenge: Option<String>,
    #[serde(rename = "proofValue")]
    pub proof_value: String,
}
impl DataIntegrityProof {
    /// The non-empty parsing constructor featuring validation in terms of supported type/proofPurpose/cryptosuite.
    ///
    /// UniFFI-compliant constructor.
    #[inline]
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "wildcard match ignorable as no further JSON variants are possible"
    )]
    #[expect(clippy::pattern_type_mismatch, reason = "false positive")]
    pub fn from_json_string(json: String) -> Result<Self, DidSidekicksError> {
        let value = match json_from_str(&json) {
            Ok(JsonArray(entry)) => {
                if entry.len() > 1 {
                    return Err(InvalidDataIntegrityProof(
                        "A single proof is currently supported.".to_owned(),
                    ));
                }

                match entry.first() {
                    Some(first) => first.clone(),
                    None => {
                        return Err(InvalidDataIntegrityProof(
                            "Empty proof array detected.".to_owned(),
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(InvalidDataIntegrityProof(format!(
                    "Malformed proof format, expected single-element JSON array: {err}"
                )));
            }
            _ => {
                return Err(InvalidDataIntegrityProof(
                    "Malformed proof format, expected single-element JSON array".to_owned(),
                ));
            }
        };
        Ok(Self {
            proof_type: match value.get("type") {
                Some(JsonString(str)) => {
                    if str != "DataIntegrityProof" {
                        return Err(InvalidDataIntegrityProof(
                            "Unsupported proof's type. Expected 'DataIntegrityProof'".to_owned(),
                        ));
                    }
                    str.into()
                }
                _ => {
                    return Err(InvalidDataIntegrityProof(
                        "Missing proof's type".to_owned(),
                    ))
                }
            },
            crypto_suite: match value.get("cryptosuite") {
                Some(JsonString(str)) => {
                    if str != CryptoSuiteType::EddsaJcs2022.to_string().deref() {
                        return Err(InvalidDataIntegrityProof(format!(
                            "Unsupported proof's cryptosuite. Expected '{}'",
                            CryptoSuiteType::EddsaJcs2022
                        )));
                    }
                    str.into()
                }
                _ => {
                    return Err(InvalidDataIntegrityProof(
                        "Missing proof's cryptosuite".to_owned(),
                    ))
                }
            },
            crypto_suite_type: Some(CryptoSuiteType::EddsaJcs2022), // the only currently supported cryptosuite
            created: match value.get("created") {
                Some(JsonString(str)) => match DateTime::parse_from_rfc3339(str) {
                    Ok(date) => date.to_utc(),
                    Err(err) => return Err(InvalidDataIntegrityProof(
                        format!("Invalid proof's creation datetime format: {err}"),
                    ))
                },
                _ => return Err(InvalidDataIntegrityProof(
                    "Missing proof's creation datetime.".to_owned(),
                )),
            },
            verification_method: match value.get("verificationMethod") {
                Some(JsonString(str)) => {
                    if !str.starts_with("did:key:") {
                        return Err(InvalidDataIntegrityProof(
                            "Unsupported proof's verificationMethod. Expected prefix 'did:key:'"
                                .to_owned(),
                        ));
                    }
                    str.into()
                }
                _ => {
                    return Err(InvalidDataIntegrityProof(
                        "Missing proof's verificationMethod".to_owned(),
                    ))
                }
            },
            proof_purpose: match value.get("proofPurpose") {
                Some(JsonString(str)) => {
                    if str != "authentication" && str != "assertionMethod" {
                        return Err(InvalidDataIntegrityProof(
                            "Unsupported proof's proofPurpose. Expected 'authentication' or 'assertionMethod'"
                                .to_owned(),
                        ));
                    }
                    str.into()
                }
                _ => {
                    return Err(InvalidDataIntegrityProof(
                        "Missing proof's proofPurpose".to_owned(),
                    ))
                }
            },
            context: match value.get("@context") {
                Some(JsonArray(arr)) => {
                    Some(
                        arr.iter().cloned()
                            .try_fold(Vec::new(), |mut acc, val| match val {
                                JsonString(str) => {
                                    acc.push(str);
                                    Ok(acc)
                                }
                                _ => Err(InvalidDataIntegrityProof(
                                    "Invalid type of 'context' entry, expected a string."
                                        .to_owned(),
                                )),
                            })?,
                    )
                }
                Some(JsonNull) | None => None,
                _ => return Err(InvalidDataIntegrityProof(
                    "Invalid format of 'context' entry, expected array of strings.".to_owned(),
                )),
            },
            challenge: match value.get("challenge") {
                Some(JsonString(str)) => Some(str.clone()),
                Some(JsonNull) | None => None,
                _ => return Err(InvalidDataIntegrityProof(
                    "Wrong format of proof's challenge parameter. Expected a challenge of type string.".to_owned(),
                ))
            },
            proof_value: match value.get("proofValue") {
                Some(JsonString(str)) => str.clone(),
                Some(JsonNull) | None => return Err(InvalidDataIntegrityProof(
                    "Missing proofValue parameter. Expected a proofValue of type string.".to_owned(),
                )),
                _ => return Err(InvalidDataIntegrityProof(
                    "Wrong format of proofValue parameter. Expected a proofValue of type string.".to_owned(),
                ))
            },
        })
    }

    /// Converts this [`DataIntegrityProof`] to [`serde_json::Value`].
    #[inline]
    #[expect(clippy::indexing_slicing, reason = "panic-safe indexing")]
    pub fn to_json_value(&self) -> JsonValue {
        // CAUTION The type MUST implement the required trait (serde_derive::Serialize)
        let mut value = json!(self);

        value["created"] =
            JsonValue::String(self.created.to_rfc3339_opts(SecondsFormat::Secs, true));

        value
    }

    /// Delivers (`multibase` formatted public) update key, if any.
    ///
    /// # Errors
    ///
    /// [`InvalidDataIntegrityProof`] if `self.verification_method` meets at least one of the criteria:
    /// - features no `did:key`
    /// - is not `#`-delimited
    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "panic-safe indexing ensured directly in code"
    )]
    pub fn extract_update_key(&self) -> Result<String, DidSidekicksError> {
        if !self.verification_method.starts_with("did:key:") {
            return Err(InvalidDataIntegrityProof(format!(
                "Unsupported proof's 'verificationMethod' (only 'did:key' is currently supported): {}",
                self.verification_method
            )));
        }

        let hash_separated = self.verification_method.to_owned().replace("did:key:", "");
        let Some((a, b)) = hash_separated.split_once('#') else {
            return Err(InvalidDataIntegrityProof(
                "A proof's 'verificationMethod' must be #-delimited".to_owned(),
            ));
        };

        if a != b {
            return Err(InvalidDataIntegrityProof(
                "A proof's 'verificationMethod' did key must have same url and fragment."
                    .to_owned(),
            ));
        }

        Ok(a.to_owned())
    }
}

/// This is the main entry point for proof generation and validation of a given verifiable credential.
///
/// Function in this class are based on algorithm section in the vc-data-integrity spec
/// <https://www.w3.org/TR/vc-data-integrity/#algorithms>.
pub trait VCDataIntegrity {
    /// As specified by <https://www.w3.org/TR/vc-data-integrity/#add-proof>.
    fn add_proof_to_json_value(
        &self,
        unsecured_data_document: &JsonValue, // map that contains no proof values
        options: &CryptoSuiteProofOptions,
    ) -> Result<JsonValue, DidSidekicksError>;

    /// As specified by <https://www.w3.org/TR/vc-data-integrity/#verify-proof>.
    fn verify_proof(
        &self,
        proof: &DataIntegrityProof,
        doc_hash: &str,
    ) -> Result<(), DidSidekicksError>;
}

/// The `eddsa-jcs-2022` cryptographic suite.
///
/// It takes an input document, canonicalizes the document using the JSON Canonicalization Scheme `RFC8785`,
/// and then cryptographically hashes and signs the output resulting in the production of a data integrity proof.
///
/// eddsa-jcs-2022: <https://w3c.github.io/vc-di-eddsa/#eddsa-jcs-2022>
/// RFC8785: <https://www.rfc-editor.org/rfc/rfc8785>.
pub struct EddsaJcs2022Cryptosuite {
    verifying_key: Ed25519VerifyingKey,
    signing_key: Option<Ed25519SigningKey>,
    hasher: JcsSha256Hasher,
}

impl EddsaJcs2022Cryptosuite {
    /// The (UniFFI-compliant) signing-capable constructor.
    #[inline]
    pub fn from_signing_key(signing_key: &Ed25519SigningKey) -> Self {
        Self {
            verifying_key: signing_key.verifying_key(),
            signing_key: Some(signing_key.to_owned()),
            hasher: JcsSha256Hasher::default(),
        }
    }

    /// The (UniFFI-compliant) verifying-capable constructor.
    #[inline]
    pub fn from_verifying_key(verifying_key: &Ed25519VerifyingKey) -> Self {
        Self {
            verifying_key: verifying_key.to_owned(),
            signing_key: None,
            hasher: JcsSha256Hasher::default(),
        }
    }

    /// The UniFFI-compliant wrapper of [`Self::add_proof_to_json_value`].
    #[inline]
    pub fn add_proof(
        &self,
        unsecured_data_document: &str,
        options: &CryptoSuiteProofOptions,
    ) -> Result<String, DidSidekicksError> {
        match json_from_str(unsecured_data_document) {
            Ok(val) => Ok(self.add_proof_to_json_value(&val, options)?.to_string()),
            Err(err) => Err(VCDataIntegrityProofTransformationError(format!(
                "Failed to deserialize unsecured data document from a string of JSON text: {err}"
            ))),
        }
    }

    /// Being nothing but a wrapper of [`JcsSha256Hasher::encode_hex_json_value`],
    /// this private helper is introduced for the sake of code condensation.
    ///
    /// # Errors
    ///
    /// [`VCDataIntegrityProofTransformationError`] if [`JcsSha256Hasher::encode_hex_json_value`] fails.
    #[inline]
    fn encode_hex_json_value(&self, json: &JsonValue) -> Result<String, DidSidekicksError> {
        self.hasher
            .to_owned()
            .encode_hex_json_value(json)
            .map_err(|err| VCDataIntegrityProofTransformationError(format!("{err}")))
    }
}

impl VCDataIntegrity for EddsaJcs2022Cryptosuite {
    /// As [specified](https://www.w3.org/TR/vc-di-eddsa/#create-proof-eddsa-jcs-2022).
    ///
    /// # Errors
    ///
    /// - [`VCDataIntegrityProofVerificationError`] w.r.t. <https://www.w3.org/TR/vc-di-eddsa/#transformation-eddsa-jcs-2022>
    /// - [`VCDataIntegrityProofTransformationError`] w.r.t. <https://www.w3.org/TR/vc-di-eddsa/#transformation-eddsa-jcs-2022>
    ///
    /// # Panics
    ///
    /// If this [`EddsaJcs2022Cryptosuite`] instance features no signing key (required for proof creation).
    #[inline]
    #[expect(clippy::indexing_slicing, reason = "panic-safe indexing")]
    #[expect(clippy::panic, reason = "..")]
    #[expect(clippy::panic_in_result_fn, reason = "..")]
    #[expect(clippy::unwrap_used, reason = "panic-safe unwrap call")]
    fn add_proof_to_json_value(
        &self,
        unsecured_data_document: &JsonValue, // map that contains no proof values
        options: &CryptoSuiteProofOptions,
    ) -> Result<JsonValue, DidSidekicksError> {
        if self.signing_key.is_none() {
            panic!("the cryptosuite object features no signing key required for proof creation")
        }

        // According to <https://www.w3.org/TR/vc-di-eddsa/#transformation-eddsa-jcs-2022>:
        // 1) If options.type is not set to the string DataIntegrityProof and options.cryptosuite is not set to the string eddsa-jcs-2022,
        //    an error MUST be raised that SHOULD convey an error type of PROOF_VERIFICATION_ERROR.
        if options.proof_type != "DataIntegrityProof" {
            return Err(VCDataIntegrityProofVerificationError(
                "Unsupported proof's type. Only 'DataIntegrityProof' is supported".to_owned(),
            ));
        }
        if !matches!(options.crypto_suite, CryptoSuiteType::EddsaJcs2022) {
            return Err(VCDataIntegrityProofVerificationError(format!(
                "Unsupported proof's cryptosuite. Only '{}' is supported",
                CryptoSuiteType::EddsaJcs2022
            )));
        }

        // See <https://www.w3.org/TR/vc-di-eddsa/#proof-configuration-eddsa-jcs-2022>
        let mut proof_without_proof_value = json!({
            "type": options.proof_type,
            "cryptosuite": options.crypto_suite.to_string(),
            "created": options.created.to_rfc3339_opts(SecondsFormat::Secs, true),
            "verificationMethod": options.verification_method,
            "proofPurpose": options.proof_purpose,
        });

        if let Some(challenge) = options.challenge.to_owned() {
            proof_without_proof_value["challenge"] = json!(challenge);
        }

        // According to <https://www.w3.org/TR/vc-di-eddsa/#create-proof-eddsa-jcs-2022>:
        // 2) If unsecuredDocument.@context is present, set proof.@context to unsecuredDocument.@context.
        if let Some(ctx) = options.context.to_owned() {
            proof_without_proof_value["@context"] = json!(ctx);
        }

        // According to <https://www.w3.org/TR/vc-di-eddsa/#hashing-eddsa-jcs-2022>:
        // 1) Let transformedDocumentHash be the result of applying the SHA-256 (SHA-2 with 256-bit output)
        //    cryptographic hashing algorithm [RFC6234] to the transformedDocument.transformedDocumentHash will be exactly 32 bytes in size.
        // 2) Let proofConfigHash be the result of applying the SHA-256 (SHA-2 with 256-bit output)
        //    cryptographic hashing algorithm [RFC6234] to the canonicalProofConfig.proofConfigHash will be exactly 32 bytes in size.
        // 3) Let hashData be the result of joining proofConfigHash (the first hash) with transformedDocumentHash (the second hash).
        //
        // According to <https://www.w3.org/TR/vc-di-eddsa/#proof-serialization-eddsa-jcs-2022>:
        // 2) Let proofBytes be the result of applying the Edwards-Curve Digital Signature Algorithm (EdDSA) [RFC8032],
        //    using the Ed25519 variant (Pure EdDSA), with hashData as the data to be signed using the private key specified by privateKeyBytes.
        //    proofBytes will be exactly 64 bytes in size.
        proof_without_proof_value["proofValue"] = JsonString(
            self.signing_key
                .to_owned() // move occurs because the underlying type does not implement the `Copy` trait
                .unwrap() // at this point, it is panic-safe unwrap call
                .sign_hex_str(&format!(
                    "{}{}",
                    self.encode_hex_json_value(&proof_without_proof_value)?, // "proofConfigHash"
                    self.encode_hex_json_value(unsecured_data_document)?, // "transformedDocumentHash"
                ))
                .map_err(|err| panic!("{err}"))? // at this point, both "proofConfigHash" and "transformedDocumentHash" MUST be hex-encoded already // at this point, both "proofConfigHash" and "transformedDocumentHash" MUST be hex-encoded already
                .to_multibase(),
        );

        let mut secured_document = unsecured_data_document.to_owned();
        secured_document["proof"] = json!([proof_without_proof_value]);

        Ok(secured_document)
    }

    /// As [specified](https://www.w3.org/TR/vc-di-eddsa/#verify-proof-eddsa-jcs-2022).
    ///
    /// # Errors
    ///
    /// - [`VCDataIntegrityProofTransformationError`] w.r.t. <https://www.w3.org/TR/vc-di-eddsa/#transformation-eddsa-jcs-2022>:
    /// - [`DidSidekicksError::KeySignatureError`] if verification of a signature on a hex message
    ///   with this verification key fails (see [`Ed25519VerifyingKey::verify_strict_from_hex`])
    #[inline]
    #[expect(clippy::indexing_slicing, reason = "panic-safe indexing")]
    fn verify_proof(
        &self,
        proof: &DataIntegrityProof,
        doc_hash: &str,
    ) -> Result<(), DidSidekicksError> {
        // CAUTION Beware that only serde_json::json macro is able to serialize proof.created field properly (if used directly)!
        //         (thanks to #[serde(with = "ts_seconds")])
        let mut proof_without_proof_value = json!({
            "type": proof.proof_type,
            "cryptosuite": proof.crypto_suite,
            // The proof.created is not used directly here, due to more error-prone conversion that requires #[serde(with = "ts_seconds")] attribute
            "created": proof.created.to_rfc3339_opts(SecondsFormat::Secs, true),
            "verificationMethod": proof.verification_method,
            "proofPurpose": proof.proof_purpose,
        });

        if let Some(challenge) = proof.challenge.to_owned() {
            proof_without_proof_value["challenge"] = json!(challenge) // EIDSYS-429
        }

        if let Some(ctx) = proof.context.to_owned() {
            proof_without_proof_value["@context"] = json!(ctx);
        }

        // According to https://www.w3.org/TR/vc-di-eddsa/#proof-verification-eddsa-jcs-2022:
        // 3) Let verificationResult be the result of applying the verification algorithm for the
        //    Edwards-Curve Digital Signature Algorithm (EdDSA) [RFC8032], using the Ed25519 variant (Pure EdDSA),
        //    with hashData as the data to be verified against the proofBytes using the public key specified by publicKeyBytes.

        // According to https://www.w3.org/TR/vc-di-eddsa/#hashing-eddsa-jcs-2022:
        // 2) Let proofConfigHash be the result of applying the SHA-256 (SHA-2 with 256-bit output)
        //    cryptographic hashing algorithm [RFC6234] to the canonicalProofConfig. proofConfigHash will be exactly 32 bytes in size.
        // 3) Let hashData be the result of joining proofConfigHash (the first hash) with transformedDocumentHash (the second hash).
        //
        // Strictly verify a signature on a message with this keypair's public key.
        // It may respond with: "signature error: Verification equation was not satisfied"
        self.verifying_key.verify_strict_from_hex(
            &format!(
                "{}{}",
                self.encode_hex_json_value(&proof_without_proof_value)?, // "proofConfigHash"
                doc_hash                                                 // "transformedDocumentHash"
            ),
            // REMINDER A "proof_value" (from DataIntegrityProof) is nothing but a multibase-formatted Ed25519 signature
            &Ed25519Signature::from_multibase(proof.proof_value.as_str())
                .map_err(|err| VCDataIntegrityProofTransformationError(format!("{err}")))?,
        )
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "unwrap calls are panic-safe as long as test case setup is correct"
)]
#[expect(
    clippy::indexing_slicing,
    reason = "panic-safe as long as test case setup is correct"
)]
mod test {
    use crate::ed25519::Ed25519SigningKey;
    use crate::errors::DidSidekicksErrorKind;
    use crate::jcs_sha256_hasher::JcsSha256Hasher;
    use crate::multibase::MultiBaseConvertible as _;
    use crate::test::assert_error;
    use crate::vc_data_integrity::{
        CryptoSuiteProofOptions, DataIntegrityProof, EddsaJcs2022Cryptosuite, VCDataIntegrity as _,
    };
    use chrono::{DateTime, Utc};
    use rstest::rstest;
    use serde_json::json;

    #[rstest]
    // emtpy proof
    #[case("[]", "Empty proof array detected")]
    // two proofs
    #[case("[\"proof1\", \"proof2\"]", "A single proof is currently supported")]
    // invalid json
    #[case(
        "[{\"key:}]",
        "Malformed proof format, expected single-element JSON array"
    )]
    // invalid type
    #[case(
        "[{\"type\":\"invalidType\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\"}]",
        "Unsupported proof's type"
    )]
    // unsupported cryptosuite
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"unsupportedCrypto\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\"}]",
        "Unsupported proof's cryptosuite"
    )]
    // invalid created date
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"invalidDate\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\"}]",
        "Invalid proof's creation datetime format"
    )]
    // invalid verification method
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"invalidMethod\", \"proofPurpose\":\"authentication\"}]",
        "Unsupported proof's verificationMethod"
    )]
    // invalid proof purpose
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"invalidPurpose\"}]",
        "Unsupported proof's proofPurpose"
    )]
    // invalid @context
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\", \"@context\":\"invalidContext\"}]",
        "Invalid format of 'context' entry"
    )]
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\", \"@context\":[\"validContext\", true, 3]}]",
        "Invalid type of 'context' entry"
    )]
    // invalid proof challenge
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\"}]",
        "Missing proofValue parameter. Expected a proofValue of type string."
    )]
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\", \"challenge\":[false, 2]}]",
        "Wrong format of proof's challenge parameter"
    )]
    // invalid proof challenge
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\", \"challenge\":\"1-hash\"}]",
        "Missing proofValue parameter"
    )]
    #[case(
        "[{\"type\":\"DataIntegrityProof\", \"cryptosuite\":\"eddsa-jcs-2022\", \"created\":\"2012-12-12T12:12:12Z\", \"verificationMethod\": \"did:key:123\", \"proofPurpose\":\"authentication\", \"challenge\":\"1-hash\", \"proofValue\":5}]",
        "Wrong format of proofValue parameter"
    )]
    fn test_invalid_proof_parsing(#[case] input_str: String, #[case] error_string: &str) {
        assert_error(
            DataIntegrityProof::from_json_string(input_str),
            DidSidekicksErrorKind::InvalidIntegrityProof,
            error_string,
        )
    }

    #[rstest]
    #[case( // Valid key
        "did:key:z6Mkkb2zjSkaoe9SxoLj65sz3J8yqXjH8hW4Uzuihwy26gAD#z6Mkkb2zjSkaoe9SxoLj65sz3J8yqXjH8hW4Uzuihwy26gAD",
        true
    )]
    #[case( // 2 keys mixed
        "did:key:z6Mkr8CV7fn7Zh2WPmr9nwipC3196QH84RN5LhDdrmT8YS7p#z6Mkkb2zjSkaoe9SxoLj65sz3J8yqXjH8hW4Uzuihwy26gAD",
        false
    )]
    #[case(
        "did:key:z6MknkqibgrzcjW6RsyAbkkmw4ZDi6avNTi5t5rcV7S97CxK#somethingelse",
        false
    )]
    fn test_extract_update_key(#[case] verification_method: &str, #[case] valid: bool) {
        let proof = DataIntegrityProof {
            proof_type: "".to_owned(),
            crypto_suite: "".to_owned(),
            crypto_suite_type: None,
            created: Utc::now(),
            verification_method: verification_method.to_owned(),
            proof_purpose: "".to_owned(),
            context: None,
            challenge: None,
            proof_value: "".to_owned(),
        };

        let res = proof.extract_update_key();
        assert_eq!(valid, res.is_ok());
    }

    #[rstest]
    fn test_cryptosuite_add_and_verify_proof_example() {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-credential-without-proof-0
        let credentials_without_proof_obj = json!(
            {
                 "@context": [
                     "https://www.w3.org/ns/credentials/v2",
                     "https://www.w3.org/ns/credentials/examples/v2"
                 ],
                 "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
                 "type": ["VerifiableCredential", "AlumniCredential"],
                 "name": "Alumni Credential",
                 "description": "A minimum viable example of an Alumni Credential.",
                 "issuer": "https://vc.example/issuers/5678",
                 "validFrom": "2023-01-01T00:00:00Z",
                 "credentialSubject": {
                     "id": "did:example:abcdefgh",
                     "alumniOf": "The School of Examples"
                 }
            }
        );

        // From https://www.w3.org/TR/vc-di-eddsa/#example-private-and-public-keys-for-signature-1
        let suite = EddsaJcs2022Cryptosuite::from_signing_key(
            &Ed25519SigningKey::from_multibase("z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq")
                .unwrap(),
        );

        let secured_document = suite
            .add_proof_to_json_value(
                &credentials_without_proof_obj,
                // From https://www.w3.org/TR/vc-di-eddsa/#example-proof-options-document-1
                &CryptoSuiteProofOptions::new_eddsa_jcs_2022(
                    Some("2023-02-24T23:36:38Z".into()),
                    "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2".to_owned(),
                    Some("assertionMethod".to_owned()),
                    Some(vec![
                        "https://www.w3.org/ns/credentials/v2".to_owned(),
                        "https://www.w3.org/ns/credentials/examples/v2".to_owned(),
                    ]),
                  None, // no challenge in this example
                ).unwrap()
            ).unwrap();

        assert!(
            !secured_document.is_null(),
            "'add_proof' method returned Value::Null"
        );
        let proof = &secured_document["proof"];
        assert!(proof.is_array(), "'proof' must be a JSON array");
        let proof_value = &proof[0]["proofValue"];
        assert!(proof_value.is_string(), "'proofValue' must be a string");

        // https://www.w3.org/TR/vc-di-eddsa/#example-signature-of-combined-hashes-base58-btc-1
        assert!(proof_value.to_string().contains("z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX"));

        let doc_hash = JcsSha256Hasher::default()
            .encode_hex_json_value(&credentials_without_proof_obj)
            .unwrap();
        // From https://www.w3.org/TR/vc-di-eddsa/#example-hash-of-canonical-credential-without-proof-hex-0
        assert_eq!(
            "59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19",
            doc_hash
        );

        // sanity check
        assert!(
            suite
                .verify_proof(
                    &DataIntegrityProof::from_json_string(serde_json::to_string(proof).unwrap())
                        .unwrap(),
                    &doc_hash
                )
                .is_ok(),
            "Sanity check failed"
        );
    }

    #[rstest]
    fn test_cryptosuite_add_and_verify_proof_with_challenge() {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-credential-without-proof-0
        let credentials_without_proof_obj = json!(
            {
                 "@context": [
                     "https://www.w3.org/ns/credentials/v2",
                     "https://www.w3.org/ns/credentials/examples/v2"
                 ],
                 "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
                 "type": ["VerifiableCredential", "AlumniCredential"],
                 "name": "Alumni Credential",
                 "description": "A minimum viable example of an Alumni Credential.",
                 "issuer": "https://vc.example/issuers/5678",
                 "validFrom": "2023-01-01T00:00:00Z",
                 "credentialSubject": {
                     "id": "did:example:abcdefgh",
                     "alumniOf": "The School of Examples"
                 }
            }
        );

        // From https://www.w3.org/TR/vc-di-eddsa/#example-private-and-public-keys-for-signature-1
        let suite = EddsaJcs2022Cryptosuite::from_signing_key(
            &Ed25519SigningKey::from_multibase("z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq")
                .unwrap(),
        );

        let secured_document = suite
            .add_proof_to_json_value(
                &credentials_without_proof_obj,
                // From https://www.w3.org/TR/vc-di-eddsa/#example-proof-options-document-1
                &CryptoSuiteProofOptions::new_eddsa_jcs_2022(
                    Some("2023-02-24T23:36:38Z".into()),
                    "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2".to_owned(),
                    Some("assertionMethod".to_owned()),
                    Some(vec![
                        "https://www.w3.org/ns/credentials/v2".to_owned(),
                        "https://www.w3.org/ns/credentials/examples/v2".to_owned(),
                    ]),
                    Some(format!("1-{}", JcsSha256Hasher::default()
                        .base58btc_encode_multihash_json_value(&credentials_without_proof_obj).unwrap()
                    )),
                ).unwrap()
            ).unwrap();

        assert!(
            !secured_document.is_null(),
            "'add_proof_json_value' method returned Value::Null"
        );
        let proof = &secured_document["proof"];
        assert!(proof.is_array(), "'proof' must be a JSON array");
        let proof_value = &proof[0]["proofValue"];
        assert!(proof_value.is_string(), "'proofValue' must be a string");

        // https://www.w3.org/TR/vc-di-eddsa/#example-signature-of-combined-hashes-base58-btc-1
        // CAUTION The value suggested in the spec (z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX)
        //         is irrelevant here since the add_proof method also computes a proof's challenge (if not supplied already)
        assert!(proof_value.to_string().contains("z3swhrb2DFocc562PATcKiv8YtjUzxLdfr4dhb9DidvG2BNkJqAXe65bsEMiNJdGKDdnYxiBa7cKXXw4cSKCvMcfm"));

        let doc_hash = JcsSha256Hasher::default()
            .encode_hex_json_value(&credentials_without_proof_obj)
            .unwrap();
        // From https://www.w3.org/TR/vc-di-eddsa/#example-hash-of-canonical-credential-without-proof-hex-0
        assert_eq!(
            "59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19",
            doc_hash
        );

        // sanity check
        assert!(
            suite
                .verify_proof(
                    &DataIntegrityProof::from_json_string(serde_json::to_string(proof).unwrap())
                        .unwrap(),
                    &doc_hash
                )
                .is_ok(),
            "Sanity check failed"
        );
    }
}
