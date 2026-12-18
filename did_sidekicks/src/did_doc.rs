// SPDX-License-Identifier: MIT

//! Implementation of the [DID Document 1.0](https://www.w3.org/TR/did-1.0/) and [Swiss Profile Anchor 1.0](https://swiyu-admin-ch.github.io/specifications/swiss-profile-anchor/) specification.

use crate::did_method_parameters::DidMethodParameter;
use crate::errors::DidSidekicksError;
use serde::{Deserialize, Serialize, de};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Max file size limit for did logs of 1MiB.
// IMPORTANT: used in DID:TDW & DID:WEBVH, so if this value changes, the error messages there MUST
// also be updated.
pub const MAX_DID_LOG_FILE_SIZE: usize = 1024 * 1024;
// String here to easily be updated with changes to MAX_DID_LOG_FILE_SIZE
const MAX_DID_DOC_FILE_SIZE_ERROR_MESSAGE: &str = "DID document must be smaller than 1MiB";

/// Struct representation of a JWK for <https://www.rfc-editor.org/rfc/rfc7517#section-4>.
///
/// It supports only fields related to Ed25519 and EC keys.
/// See <https://www.rfc-editor.org/rfc/rfc7517#section-4> and <https://www.rfc-editor.org/rfc/rfc7518.html#section-6.2.1>
/// for more information.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[expect(clippy::exhaustive_structs, reason = "..")]
pub struct Jwk {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kty: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_ops: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5u: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5t: Option<String>,
    #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,
}

/// Types of verification material. Note that only JsonWebKey2020 and JsonWebKey are supported for
/// as verification methods within the document.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "further enum variants may be added in the future"
)]
pub enum VerificationType {
    Multikey,
    // https://w3c-ccg.github.io/lds-jws2020/#json-web-key-2020
    // https://www.w3.org/TR/did-extensions-properties/#jsonwebkey2020
    // https://www.rfc-editor.org/info/rfc7517/
    JsonWebKey2020,
    // https://www.w3.org/TR/cid-1.0/#dfn-publickeyjwk
    // https://www.rfc-editor.org/info/rfc7517/
    JsonWebKey,
    // https://www.w3.org/TR/vc-di-eddsa/#ed25519verificationkey2020
    Ed25519VerificationKey2020,
}

impl core::fmt::Display for VerificationType {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let string_representation = match *self {
            Self::Multikey => "Multikey",
            Self::JsonWebKey2020 => "JsonWebKey2020",
            Self::JsonWebKey => "JsonWebKey",
            Self::Ed25519VerificationKey2020 => "Ed25519VerificationKey2020",
        };
        write!(f, "{string_representation}")
    }
}

/// Verification method struct as specified in <https://www.w3.org/TR/did-core/#verification-methods>.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[expect(clippy::exhaustive_structs, reason = "..")]
pub struct VerificationMethod {
    pub id: String,
    // CAUTION The "controller" property must not be present w.r.t.:
    // - https://jira.bit.admin.ch/browse/EIDSYS-352
    // - https://confluence.bit.admin.ch/display/EIDTEAM/DID+Doc+Conformity+Check
    // It is kept for the sake of backward compatibility only.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub controller: String,
    #[serde(rename = "type")]
    pub verification_type: VerificationType,
    // CAUTION The "publicKeyMultibase" property must not be present w.r.t.:
    // - https://jira.bit.admin.ch/browse/EIDOMNI-35
    // - https://confluence.bit.admin.ch/display/EIDTEAM/DID+Doc+Conformity+Check
    // It is kept for the sake of backward compatibility only.
    #[deprecated(note = "Use not allowed by the swiss profile anchor specification")]
    #[serde(rename = "publicKeyMultibase", skip_serializing_if = "Option::is_none")]
    pub public_key_multibase: Option<String>,
    #[serde(rename = "publicKeyJwk", skip_serializing_if = "Option::is_none")]
    pub public_key_jwk: Option<Jwk>,
}

impl VerificationMethod {
    /// Creates a new verification method with the provided values.
    #[inline]
    #[deprecated(note = "Multibase keys not allowed by swiss profile anchor 1.0")]
    pub const fn new(
        id: String,
        controller: String,
        public_key_multibase: String,
        verification_type: VerificationType,
    ) -> Self {
        Self {
            id,
            controller,
            verification_type,
            public_key_multibase: Some(public_key_multibase),
            public_key_jwk: None,
        }
    }

    /// Validates the verification method and ensures that the method is controlled by the document id.
    fn validate(&self, document_id: &str) -> Result<(), DidSidekicksError> {
        if !self.controller.is_empty() && self.controller != document_id {
            return Err(DidSidekicksError::InvalidDidDocument(format!(
                "controller of the verificationMethod '{}' must be set to the id of the DID log",
                self.id
            )));
        }

        // '#' enforces that the whole DID is checked
        if !self.id.starts_with(format!("{document_id}#").as_str()) {
            return Err(DidSidekicksError::InvalidDidDocument(
                "'id' of verification method must be of the did log".into(),
            ));
        }

        if !matches!(
            self.verification_type,
            VerificationType::JsonWebKey | VerificationType::JsonWebKey2020
        ) {
            return Err(DidSidekicksError::InvalidDidDocument(format!(
                "Verification method '{}' has an invalid type, must be '{}' or '{}'",
                self.id,
                VerificationType::JsonWebKey,
                VerificationType::JsonWebKey2020
            )));
        }

        if self.public_key_multibase.is_some() {
            return Err(DidSidekicksError::InvalidDidDocument(
                "'publicKeyMultibase' must not be used".into(),
            ));
        }

        if self.public_key_jwk.is_none() {
            return Err(DidSidekicksError::InvalidDidDocument(
                "'publicKeyJwk' must be used and cannot be omitted".into(),
            ));
        }

        Ok(())
    }
}

/// Wrapper for parsing verification method of a did doc, allowing to either be a string or a verification method object.
#[derive(Debug, Clone)]
#[expect(clippy::large_enum_variant, reason = "")]
#[non_exhaustive]
pub enum DocVerificationMethod {
    String(String),
    VerificationMethod(VerificationMethod),
}

impl Serialize for DocVerificationMethod {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[expect(clippy::pattern_type_mismatch, reason = "false positive")]
        match self {
            Self::String(method) => serializer.serialize_str(method),
            Self::VerificationMethod(verification_method) => {
                verification_method.serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for DocVerificationMethod {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DidDocVerificationMethodVisitor;

        impl<'de> de::Visitor<'de> for DidDocVerificationMethodVisitor {
            type Value = DocVerificationMethod;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a string referencing  a verificatino method or a verification method object directly.")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(DocVerificationMethod::String(v.to_owned()))
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let ver: VerificationMethod =
                    Deserialize::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(DocVerificationMethod::VerificationMethod(ver))
            }
        }

        deserializer.deserialize_any(DidDocVerificationMethodVisitor)
    }
}

/// Did document as specified in <https://www.w3.org/TR/did-core/#dfn-did-documents> and
/// <https://www.w3.org/TR/did-core/#did-document-properties>.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[expect(clippy::exhaustive_structs, reason = "..")]
pub struct DidDoc {
    #[deprecated(note = "Property not supported by the swiss profile anchor 1.0 specification")]
    #[serde(rename = "@context", skip_serializing_if = "Vec::is_empty", default)]
    pub context: Vec<String>,
    pub id: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: Vec<Arc<VerificationMethod>>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub authentication: Vec<Arc<VerificationMethod>>,
    #[serde(
        rename = "capabilityInvocation",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub capability_invocation: Vec<Arc<VerificationMethod>>,
    #[serde(
        rename = "capabilityDelegation",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub capability_delegation: Vec<Arc<VerificationMethod>>,
    #[serde(
        rename = "assertionMethod",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub assertion_method: Vec<Arc<VerificationMethod>>,
    #[serde(
        rename = "keyAgreement",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub key_agreement: Vec<Arc<VerificationMethod>>,
    // CAUTION The "controller" property must not be present w.r.t.:
    // - https://jira.bit.admin.ch/browse/EIDSYS-352
    // - https://confluence.bit.admin.ch/display/EIDTEAM/DID+Doc+Conformity+Check
    // It is kept for the sake of backward compatibility only.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub controller: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[deprecated(note = "not part of specification, should not be used")]
    pub deactivated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_version: Option<String>,
}

/// Did document as used for parsing from a string.
#[expect(clippy::exhaustive_structs, reason = "..")]
#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct DidDocNormalized {
    #[deprecated(note = "Property not supported by the swiss profile anchor 1.0 specification")]
    #[serde(rename = "@context", skip_serializing_if = "Vec::is_empty", default)]
    pub context: Vec<String>,
    pub id: String,
    #[serde(
        rename = "verificationMethod",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub verification_method: Vec<DocVerificationMethod>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub authentication: Vec<DocVerificationMethod>,
    #[serde(
        rename = "capabilityInvocation",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub capability_invocation: Vec<DocVerificationMethod>,
    #[serde(
        rename = "capabilityDelegation",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub capability_delegation: Vec<DocVerificationMethod>,
    #[serde(
        rename = "assertionMethod",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub assertion_method: Vec<DocVerificationMethod>,
    #[serde(
        rename = "keyAgreement",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub key_agreement: Vec<DocVerificationMethod>,
    // CAUTION The "controller" property must not be present w.r.t.:
    // - https://jira.bit.admin.ch/browse/EIDSYS-352
    // - https://confluence.bit.admin.ch/display/EIDTEAM/DID+Doc+Conformity+Check
    // It is kept for the sake of backward compatibility only.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub controller: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[deprecated(note = "not part of specification, should not be used")]
    pub deactivated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_version: Option<String>,
}

impl DidDocNormalized {
    /// Converts into a did doc, executing did method within the document, resolving methods
    /// referenced as string into references to the object itself.
    #[inline]
    pub fn to_did_doc(self) -> Result<DidDoc, DidSidekicksError> {
        let verification_methods = self
            .verification_method
            .into_iter()
            .map(|method| match method {
                DocVerificationMethod::String(_) => Err(DidSidekicksError::DeserializationFailed(
                    "Field 'verificationMethod' must only contain objects.".into(),
                )),
                DocVerificationMethod::VerificationMethod(verification_method) => {
                    Ok(Arc::new(verification_method))
                }
            })
            .collect::<Result<Vec<Arc<VerificationMethod>>, DidSidekicksError>>()?;

        let verification_method_map: HashMap<String, Arc<VerificationMethod>> =
            verification_methods
                .iter()
                .map(|method| (method.id.to_owned(), Arc::clone(method)))
                .collect();

        let mapper = |verification_method: DocVerificationMethod, method_name: &str| {
            match verification_method {
                #[expect(clippy::or_fun_call, reason = "just formatting")]
                DocVerificationMethod::String(method_id) => verification_method_map
                    .get(&method_id)
                    .map(Arc::clone)
                    .ok_or(DidSidekicksError::InvalidDidDocument(format!(
                        "{} (reference) key refers to non-existing verification method: {}",
                        method_name, method_id,
                    ))),
                DocVerificationMethod::VerificationMethod(method) => Ok(Arc::new(method)),
            }
        };

        let authentication = self
            .authentication
            .into_iter()
            .map(|method| mapper(method, "Authentication"))
            .collect::<Result<Vec<_>, _>>()?;

        let capability_invocation = self
            .capability_invocation
            .into_iter()
            .map(|method| mapper(method, "Capability Invocation"))
            .collect::<Result<Vec<_>, _>>()?;

        let capability_delegation = self
            .capability_delegation
            .into_iter()
            .map(|method| mapper(method, "Capability Delegation"))
            .collect::<Result<Vec<_>, _>>()?;

        let assertion_method = self
            .assertion_method
            .into_iter()
            .map(|method| mapper(method, "Assertion Method"))
            .collect::<Result<Vec<_>, _>>()?;

        let key_agreement = self
            .key_agreement
            .into_iter()
            .map(|method| mapper(method, "Key Agreement"))
            .collect::<Result<Vec<_>, _>>()?;

        let did_doc = DidDoc {
            context: self.context,
            id: self.id,
            verification_method: verification_methods,
            authentication,
            capability_invocation,
            capability_delegation,
            assertion_method,
            key_agreement,
            controller: self.controller,
            deactivated: self.deactivated,
            profile_version: self.profile_version,
        };
        Ok(did_doc)
    }

    /// The deserialization-based constructor. It attempts to deserialize an instance of type [`DidDocNormalized`] from a string of JSON text.
    ///
    /// # Errors
    ///
    /// The [`DidSidekicksError::DeserializationFailed`] error code denotes a deserialization failure:
    /// - if the structure of the input does not match the structure expected by [`DidDocNormalized`].
    #[inline]
    pub fn from_json(json_content: &str) -> Result<Self, DidSidekicksError> {
        serde_json::from_str(json_content)
            .map_err(|err| DidSidekicksError::DeserializationFailed(err.to_string()))
    }

    /// Serializes this [`DidDocNormalized`] object as a [`String`] of JSON.
    ///
    /// # Errors
    ///
    /// The [`DidSidekicksError::SerializationFailed`] error code denotes a serialization failure:
    /// - if [`DidDocNormalized`]'s implementation of [`Serialize`] decides to fail, or
    /// - if [`DidDocNormalized`] contains a map with non-string keys.
    #[inline]
    pub fn to_json(&self) -> Result<String, DidSidekicksError> {
        serde_json::to_string(&self)
            .map_err(|err| DidSidekicksError::SerializationFailed(err.to_string()))
    }
}

/// A simple container for both [`DidDoc`] and the related collection of [`DidMethodParameter`] objects.
#[derive(Debug, Clone)]
pub struct DidDocExtended {
    did_doc: DidDoc,
    did_method_parameters: HashMap<String, Arc<DidMethodParameter>>,
}

impl DidDoc {
    #[deprecated(note = "Property not supported by the swiss profile anchor 1.0 specification")]
    #[inline]
    pub fn get_context(&self) -> Vec<String> {
        self.context.clone()
    }

    #[inline]
    pub fn get_id(&self) -> String {
        self.id.clone()
    }

    #[inline]
    pub fn get_verification_method(&self) -> Vec<VerificationMethod> {
        self.verification_method
            .iter()
            .map(|method| (**method).clone())
            .collect()
    }

    #[inline]
    pub fn get_authentication(&self) -> Vec<VerificationMethod> {
        self.authentication
            .iter()
            .map(|method| (**method).clone())
            .collect()
    }

    #[inline]
    pub fn get_capability_invocation(&self) -> Vec<VerificationMethod> {
        self.capability_invocation
            .iter()
            .map(|method| (**method).clone())
            .collect()
    }

    #[inline]
    pub fn get_capability_delegation(&self) -> Vec<VerificationMethod> {
        self.capability_delegation
            .iter()
            .map(|method| (**method).clone())
            .collect()
    }

    #[inline]
    pub fn get_assertion_method(&self) -> Vec<VerificationMethod> {
        self.assertion_method
            .iter()
            .map(|method| (**method).clone())
            .collect()
    }

    #[inline]
    pub fn get_controller(&self) -> Option<String> {
        self.controller.to_owned()
    }

    #[inline]
    pub fn get_profile_version(&self) -> Option<String> {
        self.profile_version.to_owned()
    }

    #[inline]
    #[deprecated(note = "not part of specification, should not be used")]
    pub fn get_deactivated(&self) -> bool {
        self.deactivated.unwrap_or(false)
    }

    /// Returns an iterator over all verification methods contained in the document.
    #[inline]
    fn get_all_verification_methods(&self) -> impl Iterator<Item = &Arc<VerificationMethod>> {
        self.verification_method
            .iter()
            .chain(self.authentication.iter())
            .chain(self.capability_invocation.iter())
            .chain(self.capability_delegation.iter())
            .chain(self.assertion_method.iter())
            .chain(self.key_agreement.iter())
    }

    /// The deserialization-based constructor. It attempts to deserialize an instance of type [`DidDoc`] from a string of JSON text.
    ///
    /// # Errors
    ///
    /// The [`DidSidekicksError::DeserializationFailed`] error code denotes a deserialization failure:
    /// - if the structure of the input does not match the structure expected by [`DidDoc`].
    #[inline]
    pub fn from_json(json_content: &str) -> Result<Self, DidSidekicksError> {
        serde_json::from_str(json_content)
            .map_err(|err| DidSidekicksError::DeserializationFailed(err.to_string()))
    }

    /// Serializes this [`DidDoc`] object as a [`String`] of JSON.
    ///
    /// A UniFFI-compliant method.
    ///
    /// # Errors
    ///
    /// The [`DidSidekicksError::SerializationFailed`] error code denotes a serialization failure:
    /// - if [`DidDoc`]'s implementation of [`Serialize`] decides to fail, or
    /// - if [`DidDoc`] contains a map with non-string keys.
    #[inline]
    pub fn to_json(&self) -> Result<String, DidSidekicksError> {
        let verification_methods: HashSet<String> = self
            .verification_method
            .iter()
            .map(|method| method.id.clone())
            .collect();
        let mapper = |method: &Arc<VerificationMethod>| match verification_methods.get(&method.id) {
            Some(_) => DocVerificationMethod::String(method.id.clone()),
            None => DocVerificationMethod::VerificationMethod((**method).clone()),
        };

        // Normalization due to DID log JSON schema compliance
        serde_json::to_string(&DidDocNormalized {
            context: self.context.to_owned(),
            id: self.id.to_owned(),
            verification_method: self
                .verification_method
                .iter()
                .map(|method| DocVerificationMethod::VerificationMethod((**method).clone()))
                .collect(),
            authentication: self.authentication.iter().map(mapper).collect(),
            capability_invocation: self.capability_invocation.iter().map(mapper).collect(),
            capability_delegation: self.capability_delegation.iter().map(mapper).collect(),
            assertion_method: self.assertion_method.iter().map(mapper).collect(),
            key_agreement: self.key_agreement.iter().map(mapper).collect(),
            controller: self.controller.to_owned(),
            deactivated: self.deactivated.to_owned(),
            profile_version: self.profile_version.to_owned(),
        })
        .map_err(|err| DidSidekicksError::SerializationFailed(err.to_string()))
    }

    /// Returns a cryptographic public key ([`Jwk`]) referenced by the supplied fragment (`key_id`), if any.
    ///
    /// The key lookup is always done across all verification methods (`verificationMethod`) and
    /// verification relationships
    /// (`authentication`, `assertionMethod`, `keyAgreement`, `capabilityInvocation`, `capabilityInvocation`).
    ///
    /// If no such key exists, [`DidSidekicksError::KeyNotFound`] is returned.
    #[inline]
    #[deprecated(
        since = "2.6.0",
        note = "please use `get_key_by_fragment` instead for 1 to 1 compatibility, or `get_key_by_method_id` to retrieve the key based on the entire id e.g. did:webvh:scid:example.com#fragment"
    )]
    pub fn get_key(&self, key_id: String) -> Result<Jwk, DidSidekicksError> {
        self.get_key_by_fragment(key_id)
    }

    /// Returns a cryptographic public key ([`Jwk`]) referenced by the supplied fragment (`key_id`), if any.
    ///
    /// The key lookup is always done across all verification methods (`verificationMethod`) and
    /// verification relationships
    /// (`authentication`, `assertionMethod`, `keyAgreement`, `capabilityInvocation`, `capabilityInvocation`).
    ///
    /// If no such key exists, [`DidSidekicksError::KeyNotFound`] is returned.
    #[inline]
    pub fn get_key_by_fragment(&self, key_id: String) -> Result<Jwk, DidSidekicksError> {
        // A JWK referenced by the supplied key_id might be anywhere in this DID doc
        match self
            .get_all_verification_methods()
            .find(|key| key.id.ends_with(format!("#{}", key_id).as_str()))
        {
            Some(key) => match key.public_key_jwk.to_owned() {
                Some(jwk) => match jwk.kid.to_owned() {
                    Some(kid) => {
                        if kid.as_str() == key_id {
                            return Ok(jwk);
                        }
                        Err(DidSidekicksError::NonExistingKeyReferenced(kid))
                    }
                    None => Ok(jwk),
                },
                None => Err(DidSidekicksError::NonExistingKeyReferenced(key_id)),
            },
            None => Err(DidSidekicksError::KeyNotFound(key_id)),
        }
    }

    /// Returns a cryptographic public key ([`Jwk`]) referenced by the supplied id of the
    /// verification method, if any.
    ///
    /// The key lookup is always done across all verification methods (`verificationMethod`) and
    /// verification relationships
    /// (`authentication`, `assertionMethod`, `keyAgreement`, `capabilityInvocation`, `capabilityInvocation`).
    ///
    /// If no such key exists, [`DidSidekicksError::KeyNotFound`] is returned.
    #[inline]
    pub fn get_key_by_method_id(&self, kid: String) -> Result<Jwk, DidSidekicksError> {
        // A JWK referenced by the supplied key_id might be anywhere in this DID doc
        match self
            .get_all_verification_methods()
            .find(|key| key.id.eq(&kid))
        {
            Some(key) => key
                .public_key_jwk
                .to_owned()
                .ok_or(DidSidekicksError::NonExistingKeyReferenced(kid)),
            None => Err(DidSidekicksError::KeyNotFound(kid)),
        }
    }

    #[inline]
    pub fn validate(&self) -> Result<(), DidSidekicksError> {
        let id = self.get_id();

        // Only validate controller if a value is present
        if let Some(controller) = self.get_controller()
            && controller != id.as_str()
        {
            return Err(DidSidekicksError::InvalidDidDocument(
                "controller must be set to the id of the DID log".into(),
            ));
        }

        if !self.key_agreement.is_empty() {
            return Err(DidSidekicksError::InvalidDidDocument(
                "'keyAgreement' must not be used".into(),
            ));
        }

        if !self.capability_invocation.is_empty() {
            return Err(DidSidekicksError::InvalidDidDocument(
                "'capabilityInvocation' must not be used".into(),
            ));
        }

        if !self.capability_delegation.is_empty() {
            return Err(DidSidekicksError::InvalidDidDocument(
                "'capabilityDelegation' must not be used".into(),
            ));
        }

        self.get_all_verification_methods()
            .map(|verification| verification.validate(self.id.as_str()))
            .collect::<Result<Vec<()>, DidSidekicksError>>()?;

        Ok(())
    }
}

/// The helper parses the supplied DID doc as string and returns a cryptographic public key ([`Jwk`]) referenced by the supplied `key_id`, if any.
///
/// Parsing failure is denoted by returning [`DidSidekicksError::DeserializationFailed`].
///
/// The key lookup is always done across all verification methods (`verificationMethod`) and
/// verification relationships
/// (`authentication`, `assertionMethod`, `keyAgreement`, `capabilityInvocation`, `capabilityInvocation`).
///
/// If no such key exists, [`DidSidekicksError::KeyNotFound`] is returned.
#[inline]
pub fn get_key_from_did_doc(did_doc: String, key_id: String) -> Result<Jwk, DidSidekicksError> {
    if did_doc.len() > MAX_DID_LOG_FILE_SIZE {
        return Err(DidSidekicksError::InvalidDidDocument(
            MAX_DID_DOC_FILE_SIZE_ERROR_MESSAGE.into(),
        ));
    }
    let doc = match serde_json::from_str::<DidDocNormalized>(did_doc.as_str()) {
        Ok(doc_norm) => match doc_norm.to_did_doc() {
            Ok(doc) => doc,
            Err(err) => return Err(DidSidekicksError::DeserializationFailed(err.to_string())),
        },
        Err(_) => match serde_json::from_str::<DidDoc>(did_doc.as_str()) {
            Ok(doc) => doc,
            Err(err) => return Err(DidSidekicksError::DeserializationFailed(err.to_string())),
        },
    };

    doc.get_key_by_method_id(key_id.clone())
        .map_or_else(|_| doc.get_key_by_fragment(key_id), Ok)
}

impl DidDocExtended {
    /// The only non-empty constructor of the type.
    #[inline]
    pub const fn new(
        did_doc: DidDoc,
        did_method_parameters: HashMap<String, Arc<DidMethodParameter>>,
    ) -> Self {
        Self {
            did_doc,
            did_method_parameters,
        }
    }

    #[inline]
    pub fn get_did_doc_obj(&self) -> DidDoc {
        self.did_doc.clone()
    }

    /// A UniFFI-compliant version of [`DidDocExtended::get_did_doc_obj`] getter.
    #[inline]
    pub fn get_did_doc(&self) -> Arc<DidDoc> {
        Arc::new(self.get_did_doc_obj())
    }

    /// A UniFFI-compliant getter.
    #[inline]
    pub fn get_did_method_parameters(&self) -> HashMap<String, Arc<DidMethodParameter>> {
        self.did_method_parameters.clone()
    }
}

#[cfg(test)]
mod test {
    #![allow(
        non_snake_case,
        reason = "consistent naming for test in form type_function_description_expectedResult"
    )]
    use crate::jcs_sha256_hasher::JcsSha256Hasher;

    use super::*;
    use rstest::rstest;
    use serde_json::{Value as JsonValue, json};
    use std::assert_matches;

    /// A did doc as json used for tests to easier instantiate one.
    static DIDDOC_JSON: &str = r#"{
      "id": "did:webvh:{SCID}:domain.example",
      "controller": "did:webvh:{SCID}:domain.example",
      "profile_version": "swiss-profile-anchor:1.0.0",
      "authentication": [
        "did:webvh:{SCID}:domain.example#auth-key-01"
      ],
      "assertionMethod": [
        "did:webvh:{SCID}:domain.example#assert-key-01"
      ],
      "verificationMethod": [
        {
          "id": "did:webvh:{SCID}:domain.example#auth-key-01",
          "controller": "did:webvh:{SCID}:domain.example",
          "type": "JsonWebKey2020",
          "publicKeyJwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": "cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4",
            "y": "ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g",
            "kid": "auth-key-01"
          }
        },
        {
          "id": "did:webvh:{SCID}:domain.example#assert-key-01",
          "controller": "did:webvh:{SCID}:domain.example",
          "type": "JsonWebKey2020",
          "publicKeyJwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": "IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY",
            "y": "vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4",
            "kid": "assert-key-01"
          }
        }
      ]
    }"#;

    #[rstest]
    #[case(
        json!({
            "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ],
            "id": "did:tdw:QmNvrTSTX4ix7ykYHrdf4rsN9MNJEy6c8TMk6C4uPjY1h9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
            "authentication": [ "did:tdw:QmNvrTSTX4ix7ykYHrdf4rsN9MNJEy6c8TMk6C4uPjY1h9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01" ],
            "assertionMethod": [ "did:tdw:QmNvrTSTX4ix7ykYHrdf4rsN9MNJEy6c8TMk6C4uPjY1h9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-02" ],
            "verificationMethod": [{
                    "id": "did:tdw:QmNvrTSTX4ix7ykYHrdf4rsN9MNJEy6c8TMk6C4uPjY1h9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01",
                    "controller": "did:tdw:QmNvrTSTX4ix7ykYHrdf4rsN9MNJEy6c8TMk6C4uPjY1h9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
                    "type": "JsonWebKey2020",
                    "publicKeyJwk": {
                        "kty": "EC",
                        "crv": "P-256",
                        "kid": "auth-key-01",
                        "x": "3-xR-ApvKYCKtXxjvypxIb4tHJSUTHCl0uUYVAvP6sE",
                        "y": "jkQdXwStFmrJjHuWw8PE_AG43c4OQwd6-Rkr4sPiC7Y"
                    }
                },{
                    "id": "did:tdw:QmNvrTSTX4ix7ykYHrdf4rsN9MNJEy6c8TMk6C4uPjY1h9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-02",
                    "controller": "did:tdw:QmNvrTSTX4ix7ykYHrdf4rsN9MNJEy6c8TMk6C4uPjY1h9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
                    "type": "JsonWebKey2020",
                    "publicKeyJwk": {
                        "kty": "EC",
                        "crv": "P-256",
                        "kid": "assert-key-02",
                        "x": "Ja4P63oUfaUageuu9O_6kOHT6bLe5D4myacZpEICwC8",
                        "y": "A4JwAyrpKxtsNLX50A0pQ_4G2AYO-NJw0dzne11xUj0"
                    }
            }]
        }),
    )]
    fn test_did_doc_json_conversion(#[case] did_doc_norm_json: JsonValue) {
        let did_doc = DidDocNormalized::from_json(&did_doc_norm_json.to_string())
            .unwrap()
            .to_did_doc()
            .unwrap();
        let did_doc_json_str = did_doc.to_json().unwrap(); // MUT
        assert!(!did_doc_json_str.is_empty());

        // should also match the input value (after canonicalization)
        assert_eq!(
            serde_json_canonicalizer::to_string(&did_doc_norm_json).unwrap(),
            serde_json_canonicalizer::to_string(&json!({
                "@context": did_doc.context,
                "id": did_doc.id,
                "authentication": did_doc.authentication.iter()
                    .map(|x| x.id.to_owned())
                    .collect::<Vec<String>>(),
                "assertionMethod": did_doc.assertion_method.iter()
                    .map(|x| x.id.to_owned())
                    .collect::<Vec<String>>(),
                "verificationMethod": did_doc.verification_method
            }))
            .unwrap()
        );
    }

    #[rstest]
    fn DidDoc_getters_validDocument() {
        let doc = get_did_doc();
        assert_eq!("did:webvh:{SCID}:domain.example", doc.get_id().as_str());
        assert_eq!(
            Some("did:webvh:{SCID}:domain.example".to_string()),
            doc.get_controller()
        );
        assert_eq!(2, doc.get_verification_method().len(), "expected left");
        assert_eq!(1, doc.get_authentication().len(), "expected left");
        assert_eq!(1, doc.get_assertion_method().len(), "expected left");
        assert_eq!(0, doc.get_capability_invocation().len(), "expected left");
        assert_eq!(0, doc.get_capability_delegation().len(), "expected left");
        assert_eq!(
            Some("swiss-profile-anchor:1.0.0".to_string()),
            doc.get_profile_version(),
            "expected left"
        );

        assert_matches!(
            doc.get_key_by_method_id("did:webvh:{SCID}:domain.example#assert-key-01".into()),
            Ok(_),
        );

        assert_eq!(
            doc.get_key_by_method_id("did:webvh:{SCID}:domain.example#assert-key-01".into())
                .unwrap()
                .kid,
            doc.get_key_by_fragment("assert-key-01".into()).unwrap().kid
        );
    }

    #[test]
    fn DidDoc_validate_validWithController_returnsOk() {
        // No controller is valid
        let doc = DidDoc {
            context: Vec::new(),
            id: "did:webvh:{SCID}:example.domain".into(),
            verification_method: vec![],
            authentication: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            controller: Some("did:webvh:{SCID}:example.domain".into()),
            deactivated: None,
            profile_version: None,
        };
        if let Err(err) = doc.validate() {
            panic!(
                "DID should be valid with no controller, but got error: {}",
                err
            );
        }
    }

    #[test]
    fn DidDoc_validate_validWithoutController_returnsOk() {
        // No controller is valid
        let doc = DidDoc {
            context: Vec::new(),
            id: "did:webvh:{SCID}:example.domain".into(),
            verification_method: vec![],
            authentication: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            controller: None,
            deactivated: None,
            profile_version: None,
        };
        if let Err(err) = doc.validate() {
            panic!(
                "DID should be valid with no controller, but got error: {}",
                err
            );
        }
    }

    #[test]
    fn DidDoc_validate_wrongController_returnsErr() {
        // Controller pointing to other did
        let doc = DidDoc {
            context: Vec::new(),
            id: "did:webvh:{SCID}:example.domain".into(),
            verification_method: vec![],
            authentication: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            controller: Some("did:webvh:{SCID}:other.domain".into()),
            deactivated: None,
            profile_version: None,
        };
        if let Err(err) = doc.validate() {
            assert!(
                err.to_string()
                    .contains("controller must be set to the id of the DID log"),
                "Received unexpected error message: {}",
                err.to_string()
            );
        }

        // No controller is valid
        let doc = DidDoc {
            context: Vec::new(),
            id: "did:webvh:{SCID}:example.domain#assert-key".into(),
            verification_method: vec![],
            authentication: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            controller: None,
            deactivated: None,
            profile_version: None,
        };
        if let Err(err) = doc.validate() {
            panic!(
                "DID should be valid with no controller, but got error: {}",
                err
            );
        }
    }

    #[test]
    fn DidDoc_validate_verificationMethodWrongController_returnsErr() {
        let doc = DidDoc {
            context: Vec::new(),
            id: "did:webvh:{SCID}:example.domain".into(),
            verification_method: vec![Arc::new(VerificationMethod {
                id: "did:webvh:{SCID}:example.domain#assert-key#assert-key".into(),
                controller: "did:webvh:{SCID}:example.domain".into(),
                verification_type: VerificationType::JsonWebKey2020,
                public_key_multibase: None,
                public_key_jwk: Some(jwk("did:webvh:{SCID}:example.domain#assert-key")),
            })],
            authentication: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            controller: None,
            deactivated: None,
            profile_version: None,
        };
        if let Err(err) = doc.validate() {
            panic!("Expected document to be valid, but got an error: {}", err);
        }
    }

    #[test]
    fn DidDoc_validate_verificationMethodWithMultikey_returnsErr() {
        let doc = DidDoc {
            context: Vec::new(),
            id: "did:webvh:{SCID}:example.domain".into(),
            verification_method: vec![Arc::new(VerificationMethod {
                id: "did:webvh:{SCID}:example.domain#assert-key#assert-key".into(),
                controller: "did:webvh:{SCID}:example.domain".into(),
                verification_type: VerificationType::JsonWebKey2020,
                public_key_multibase: Some("some multikey".into()),
                public_key_jwk: None,
            })],
            authentication: Vec::new(),
            capability_invocation: Vec::new(),
            capability_delegation: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            controller: None,
            deactivated: None,
            profile_version: None,
        };
        let Err(_) = doc.validate() else {
            panic!("Expected document to be invalid but was ok");
        };
    }

    #[test]
    fn DidDoc_validate_withUnsupportedVerificationRelationship_returnsErr() {
        let verification_method = VerificationMethod {
            id: "did:webvh:{SCID}:example.domain#assert-key#assert-key".into(),
            controller: "did:webvh:{SCID}:example.domain".into(),
            verification_type: VerificationType::JsonWebKey2020,
            public_key_multibase: Some("some multikey".into()),
            public_key_jwk: Some(jwk("did:webvh:{SCID}:example.domain#assert-key")),
        };

        let mut doc = DidDoc {
            context: Vec::new(),
            id: "did:webvh:{SCID}:example.domain".into(),
            verification_method: vec![],
            authentication: Vec::new(),
            capability_invocation: vec![Arc::new(verification_method.clone())],
            capability_delegation: Vec::new(),
            assertion_method: Vec::new(),
            key_agreement: Vec::new(),
            controller: None,
            deactivated: None,
            profile_version: None,
        };

        let Err(_) = doc.validate() else {
            panic!("Expected document with 'capability_invocation' to be invalid but was ok");
        };

        doc.capability_invocation = Vec::new();
        doc.capability_delegation = vec![Arc::new(verification_method.clone())];
        let Err(_) = doc.validate() else {
            panic!("Expected document with 'capability_delegation' to be invalid but was ok");
        };

        doc.capability_delegation = Vec::new();
        doc.key_agreement = vec![Arc::new(verification_method.clone())];
        let Err(_) = doc.validate() else {
            panic!("Expected document with 'key_agreement' to be invalid but was ok");
        };
    }

    #[rstest]
    #[case("did:webvh:scid:attacker.com#kid")]
    #[case("did:webvh:scid:example.com.attacker.com#kid")]
    fn verificationMethod_validate_withIdNotMatchingDocumentId_returnsErr(#[case] kid: String) {
        let document_id = "did:webvh:scid:example.com";
        let verification_method = VerificationMethod {
            id: kid,
            controller: document_id.into(),
            verification_type: VerificationType::JsonWebKey2020,
            public_key_multibase: None,
            public_key_jwk: Some(jwk("kid")),
        };

        let Err(err) = verification_method.validate(document_id) else {
            panic!(
                "Expected verification method to be invalid due to id and document id mismatch."
            );
        };
        assert!(err.to_string().contains("must be of the did log"));
    }

    #[test]
    fn jwk_serialization_keeps_fields() {
        let jwk = r#"{
    "kty": "OKP",
    "kid": "-1909572257",
    "alg": "EdDSA",
    "crv": "Ed25519",
    "x": "XWxGtApfcqmKI7p0OKnF5JSEWMVoLsytFXLEP7xZ_l8",
    "use": "sig",
    "x5t": "4pNenEBLv0JpLIdugWxQkOsZcK0",
    "x5c": ["MIIDQjCCAiqgAwIBAgIGATz/FuLiMA0GCSqGSIb3DQEBBQUAMGIxCzAJBgNVBAYTAlVTMQswCQYDVQQIEwJDTzEPMA0GA1UEBxMGRGVudmVyMRwwGgYDVQQKExNQaW5nIElkZW50aXR5IENvcnAuMRcwFQYDVQQDEw5CcmlhbiBDYW1wYmVsbDAeFw0xMzAyMjEyMzI5MTVaFw0xODA4MTQyMjI5MTVaMGIxCzAJBgNVBAYTAlVTMQswCQYDVQQIEwJDTzEPMA0GA1UEBxMGRGVudmVyMRwwGgYDVQQKExNQaW5nIElkZW50aXR5IENvcnAuMRcwFQYDVQQDEw5CcmlhbiBDYW1wYmVsbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL64zn8/QnHYMeZ0LncoXaEde1fiLm1jHjmQsF/449IYALM9if6amFtPDy2yvz3YlRij66s5gyLCyO7ANuVRJx1NbgizcAblIgjtdf/u3WG7K+IiZhtELto/A7Fck9Ws6SQvzRvOE8uSirYbgmj6He4iO8NCyvaK0jIQRMMGQwsU1quGmFgHIXPLfnpnfajr1rVTAwtgV5LEZ4Iel+W1GC8ugMhyr4/p1MtcIM42EA8BzE6ZQqC7VPqPvEjZ2dbZkaBhPbiZAS3YeYBRDWm1p1OZtWamT3cEvqqPpnjL1XyW+oyVVkaZdklLQp2Btgt9qr21m42f4wTw+Xrp6rCKNb0CAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAh8zGlfSlcI0o3rYDPBB07aXNswb4ECNIKG0CETTUxmXl9KUL+9gGlqCz5iWLOgWsnrcKcY0vXPG9J1r9AqBNTqNgHq2G03X09266X5CpOe1zFo+Owb1zxtp3PehFdfQJ610CDLEaS9V9Rqp17hCyybEpOGVwe8fnk+fbEL2Bo3UPGrpsHzUoaGpDftmWssZkhpBJKVMJyf/RuP2SmmaIzmnw9JiSlYhzo4tpzd5rFXhjRbg4zW9C+2qok+2+qDM1iJ684gPHMIY8aLWrdgQTxkumGmTqgawR+N5MDtdPTEQ0XfIBc2cJEUyMTY5MPvACWpkA6SdS4xSvdXK3IVfOWA=="],
    "x5t#S256":"4pNenEBLv0JpLIdugWxQkOsZcK0"
}"#;
        let parsed_jwk: Jwk = serde_json::from_str(jwk).unwrap();
        let serialized_jwk = serde_json::to_string(&parsed_jwk).unwrap();
        let original_hash = JcsSha256Hasher::build().encode_hex(jwk);
        let serialized_hash = JcsSha256Hasher::build().encode_hex(&serialized_jwk);
        assert_eq!(original_hash, serialized_hash);
    }

    #[test]
    fn verificationMethod_validate_withInvalidMethodType_returnsErr() {
        let document_id = "did:webvh:scid:example.com";
        let verification_method = VerificationMethod {
            id: "did:webvh:scid:example.com#kid".into(),
            controller: document_id.into(),
            verification_type: VerificationType::Multikey,
            public_key_multibase: None,
            public_key_jwk: Some(jwk("kid")),
        };

        let Err(err) = verification_method.validate(document_id) else {
            panic!("Expected verification method to be invalid due to method type.");
        };
        assert!(err.to_string().contains("invalid type"));
    }

    // Helper functions
    fn jwk(kid: &str) -> Jwk {
        Jwk {
            alg: None,
            kid: Some(kid.into()),
            kty: Some("EC".into()),
            crv: Some("P-256".into()),
            x: Some("Ja4P63oUfaUageuu9O_6kOHT6bLe5D4myacZpEICwC8".into()),
            y: Some("A4JwAyrpKxtsNLX50A0pQ_4G2AYO-NJw0dzne11xUj0".into()),
            key_use: None,
            key_ops: None,
            x5u: None,
            x5c: None,
            x5t: None,
            x5t_s256: None,
        }
    }

    fn get_did_doc() -> DidDoc {
        let doc = serde_json::from_str::<DidDocNormalized>(DIDDOC_JSON).unwrap();
        doc.to_did_doc().unwrap()
    }

    #[test]
    fn deserialize_verification_method_string_and_object() {
        let json = r#"["my_verification_method", {"id":"some_obj_id","controller":"aoeu","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"N4hbTf7x1eWwjqHOQpAB469BwLYfFzIw7QbSa-vv8VM","y":"eebnhG9Fmmw2OwW4BPdKJMKm8wGgo18yp_Q2FpvU57U","kid":"auth-key-01"}}] "#;

        let methods: Vec<DocVerificationMethod> = serde_json::from_str(json).unwrap();
        assert_eq!(2, methods.len());

        let DocVerificationMethod::String(string_method) = &methods[0] else {
            panic!("Expected 1st method to be string")
        };
        assert_eq!("my_verification_method", string_method);

        let DocVerificationMethod::VerificationMethod(verification_method) = &methods[1] else {
            panic!("Expected 2nd method to be object")
        };
        assert_eq!("some_obj_id", verification_method.id);
    }
}
