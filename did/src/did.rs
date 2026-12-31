// SPDX-License-Identifier: MIT

use crate::did::DidMethod::{TDW, UNKNOWN, WEBVH};
use core::fmt::{Display, Formatter};
use did_sidekicks::did_doc::{DidDoc, DidDocExtended};
use did_sidekicks::did_resolver::DidResolver;
use did_sidekicks::errors::DidResolverError;
use did_tdw::did_tdw::{TrustDidWeb, TrustDidWebId};
use did_tdw::errors::TrustDidWebIdResolutionError;
use did_webvh::did_webvh::{WebVerifiableHistory, WebVerifiableHistoryId};
use did_webvh::errors::WebVerifiableHistoryIdResolutionError;
use regex::Regex;
use std::sync::Arc;
use thiserror::Error;
use url::{Host, Url};

static FRAGMENT_REGEX_STR: &str = "^([-?/:@._~!$&'()*+,;=a-zA-Z0-9]|%[0-9a-fA-F]{2})*$";
/// Every '%' must be followed by exactly two hex digits.
static PERCENT_ENCODING_REGEX_STR: &str = "^([^%]|%[0-9a-fA-F]{2})*$";
lazy_static! {
    static ref FRAGMENT_REGEX: Regex = #[expect(
        clippy::unwrap_used,
        reason = "string manually checked that it compiles"
    )]
    Regex::new(FRAGMENT_REGEX_STR).unwrap();
    static ref PERCENT_ENCODING_REGEX: Regex = #[expect(
        clippy::unwrap_used,
        reason = "string manually checked that it compiles"
    )]
    Regex::new(PERCENT_ENCODING_REGEX_STR).unwrap();
}

#[derive(Error, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "further enum variants might be added in the future"
)]
pub enum DidResolveError {
    /// The supplied DID document is invalid or contains an argument which isn't part of the did specification/recommendation.
    #[error(
        "The supplied DID document is invalid or contains an argument which isn't part of the did specification/recommendation: {0}"
    )]
    DeserializationFailed(String),
    /// The supplied DID is not supported (currently supported are: did:tdw, did:webvh).
    #[error(
        "The supplied DID is not supported (currently supported are: did:tdw, did:webvh): {0:.256}"
    )]
    DidNotSupported(String),
    /// Invalid DID log integration proof.
    #[error("invalid DID log integration proof: {0}")]
    InvalidDataIntegrityProof(String),
    /// The supplied DID log is valid, but it features invalid DID Doc.
    #[error("the supplied DID log is valid, but it features invalid DID Doc: {0}")]
    InvalidDidDoc(String),
    /// Alias for [`DidResolveError::InvalidDidDoc`].
    #[error("invalid DID document: {0}")]
    InvalidDidDocument(String),
    /// The supplied DID log is invalid.
    #[error("the supplied DID log is invalid: {0}")]
    InvalidDidLog(String),
    /// Invalid DID method parameter.
    #[error("invalid DID method parameter: {0}")]
    InvalidDidParameter(String),
    /// Invalid method-specific identifier.
    #[error("invalid method specific identifier: {0:.256}")]
    InvalidMethodSpecificId(String),
    /// The supplied DID is supported, but is malformed.
    #[error("the supplied DID is supported, but is malformed: {0:.256}")]
    MalformedDid(String),
    /// Failed to serialize DID document (to JSON).
    #[error("failed to serialize DID document (to JSON): {0}")]
    SerializationFailed(String),
}

impl DidResolveError {
    /// Returns the error kind.
    #[inline]
    pub const fn kind(&self) -> DidResolveErrorKind {
        match *self {
            Self::DidNotSupported(_) => DidResolveErrorKind::DidNotSupported,
            Self::InvalidDidLog(_) => DidResolveErrorKind::InvalidDidLog,
            Self::InvalidDidDoc(_) => DidResolveErrorKind::InvalidDidDoc,
            Self::MalformedDid(_) => DidResolveErrorKind::MalformedDid,
            Self::InvalidMethodSpecificId(_) => DidResolveErrorKind::InvalidMethodSpecificId,
            Self::SerializationFailed(_) => DidResolveErrorKind::SerializationFailed,
            Self::DeserializationFailed(_) => DidResolveErrorKind::DeserializationFailed,
            Self::InvalidDidParameter(_) => DidResolveErrorKind::InvalidDidParameter,
            Self::InvalidDidDocument(_) => DidResolveErrorKind::InvalidDidDocument,
            Self::InvalidDataIntegrityProof(_) => DidResolveErrorKind::InvalidDataIntegrityProof,
        }
    }
}

impl From<DidResolverError> for DidResolveError {
    #[inline]
    fn from(value: DidResolverError) -> Self {
        match value {
            DidResolverError::InvalidMethodSpecificId(method_id) => {
                Self::InvalidMethodSpecificId(method_id)
            }
            DidResolverError::SerializationFailed(serialization_error) => {
                Self::SerializationFailed(serialization_error)
            }
            DidResolverError::DeserializationFailed(deserialization_error) => {
                Self::DeserializationFailed(deserialization_error)
            }
            DidResolverError::InvalidDidParameter(parameter) => {
                Self::InvalidDidParameter(parameter)
            }
            DidResolverError::InvalidDidDocument(doc_error) => Self::InvalidDidDocument(doc_error),
            DidResolverError::InvalidDataIntegrityProof(err) => {
                Self::InvalidDataIntegrityProof(err)
            }
            DidResolverError::InvalidDidLog(error) => Self::InvalidDidLog(error),
        }
    }
}

/// [`DidResolveError`] kind.
///
/// Each [`DidResolveError`] variant has a kind provided by the [`DidResolveError::kind`] method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "further enum variants might be added in the future"
)]
pub enum DidResolveErrorKind {
    DeserializationFailed,
    DidNotSupported,
    InvalidDataIntegrityProof,
    InvalidDidDoc,
    InvalidDidDocument,
    InvalidDidLog,
    InvalidDidParameter,
    InvalidMethodSpecificId,
    MalformedDid,
    SerializationFailed,
}

/// The DID methods supported by [`Did`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[expect(
    clippy::exhaustive_enums,
    reason = "further enum variants might be added in the future"
)]
pub enum DidMethod {
    TDW {
        scid: String,
        https_url: String,
    },
    #[default]
    UNKNOWN,
    WEBVH {
        scid: String,
        https_url: String,
    },
}

impl DidMethod {
    /// # Panics
    /// In case of [`UNKNOWN`].
    #[inline]
    #[expect(clippy::panic, reason = "..")]
    #[expect(clippy::pattern_type_mismatch, reason = "..")]
    pub fn get_https_url(&self) -> String {
        match self {
            TDW { https_url, .. } | WEBVH { https_url, .. } => https_url.to_owned(),
            UNKNOWN => panic!("DID method is unknown"),
        }
    }

    /// # Panics
    /// In case of [`UNKNOWN`].
    #[inline]
    #[expect(clippy::panic, reason = "..")]
    #[expect(clippy::pattern_type_mismatch, reason = "..")]
    pub fn get_scid(&self) -> String {
        match self {
            TDW { scid, .. } | WEBVH { scid, .. } => scid.to_owned(),
            UNKNOWN => panic!("DID method is unknown"),
        }
    }

    /// Delivers a proper `DID` resolver implementation (if any) object w.r.t. to `DID` method.
    ///
    /// A returned value is [`Box`]-ed for the sake of dynamic dispatching.
    /// Namely, pointer types like [`Box`], [`Rc`] and [`Arc`] are able to hold a wide pointer.
    fn new_did_resolver_impl(
        &self,
        did_str: String,
        did_log: String,
    ) -> Result<Box<dyn DidResolver>, DidResolverError> {
        match *self {
            TDW { .. } => match TrustDidWeb::resolve(did_str, did_log) {
                // [`TrustDidWeb`] implements [`DidResolver`] trait
                Ok(tdw) => Ok(Box::new(tdw)),
                Err(err) => Err(err),
            },
            WEBVH { .. } => match WebVerifiableHistory::resolve(did_str, did_log) {
                // [`WebVerifiableHistory`] implements [`DidResolver`] trait
                Ok(webvh) => Ok(Box::new(webvh)),
                Err(err) => Err(err),
            },
            UNKNOWN => Err(DidResolverError::InvalidMethodSpecificId(format!(
                "Unsupported DID method denoted by DID: {did_str:.256}"
            ))),
        }
    }
}

impl Display for DidMethod {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let did_method_str = match *self {
            TDW { .. } => "tdw",
            UNKNOWN => "UNKNOWN",
            WEBVH { .. } => "webvh",
        };
        f.write_str(did_method_str)
    }
}

impl TryFrom<String> for DidMethod {
    type Error = DidResolveError;

    #[inline]
    fn try_from(value: String) -> Result<Self, Self::Error> {
        match TrustDidWebId::try_from(value.clone()) {
            Ok(did_id) => Ok(TDW {
                scid: did_id.get_scid(),
                https_url: did_id.get_url(),
            }),
            Err(err) => match err {
                TrustDidWebIdResolutionError::MethodNotSupported(_) => {
                    match WebVerifiableHistoryId::try_from(value) {
                        Ok(did_id) => Ok(WEBVH {
                            scid: did_id.get_scid(),
                            https_url: did_id.get_url(),
                        }),
                        Err(webvh_err) => Err(match webvh_err {
                            WebVerifiableHistoryIdResolutionError::InvalidMethodSpecificId(_) => {
                                DidResolveError::MalformedDid(format!("{webvh_err}"))
                            }
                            WebVerifiableHistoryIdResolutionError::MethodNotSupported(
                                unsupported_method,
                            ) => DidResolveError::DidNotSupported(unsupported_method),
                        }),
                    }
                }
                TrustDidWebIdResolutionError::InvalidMethodSpecificId(_) => {
                    Err(DidResolveError::MalformedDid(format!("{err}")))
                }
            },
        }
    }
}

/// Represents a Decentralized Identifier (DID) in terms of DID Web + Verifiable History ([`did:webvh`](https://identity.foundation/didwebvh/v1.0)).
///
/// [`did:webvh`](https://identity.foundation/didwebvh/v1.0) is an enhancement to the `did:web` DID method, providing complementary features
/// that address `did:web`’s limitations as a long-lasting DID.
///
/// Also, the legacy DID method [`did:tdw`](https://identity.foundation/didwebvh/v0.3) is supported as well.
#[derive(Debug, PartialEq, Eq)]
pub struct Did {
    did_method: DidMethod,
    https_url: String,
    parts: Vec<String>,
    scid: String,
}

impl Did {
    const DID: &'static str = "did";

    /// Returns the HTTPS URL [*transformed*](https://identity.foundation/didwebvh/next/#the-did-to-https-transformation)
    /// from the DID supplied via constructor.
    ///
    /// A UniFFI-compliant method.
    #[inline]
    pub fn get_https_url(&self) -> String {
        self.https_url.to_owned()
    }

    /// The DID method matching the DID supplied via constructor, if supported. Otherwise, [`UNKNOWN`].
    ///
    /// A UniFFI-compliant method.
    #[inline]
    pub fn get_method(&self) -> DidMethod {
        self.did_method.to_owned()
    }

    #[inline]
    pub fn get_parts(&self) -> Vec<String> {
        self.parts.to_owned()
    }

    /// The self-certifying identifier (SCID) for the DID supplied via constructor.
    ///
    /// A UniFFI-compliant method.
    #[inline]
    pub fn get_scid(&self) -> String {
        self.scid.to_owned()
    }

    /// Returns the HTTPS URL [*transformed*](https://identity.foundation/didwebvh/next/#the-did-to-https-transformation)
    /// from the DID supplied via constructor.
    ///
    /// A UniFFI-compliant method.
    #[deprecated(since = "2.2.0", note = "please use `get_https_url` instead")]
    #[inline]
    pub fn get_url(&self) -> Result<String, DidResolveError> {
        Ok(self.get_https_url())
    }

    /// The single constructor of [`Did`] expecting a
    /// [DID method-specific identifier](https://identity.foundation/didwebvh/next/#method-specific-identifier) as either:
    /// - a [`did:tdw:0.3`   DID](https://identity.foundation/didwebvh/v0.3) or
    /// - a [`did:webvh:1.0` DID](https://identity.foundation/didwebvh/v1.0).
    ///
    /// The constructor will attempt to [*transform*](https://identity.foundation/didwebvh/next/#the-did-to-https-transformation)
    /// the supplied DID method identifier into a valid
    /// [RFC3986](https://www.rfc-editor.org/rfc/rfc3986)-conform HTTPS URL thus enabling retrival
    /// of its DID log (via an `HTTP GET`). Fragments and querries of the provided did are ignored and removed.
    ///
    /// In case of error, the available [`DidResolveError`]
    /// object features all the detailed information required to narrow down the root cause.
    ///
    /// A UniFFI-compliant constructor.
    #[inline]
    pub fn new(did: String) -> Result<Self, DidResolveError> {
        Self::try_from(did)
    }

    /// Same as [`Did::new`], but accepts only DIDs hosted on one of the supplied registries, and
    /// validates the DID more strictly, as specified by
    /// [the DID to HTTPS transformation](https://identity.foundation/didwebvh/v1.0/#the-did-to-https-transformation):
    /// - IP addresses (IPv4 and IPv6) are rejected
    /// - the port (if any) must be in range 1 to 65535
    /// - path segments must not be empty, `.` or `..`, must not contain `/`, `\` or U+0000, and
    ///   must not start or end with whitespace (all checked after percent-decoding)
    ///
    /// Each registry is denoted by its host name and an optional port, e.g. `example.com` or `example.com:8443`.
    /// The match is exact: neither subdomains nor other ports are implicitly allowed.
    /// An empty list rejects every DID.
    ///
    /// In case of a registry not being allowed, [`DidResolveError::InvalidMethodSpecificId`] is returned.
    ///
    /// A UniFFI-compliant constructor.
    #[inline]
    pub fn new_with_allowed_registries(
        did: String,
        allowed_registries: Vec<String>,
    ) -> Result<Self, DidResolveError> {
        let did_obj = Self::try_from(did)?;
        did_obj.validate_domain_and_path()?;
        did_obj.validate_registry(&allowed_registries)?;
        Ok(did_obj)
    }

    /// Validates the textual domain and path segments of the DID, i.e. everything after the SCID.
    fn validate_domain_and_path(&self) -> Result<(), DidResolveError> {
        let malformed = |reason: &str| Err(DidResolveError::MalformedDid(reason.to_owned()));

        let domain_and_path = self.parts.last().map_or("", String::as_str);

        // `Url::parse` silently removes tabs and newlines, which could otherwise be used to hide a '..'
        if domain_and_path.contains(char::is_control) {
            return malformed("control characters must be percent-encoded");
        }
        if !PERCENT_ENCODING_REGEX.is_match(domain_and_path) {
            return malformed("invalid percent-encoding");
        }

        let (domain, path) = domain_and_path
            .split_once(':')
            .map_or((domain_and_path, None), |(domain, path)| {
                (domain, Some(path))
            });

        // These would end the domain early, or turn a part of it into user info
        if domain.contains(['/', '\\', '@']) {
            return malformed("domain contains invalid characters");
        }
        if let Some((_, port)) = domain.split_once("%3A")
            && (port.len() > 5 || !port.parse::<u16>().is_ok_and(|number| number > 0))
        {
            return malformed("port must be a number between 1 and 65535");
        }

        for segment in path.into_iter().flat_map(|segments| segments.split(':')) {
            let decoded = url_escape::decode(segment);
            if decoded.is_empty() || decoded == "." || decoded == ".." {
                return malformed("path segments must not be empty, '.' or '..'");
            }
            if decoded.contains(['/', '\\', '\0']) {
                return malformed("path segments must not contain '/', '\\' or U+0000");
            }
            if decoded.trim() != decoded {
                return malformed("path segments must not start or end with whitespace");
            }
        }

        Ok(())
    }

    /// Validates that the HTTPS URL points to one of the allowed registries, and not to an IP address.
    fn validate_registry(&self, allowed_registries: &[String]) -> Result<(), DidResolveError> {
        let url = Url::parse(&self.https_url)
            .map_err(|err| DidResolveError::MalformedDid(format!("not a valid URL: {err}")))?;

        // `Url::parse` also recognizes unusual notations of IP addresses, e.g. '0x7f.1' or '2130706433'
        if !matches!(url.host(), Some(Host::Domain(_))) {
            return Err(DidResolveError::MalformedDid(
                "IP addresses are not allowed".to_owned(),
            ));
        }

        // Comparing whole URLs ensures that an entry featuring anything but host and port never matches
        let registry_url = format!("{}/", url.origin().ascii_serialization());
        let is_allowed = allowed_registries.iter().any(|registry| {
            Url::parse(&format!("https://{registry}"))
                .is_ok_and(|allowed_url| allowed_url.as_str() == registry_url)
        });
        if !is_allowed {
            return Err(DidResolveError::InvalidMethodSpecificId(format!(
                "registry is not allowed: {registry_url}"
            )));
        }

        Ok(())
    }

    /// The essential method of [`Did`] implementing *Read (Resolve)* DID method operation for:
    /// - [a `did:tdw` DID](https://identity.foundation/didwebvh/v0.3/#read-resolve) as well as for
    /// - [a `did:webvh` DID](https://identity.foundation/didwebvh/v1.0/#read-resolve)
    ///
    /// In case of error, the available [`DidResolveError`] object features all the detailed
    /// information required to narrow down the root cause.
    ///
    /// A UniFFI-compliant method.
    #[deprecated(since = "2.2.0", note = "please use more potent `resolve_all` instead")]
    #[inline]
    pub fn resolve(&self, did_log: String) -> Result<Arc<DidDoc>, DidResolveError> {
        // may throw did_sidekicks::error::DidResolver
        match self.resolve_all(did_log) {
            Ok(resolve_all) => Ok(Arc::new(resolve_all.get_did_doc_obj())),
            // CAUTION Calling `DidResolveError::from(err)` would be useless here since
            //         DidResolveError already implements From<did_sidekicks::error::DidResolver> trait
            Err(err) => Err(err),
        }
    }

    /// The essential method of [`Did`] implementing *Read (Resolve)* DID method operation for:
    /// - [a `did:tdw` DID](https://identity.foundation/didwebvh/v0.3/#read-resolve) as well as for
    /// - [a `did:webvh` DID](https://identity.foundation/didwebvh/v1.0/#read-resolve)
    ///
    /// In case of error, the available [`DidResolveError`] object features all the detailed
    /// information required to narrow down the root cause.
    ///
    /// Compared to `Did::resolve` method, it delivers some additional information
    /// (the DID processing parameters) used by the `DID Controller`
    /// when publishing the current and subsequent `DID log entries` [`DidDocExtended::get_did_method_parameters`].
    ///
    /// A UniFFI-compliant method.
    #[inline]
    pub fn resolve_all(&self, did_log: String) -> Result<Arc<DidDocExtended>, DidResolveError> {
        // CAUTION Using the Rust ? operator at various places in code below is only possible because os
        //         DidResolveError's implementation of From<did_sidekicks::error::DidResolver> trait
        let did_resolver = self
            .did_method
            .new_did_resolver_impl(self.to_string(), did_log)?;

        Ok(Arc::new(DidDocExtended::new(
            did_resolver.get_did_doc_obj()?,
            did_resolver.collect_did_method_parameters_map()?, // may throw DidResolverError
        )))
    }

    #[inline]
    pub fn as_string(&self) -> String {
        self.to_string()
    }
}

/// This implementation reconstructs the original (textual) DID, regardless of its validity.
impl Display for Did {
    #[inline]
    //#[expect(clippy::min_ident_chars, reason = "..")]
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.parts.join(":"))
    }
}

/// Implementation for a string denoting a DID.
impl TryFrom<String> for Did {
    type Error = DidResolveError;

    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "panic-safe indexing ensured directly in code"
    )]
    fn try_from(value: String) -> Result<Self, Self::Error> {
        // Remove fragment and query from value to support both DIDs and KIDs.
        #[expect(clippy::unwrap_used, reason = "Split always return at least 1 element")]
        let trimmed_value = value.split(['#', '?']).next().unwrap().to_owned();
        let did_split: Vec<String> = trimmed_value.splitn(4, ':').map(str::to_owned).collect();
        if did_split.len() < 4 {
            return Err(DidResolveError::MalformedDid(trimmed_value));
        }

        // CAUTION At this point, using indexing is panic-safe (thanks to the previous check above)
        if did_split[0] != Self::DID {
            return Err(DidResolveError::DidNotSupported(trimmed_value));
        }

        let did_method = DidMethod::try_from(trimmed_value)?;

        Ok(Self {
            parts: did_split,
            scid: did_method.get_scid(),
            https_url: did_method.get_https_url(),
            did_method,
        })
    }
}

/// Constructs a DID from an absolute kid.
#[inline]
pub fn get_did_from_absolute_kid(absolute_kid: String) -> Result<Arc<Did>, DidResolveError> {
    // Split the incoming string at the first '#' (https://www.w3.org/TR/did-1.0/#dfn-did-fragments)
    let split_kid: Vec<&str> = absolute_kid.split("#").collect();
    if split_kid.len() != 2 {
        return Err(DidResolveError::MalformedDid(
            "expected DID with fragment".into(),
        ));
    }

    // CAUTION direct array access is safe due to above length check
    #[expect(clippy::indexing_slicing, reason = "size checked in code above")]
    let did = split_kid[0];
    #[expect(clippy::indexing_slicing, reason = "size checked in code above")]
    let fragment = split_kid[1];

    // Validate DID fragment (allowed characters are the same as in URI fragment: https://www.rfc-editor.org/rfc/rfc3986#section-3.5)
    if FRAGMENT_REGEX.captures(fragment).is_none() {
        return Err(DidResolveError::MalformedDid(
            "fragment contains invalid characters".into(),
        ));
    }

    // Validate the DID
    Did::try_from(did.to_owned()).map(Arc::new)
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "unwrap calls are panic-safe as long as test case setup is correct"
)]
#[expect(
    clippy::panic,
    reason = "no panic expected as long as test case setup is correct"
)]
mod tests {
    use crate::did::get_did_from_absolute_kid;

    use super::DidResolveErrorKind;
    use super::{Did, DidMethod};
    use rstest::rstest;
    use std::fs;
    use std::path::Path;

    #[rstest]
    // CAUTION A did_tdw (param #2) MUST match the one residing in did_log_raw_filepath (param #1)
    #[case(
        "test_data/tdw/did.jsonl",
        "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/tdw/did_without_controller.jsonl",
        "did:tdw:QmYD2gdyU1opYus5bJSoJr4c78mgctJnGHRsgqPv9NoLBh:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/webvh/did.jsonl",
        "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/webvh/did_without_controller.jsonl",
        "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    #[case(
        "test_data/webvh/did_jsonwebkey.jsonl",
        "did:webvh:QmWgs2AuiCu8pUYYoZUCKuXUx2dSAKWtuKMnmzvHBpAsUZ:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    fn test_resolve_did_log_from_file(#[case] did_log_raw_filepath: String, #[case] did: String) {
        let did_obj = Did::new(did.to_owned()).unwrap(); // panic-safe unwrap call (as long as #case setup is correct)

        let did_log_raw_res = fs::read_to_string(Path::new(&did_log_raw_filepath));
        assert!(did_log_raw_res.is_ok());
        let did_log_raw = did_log_raw_res.unwrap();

        let res = did_obj.resolve_all(did_log_raw);

        assert!(res.is_ok(), "ERROR: {:?}", res.err().unwrap());
        let did_doc = res.unwrap().get_did_doc_obj(); // panic-safe unwrap call (see the previous line)
        assert_eq!(did_doc.id, did);

        //assert_eq!(did_doc.get_id(), did.to_string()); // assuming the Display trait is implemented accordingly for DID struct
        assert!(did_obj.to_string().contains(did_doc.get_id().as_str())); // assuming the Display trait is implemented accordingly for DID struct
        assert!(!did_doc.get_verification_method().is_empty());
        assert!(!did_doc.get_authentication().is_empty());
    }

    #[rstest]
    #[case("did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        r#"["1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","2025-05-31T14:36:53Z",{"method":"did:tdw:0.3","scid":"QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7","updateKeys":["z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8"],"portable":false},{"value":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/jwk/v1"],"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","authentication":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01"],"assertionMethod":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01"],"verificationMethod":[{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4","y":"ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g","kid":"auth-key-01"}},{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY","y":"vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4","kid":"assert-key-01"}}]}},[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-05-31T14:36:53Z","verificationMethod":"did:key:z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8#z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8","proofPurpose":"authentication","challenge":"1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","proofValue":"z2JthfEzDiUejxU5ug2MLGJNykDUWPzYGAHDHCUgp25n4cyq3kJwXdJV4QoviFUJwxfT3dbbWY7GPpANz9uq2KTRL"}]]
["2-QmVA5UuLakpdb7yW32Ay1WW1PC1WPRtFNsn86vf1de9djE","2025-05-31T14:36:53Z",{},{"value":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/jwk/v1"],"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","authentication":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4","y":"ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g"}},{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY","y":"vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4"}}]}},[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-05-31T14:36:53Z","verificationMethod":"did:key:z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8#z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8","proofPurpose":"authentication","challenge":"2-QmVA5UuLakpdb7yW32Ay1WW1PC1WPRtFNsn86vf1de9djE","proofValue":"zVjuRUjoWM2aFiFDqqQqtQ6J4Zg4AL3qvoa1oJSFh22TMGUVErtE4XJKNPa8Xr1XXs5nPiqWPYsNC4dzSvdvPd5G"}]]
"#)]
    // Fragment and query at the end of the did
    #[case("did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085?query=foo#fragment",
        r#"["1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","2025-05-31T14:36:53Z",{"method":"did:tdw:0.3","scid":"QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7","updateKeys":["z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8"],"portable":false},{"value":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/jwk/v1"],"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","authentication":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01"],"assertionMethod":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01"],"verificationMethod":[{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4","y":"ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g","kid":"auth-key-01"}},{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY","y":"vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4","kid":"assert-key-01"}}]}},[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-05-31T14:36:53Z","verificationMethod":"did:key:z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8#z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8","proofPurpose":"authentication","challenge":"1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","proofValue":"z2JthfEzDiUejxU5ug2MLGJNykDUWPzYGAHDHCUgp25n4cyq3kJwXdJV4QoviFUJwxfT3dbbWY7GPpANz9uq2KTRL"}]]
"#)]
    #[case("did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com",
        r#"{ "versionId": "1-QmQNjSbRroDtnctDN57Fjvd4e5jYHWVTgMZpzJiTbPfQ5K", "versionTime": "2025-08-06T08:55:01Z", "parameters": { "method": "did:webvh:1.0", "scid": "QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX", "updateKeys": [ "z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ" ], "portable": false }, "state": { "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ], "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com", "authentication": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01" ], "assertionMethod": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01" ], "verificationMethod": [ { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "5d-hJaS_UKIU1c05hEBhZa8Xkj_AqBDmqico_PSrRfU", "y": "TK5YKD_osEaVrDBnah-jUDXI27yqFVIo6ZYTfWp-NbY", "kid": "auth-key-01" } }, { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "7jWgolr5tQIUIGp9sDaB0clAiXcFwVYXUhEiXXLkmKg", "y": "NYGIxi2VGEv2OL_WqzVOd_VKjOQbl1kaERYbpAjWo58", "kid": "assert-key-01" } } ] }, "proof": [ { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2025-08-13T05:43:17Z", "verificationMethod": "did:key:z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ#z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ", "proofPurpose": "assertionMethod", "proofValue": "z3L7j2siRiZ4zziQQmRqLY5qH2RfVz6VTC5gbDE6vntw1De5Ej5DNR3wDU6m9KRiUYPm9o8P89yMzNk5EhWVTo4Tn" } ] }
{ "versionId": "2-QmYkDQ83oPnBqyUEjdUdZZCc8VjQY7aE5BikRaa8cZAxVS", "versionTime": "2025-08-13T08:46:50Z", "parameters": {}, "state": { "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ], "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com", "authentication": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01" ], "assertionMethod": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01" ], "verificationMethod": [ { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "kid": "auth-key-01", "x": "Ow_aAo2hbAYgEhKAOeu3TYO8bbKOxgJ2gndk46AaXF0", "y": "hdVPThXbmadBl3L5HaYjiz8ewIAve4VHqOgs98MdV5M" } }, { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "kid": "assert-key-02", "x": "oZq9zqDbbYfRV9gdXbLJaaKWF9G27P4CQfTEyC1aT0I", "y": "QS-uHvmj1mVLB5zJtnwTyWYRZIML4RzvCf4qOrsqfWQ" } } ] }, "proof": [ { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2025-08-13T09:02:55Z", "verificationMethod": "did:key:z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ#z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ", "proofPurpose": "assertionMethod", "proofValue": "z2tZe9tFzyTKWRX7NEpf3ARRs7yZqu5Kq8jzr5qzzffeN9FeJPzmKs6Jb1TMNfpn8Nar6WEfifvMT5SVWozJruTwD" } ] }
"#)]
    fn test_resolve_all_ok(#[case] did: String, #[case] did_log_raw: String) {
        let did_obj = Did::new(did.to_owned()).unwrap(); // panic-safe unwrap call (as long as #case setup is correct)

        assert!(did_obj.get_method() != DidMethod::UNKNOWN);

        let did_doc = did_obj.resolve_all(did_log_raw).unwrap();
        assert!(did.starts_with(&did_doc.get_did_doc().get_id()));

        let params = did_doc.get_did_method_parameters();
        assert!(!params.is_empty());
        assert!(params.contains_key("method"));
        assert!(params.get_key_value("method").is_some_and(|param| {
            param.1.get_name() == "method"
                && param.1.is_string()
                && param
                    .1
                    .get_string_value()
                    .unwrap()
                    .starts_with(format!("{}:", Did::DID).as_str())
        }));
        assert!(params.contains_key("scid"));
        assert!(params.get_key_value("scid").is_some_and(|param| {
            param.1.get_name() == "scid"
                && param.1.is_string()
                && !param.1.get_string_value().unwrap().is_empty()
                && !param.1.get_string_value().unwrap().len() > 32
        }));
        assert!(params.contains_key("updateKeys"));
        assert!(params.get_key_value("updateKeys").is_some_and(|param| {
            param.1.get_name() == "updateKeys"
                && param.1.is_array()
                && param.1.is_string_array()
                && !param.1.is_empty_array()
                && param.1.get_string_array_value().is_some()
                && !param.1.get_string_array_value().unwrap().is_empty()
                && param.1.get_string_array_value().unwrap().len() == 1
                && param
                    .1
                    .get_string_array_value()
                    .unwrap()
                    .iter()
                    .all(|val| val.len() > 32)
                && param
                    .1
                    .get_string_array_value()
                    .unwrap()
                    .iter()
                    .all(|val| val.starts_with("z"))
        }));

        if params.contains_key("nextKeyHashes") {
            assert!(params.get_key_value("nextKeyHashes").is_some_and(|param| {
                param.1.get_name() == "nextKeyHashes" && param.1.is_array()
            }));
        }
    }

    #[rstest]
    // https://raw.githubusercontent.com/affinidi/affinidi-tdk-rs/refs/tags/did-webvh-v0.1.7/crates/affinidi-did-resolver/affinidi-did-resolver-methods/did-webvh/tests/test_vectors/first_log_entry_verify_tampered.jsonl
    #[case("did:webvh:QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia:localhost%3A8000",
        r#"{"versionId":"1-QmRiFdWdyckg8HETNgZWEXP3LGhEZD9pJBVqFRCRWpUrKh","versionTime":"2025-07-09T21:32:16Z","parameters":{"method":"did:webvh:1.0","scid":"QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia","updateKeys":["z6Mkg7jJzawE4bCvZ4bNEcXCv77gQb6cWoKS7vR6WvZC91YR"],"portable":false,"nextKeyHashes":["QmUSYM6seDvKtYpSEsr7Y5bmM5owYVGV3EhZ5BCUexrAcR"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1","https://www.w3.org/ns/cid/v1"],"assertionMethod":["did:webvh:QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia:localhost%3A8000#key-0"],"authentication":["did:webvh:QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia:localhost%3A8000#key-0"],"capabilityDelegation":[],"capabilityInvocation":[],"id":"did:webvh:QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia:localhost%3A8000","keyAgreement":["did:webvh:QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia:localhost%3A8000#key-0"],"service":[],"verificationMethod":[{"controller":"did:webvh:QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia:localhost%3A8000","id":"did:webvh:QmP7NForSYfNsLYSibwCNLv46NeHR8e8JNW4BgMDhB5qia:localhost%3A8000#key-0","publicKeyMultibase":"z6MkizY3BLE8VwADPdzuhRcsTVDnakfGRNMjWxhk1WJYTjRg","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-09T21:32:15Z","verificationMethod":"did:key:z6Mkg7jJzawE4bCvZ4bNEcXCv77gQb6cWoKS7vR6WvZC91YR#z6Mkg7jJzawE4bCvZ4bNEcXCv77gQb6cWoKS7vR6WvZC91YR","proofPurpose":"assertionMethod","proofValue":"z64Ney14a8BVM5XWQ9qHchnmNH2EKwsRpp7y972sxoGc84mDu56Vq8pJHpymZPpcPmcrDPtqKJs1CkapXxc14ZGeM"}]}
"#, "Genesis entry has invalid SCID"
    )]
    fn test_resolve_affinidi_invalid_test_vectors(
        #[case] did: String,
        #[case] did_log_raw: String,
        #[case] error_message_contains: String,
    ) {
        let did_obj = Did::new(did).unwrap(); // panic-safe unwrap call (as long as #case setup is correct)

        let did_doc = did_obj.resolve_all(did_log_raw);
        assert!(did_doc.is_err());
        let err = did_doc.err().unwrap();
        assert_eq!(
            DidResolveErrorKind::InvalidDataIntegrityProof,
            err.kind(),
            "ERROR: {:?}",
            err
        );
        assert!(
            err.to_string().contains(&error_message_contains),
            "ERROR: {:?}",
            err
        );
    }

    #[rstest]
    #[case(
        "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        r#"["Invalid Log"]"#,
        "The supplied DID document is invalid or contains an argument which isn't part of the did specification/recommendation"
    )]
    #[case(
        "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com",
        "{}",
        "The supplied DID document is invalid or contains an argument which isn't part of the did specification/recommendation"
    )]
    #[case("did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        r#"{ "versionId": "1-QmQNjSbRroDtnctDN57Fjvd4e5jYHWVTgMZpzJiTbPfQ5K", "versionTime": "2025-08-06T08:55:01Z", "parameters": { "method": "did:webvh:1.0", "scid": "QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX", "updateKeys": [ "z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ" ], "portable": false }, "state": { "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ], "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com", "authentication": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01" ], "assertionMethod": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01" ], "verificationMethod": [ { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "5d-hJaS_UKIU1c05hEBhZa8Xkj_AqBDmqico_PSrRfU", "y": "TK5YKD_osEaVrDBnah-jUDXI27yqFVIo6ZYTfWp-NbY", "kid": "auth-key-01" } }, { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "7jWgolr5tQIUIGp9sDaB0clAiXcFwVYXUhEiXXLkmKg", "y": "NYGIxi2VGEv2OL_WqzVOd_VKjOQbl1kaERYbpAjWo58", "kid": "assert-key-01" } } ] }, "proof": [ { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2025-08-13T05:43:17Z", "verificationMethod": "did:key:z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ#z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ", "proofPurpose": "assertionMethod", "proofValue": "z3L7j2siRiZ4zziQQmRqLY5qH2RfVz6VTC5gbDE6vntw1De5Ej5DNR3wDU6m9KRiUYPm9o8P89yMzNk5EhWVTo4Tn" } ] }
{ "versionId": "2-QmYkDQ83oPnBqyUEjdUdZZCc8VjQY7aE5BikRaa8cZAxVS", "versionTime": "2025-08-13T08:46:50Z", "parameters": {}, "state": { "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ], "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com", "authentication": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01" ], "assertionMethod": [ "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01" ], "verificationMethod": [ { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#auth-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "kid": "auth-key-01", "x": "Ow_aAo2hbAYgEhKAOeu3TYO8bbKOxgJ2gndk46AaXF0", "y": "hdVPThXbmadBl3L5HaYjiz8ewIAve4VHqOgs98MdV5M" } }, { "id": "did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com#assert-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "kid": "assert-key-02", "x": "oZq9zqDbbYfRV9gdXbLJaaKWF9G27P4CQfTEyC1aT0I", "y": "QS-uHvmj1mVLB5zJtnwTyWYRZIML4RzvCf4qOrsqfWQ" } } ] }, "proof": [ { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2025-08-13T09:02:55Z", "verificationMethod": "did:key:z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ#z6MkkkjG6shmZk6D2ghgDbpJQHD4xvpZhzYiWSLKDeznibiJ", "proofPurpose": "assertionMethod", "proofValue": "z2tZe9tFzyTKWRX7NEpf3ARRs7yZqu5Kq8jzr5qzzffeN9FeJPzmKs6Jb1TMNfpn8Nar6WEfifvMT5SVWozJruTwD" } ] }
"#, "The supplied DID document is invalid or contains an argument which isn't part of the did specification/recommendation"
    )]
    #[case("did:webvh:QmYPmKXuvwHeVF8zWdcMvU3UNksUZnR5kUJbhDjEjbZYvX:example.com",
        r#"["1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","2025-05-31T14:36:53Z",{"method":"did:tdw:0.3","scid":"QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7","updateKeys":["z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8"],"portable":false},{"value":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/jwk/v1"],"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","authentication":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01"],"assertionMethod":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01"],"verificationMethod":[{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4","y":"ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g","kid":"auth-key-01"}},{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY","y":"vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4","kid":"assert-key-01"}}]}},[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-05-31T14:36:53Z","verificationMethod":"did:key:z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8#z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8","proofPurpose":"authentication","challenge":"1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","proofValue":"z2JthfEzDiUejxU5ug2MLGJNykDUWPzYGAHDHCUgp25n4cyq3kJwXdJV4QoviFUJwxfT3dbbWY7GPpANz9uq2KTRL"}]]
["2-QmVA5UuLakpdb7yW32Ay1WW1PC1WPRtFNsn86vf1de9djE","2025-05-31T14:36:53Z",{},{"value":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/jwk/v1"],"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","authentication":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01"],"assertionMethod":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01"],"verificationMethod":[{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-auth-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-auth-key-01","x":"cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4","y":"ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g"}},{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#my-assert-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","kid":"my-assert-key-01","x":"IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY","y":"vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4"}}]}},[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-05-31T14:36:53Z","verificationMethod":"did:key:z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8#z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8","proofPurpose":"authentication","challenge":"2-QmVA5UuLakpdb7yW32Ay1WW1PC1WPRtFNsn86vf1de9djE","proofValue":"zVjuRUjoWM2aFiFDqqQqtQ6J4Zg4AL3qvoa1oJSFh22TMGUVErtE4XJKNPa8Xr1XXs5nPiqWPYsNC4dzSvdvPd5G"}]]
"#, "The supplied DID document is invalid or contains an argument which isn't part of the did specification/recommendation"
    )]
    #[case("did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com",
        r#"{"versionId":"1-QmRcTkQp71GPHKnyJSyFfkqdCxrbHxARexy76Svv9TDAVk","versionTime":"2026-07-13T06:40:01Z","parameters":{"method":"did:webvh:1.0","scid":"QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk","updateKeys":["z6MkijdrH5erRb4p6aCYdoHguQ6vYku2XvrkuZdtcZH1xPhP"],"portable":false},"state":{"id":"did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com","profile_version":"swiss-profile-anchor:1.0.0","authentication":["did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com#auth-key-01"],"assertionMethod":["did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com#assert-key-01"],"verificationMethod":[{"id":"did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com#auth-key-01","controller":"did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"zX_WKLweBJnPpYOMUvk5w9oiA3XIMULhlUXLvbPsk08","y":"VUmvj5f9t1PxbigFwEWwRtumXXwZ3drNyqJ2RirQ29A","kid":"auth-key-01"}},{"id":"did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com#assert-key-01","controller":"did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"p9OWd9oYLBx-_99fPOTMwjHv3fiCowVaWpsv7GvkMoI","y":"vlDyU3L4FUGf1TU7va9kRPiW-6Wnq6nKVTSsWKfdlJ0","kid":"assert-key-01"}}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-07-13T06:40:01Z","verificationMethod":"did:key:z6MkijdrH5erRb4p6aCYdoHguQ6vYku2XvrkuZdtcZH1xPhP#z6MkijdrH5erRb4p6aCYdoHguQ6vYku2XvrkuZdtcZH1xPhP","proofPurpose":"assertionMethod","proofValue":"z3QrektdoBGWVjtdduaigqWKDg2m7C65Qw88RdCeNXGUk5bX8EB2xH1CHYJMEWufVB24cTuqWF9dGDNGjxBN8XrNb"}]}                                                                                                                      
{"versionId":"2-QmSBqDfp1NPf3FjTQ8Q6MoPtnPYicvHtfopRNYFED8umuH","versionTime":"2026-07-13T06:40:33Z","parameters":{"deactivated":true,"updateKeys":[]},"state":{"id":"did:webvh:QmPaemS7uJP5XfHNUtkpUThPWN6XLSG9PAEAWA8vbjVrjk:example.com","profile_version":"swiss-profile-anchor:1.0.0"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-07-13T06:40:33Z","verificationMethod":"did:key:z6MkijdrH5erRb4p6aCYdoHguQ6vYku2XvrkuZdtcZH1xPhP#z6MkijdrH5erRb4p6aCYdoHguQ6vYku2XvrkuZdtcZH1xPhP","proofPurpose":"assertionMethod","proofValue":"z5vap5uGrJnceurFMeYoE4fvs6EmfDhwfVw1X5p7ewtMsRDSTr711u1yfCDNZVy4H82FGxrEdhhSXVARf6SyKmjLG"}]} 
"#, "Document has been deactivated"
    )]
    #[case("did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com",
    r#"{"versionId":"1-QmNxcdkcQR7sigXDhcS3HG26hJ4rugR7hRxkARXGLQ1Kcq","versionTime":"2026-02-26T21:03:18Z","parameters": {"method":"did:webvh:1.0","scid":"QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U","updateKeys":["z6MkiSvDtnFU4JiD4KXCyWiyHqXMvDwTQCmKJhEjEnynVXVZ"],"nextKeyHashes":["QmSW19VZLEQKtwyWeNMthVU4g5HwkvT4fXqhAYiPMsqxtY"],"portable":false} ,"state":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],"id":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com","verificationMethod":[ {"id":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com#key-1","type":"Multikey","controller":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com","publicKeyMultibase":"z6MkiSvDtnFU4JiD4KXCyWiyHqXMvDwTQCmKJhEjEnynVXVZ"} ],"authentication":["did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com#key-1"]},"proof":[ {"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-02-26T21:03:18Z","verificationMethod":"did:key:z6MkiSvDtnFU4JiD4KXCyWiyHqXMvDwTQCmKJhEjEnynVXVZ#z6MkiSvDtnFU4JiD4KXCyWiyHqXMvDwTQCmKJhEjEnynVXVZ","proofPurpose":"authentication","proofValue":"z4aaF7BTdrkEinWEKhKDQJ9cJcdC7H8TiR14ZSupeLXPhdGvbK2cS8wu4EpGivUHoWCRyNCbd2H6B8zGuZAAtopF8"} ]}
{"versionId":"2-QmRhAkDuXM1JfvzXEzmA53awTu43dZoa2z96wBWSAYEKBb","versionTime":"2026-02-26T21:03:18Z","parameters": {"method":"did:webvh:1.0","scid":"QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U","nextKeyHashes":["QmSW19VZLEQKtwyWeNMthVU4g5HwkvT4fXqhAYiPMsqxtY"],"updateKeys":["z6Mkh4HTPxDfpdhvYqmQsdbVMMjRNNK5E8zVN4KBxV8Rc3zn"]} ,"state":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],"id":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com","verificationMethod":[ {"id":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com#key-1","type":"Multikey","controller":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com","publicKeyMultibase":"z6Mks6KhWXNfyZmdHrTY7aibRvs7oQqE1GEvd48PCh92nDH6"} ],"authentication":["did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com#key-1"]},"proof":[ {"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-02-26T21:03:18Z","verificationMethod":"did:key:z6Mkh4HTPxDfpdhvYqmQsdbVMMjRNNK5E8zVN4KBxV8Rc3zn#z6Mkh4HTPxDfpdhvYqmQsdbVMMjRNNK5E8zVN4KBxV8Rc3zn","proofPurpose":"authentication","proofValue":"z62EgAWHXv5VT6KJ98mSQcaX4qAkshibaSFXBmGAFnip85FGkow4kskCpS7uRBxR2HjQiwuViabvAoFaer7tiZmVN"} ]}
{"versionId":"3-QmST6UZPpR348CEvHNQF5ooG4ZEM8JMq2Anah7wpW9USjq","versionTime":"2026-02-26T21:03:18Z","parameters": {"method":"did:webvh:1.0","scid":"QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U","nextKeyHashes":[],"updateKeys":["z6Mkh4HTPxDfpdhvYqmQsdbVMMjRNNK5E8zVN4KBxV8Rc3zn"]} ,"state":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],"id":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com","verificationMethod":[ {"id":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com#key-1","type":"Multikey","controller":"did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com","publicKeyMultibase":"z6Mks6KhWXNfyZmdHrTY7aibRvs7oQqE1GEvd48PCh92nDH6"} ],"authentication":["did:webvh:QmZrdgHX4aVrUyvhMiwo3eHhybxsKEosj3kd9LVpMSCt3U:example.com#key-1"]},"proof":[ {"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-02-26T21:03:18Z","verificationMethod":"did:key:z6Mkh4HTPxDfpdhvYqmQsdbVMMjRNNK5E8zVN4KBxV8Rc3zn#z6Mkh4HTPxDfpdhvYqmQsdbVMMjRNNK5E8zVN4KBxV8Rc3zn","proofPurpose":"authentication","proofValue":"z28bvzDwShZQnKXtP9193cmx9sw5B1S4u89fkLtvZ1yHjFt89afuGT5TifMkQxFfZ6wXiLcxMrorxERxnpfXMGfFd"} ]}
"#, "must be 'JsonWebKey' or"
    )]
    // 2nd entry has same did doc, but different parameters. Reuses old proof.
    #[case("did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
    r#"["1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","2025-05-31T14:36:53Z",{"method":"did:tdw:0.3","scid":"QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7","updateKeys":["z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8"],"portable":false},{"value":{"@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/jwk/v1"],"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","authentication":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01"],"assertionMethod":["did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01"],"verificationMethod":[{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4","y":"ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g","kid":"auth-key-01"}},{"id":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01","controller":"did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085","type":"JsonWebKey2020","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY","y":"vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4","kid":"assert-key-01"}}]}},[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-05-31T14:36:53Z","verificationMethod":"did:key:z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8#z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8","proofPurpose":"authentication","challenge":"1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV","proofValue":"z2JthfEzDiUejxU5ug2MLGJNykDUWPzYGAHDHCUgp25n4cyq3kJwXdJV4QoviFUJwxfT3dbbWY7GPpANz9uq2KTRL"}]]
[ "2-QmY5Wq8oZqVQ3LArBZajAC5Bp6KwrLzsJe7D6B6E5MEpaL", "2025-05-31T14:36:53Z", { "updateKeys": [ "z6MkpGZULZQdxiEuHvb26979gp1CzfqA3MJz61sXBFhoBkpj" ] }, { "value": { "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ], "id": "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085", "authentication": [ "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01" ], "assertionMethod": [ "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01" ], "verificationMethod": [ { "id": "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01", "controller": "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "cMuIogOIny4VcE92-KK4Y9AuwSmCX3Ot8MY80aRz__4", "y": "ln1g0wrq0IKT3D_GjnBmZhA_tbqlG5p7-7OCk-xMC1g", "kid": "auth-key-01" } }, { "id": "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01", "controller": "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "IXXoOILwuY2Z-e3md2vazPghS3cGJEJt8DY7Xcc28NY", "y": "vyyaOaGu6ck1uEYjFChLu-cHCoxJ71L8UCQn3mM8xn4", "kid": "assert-key-01" } } ] } }, [ { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2025-05-31T14:36:53Z", "verificationMethod": "did:key:z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8#z6Mkvk4RpEvivSnpEp6zyVW7x3WpLVLs38iAYGFdXvbUJSz8", "proofPurpose": "authentication", "challenge": "1-QmdFXCA7RgH2NszV3WgnbemHqLxpXeE66FswLjpTC2hcvV", "proofValue": "z2JthfEzDiUejxU5ug2MLGJNykDUWPzYGAHDHCUgp25n4cyq3kJwXdJV4QoviFUJwxfT3dbbWY7GPpANz9uq2KTRL" } ] ]
"#, "NOT match current version id")]
    // 2nd entry has same did doc, but different parameters. Reuses old proof.
    #[case("did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
    r#"{ "versionId": "1-QmcKguBa4nUiUqEmc8iqLUGAm8iWQsa95PgkTVg1krBHGY", "versionTime": "2025-08-19T10:22:47Z", "parameters": { "method": "did:webvh:1.0", "scid": "QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy", "updateKeys": [ "z6MkpGZULZQdxiEuHvb26979gp1CzfqA3MJz61sXBFhoBkpj" ], "portable": false }, "state": { "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ], "id": "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085", "authentication": [ "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01" ], "assertionMethod": [ "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01" ], "verificationMethod": [ { "id": "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "4YF5Uwoer2cQw-jMZI9VjzF3v9eoLRDo45gb7cCaOMc", "y": "bRmtFg_NiaGZtLl-9snXKW6ZDifSiRTeTgLiguJXCOc", "kid": "auth-key-01" } }, { "id": "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "OqySiIDlP_OzFkOO3wvnWtjVYsPdc_u1q8vr1DHlouA", "y": "i0o3elG8YlP6AkPqHicIvMgmQfZ99ZWRLSYfcpTPi1A", "kid": "assert-key-01" } } ] }, "proof": [ { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2025-08-19T10:22:47Z", "verificationMethod": "did:key:z6MkpGZULZQdxiEuHvb26979gp1CzfqA3MJz61sXBFhoBkpj#z6MkpGZULZQdxiEuHvb26979gp1CzfqA3MJz61sXBFhoBkpj", "proofPurpose": "assertionMethod", "proofValue": "zau6HS96woyYY5o157TA6QoSaN3CTQXVNtbN69H11ApnFa7MsVak1SmupHAmepfzfTpJ6sTPV8GZZY7MCcgiBsnD" } ] }
{ "versionId": "2-QmTJ6W7GzyEFbrgcsZm12bbRMk8vJY56JfN5LwoCCNpYKu", "versionTime": "2025-08-19T10:22:47Z", "parameters": { "updateKeys": [ "z6MkiSvDtnFU4JiD4KXCyWiyHqXMvDwTQCmKJhEjEnynVXVZ" ] }, "state": { "@context": [ "https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1" ], "id": "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085", "authentication": [ "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01" ], "assertionMethod": [ "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01" ], "verificationMethod": [ { "id": "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#auth-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "4YF5Uwoer2cQw-jMZI9VjzF3v9eoLRDo45gb7cCaOMc", "y": "bRmtFg_NiaGZtLl-9snXKW6ZDifSiRTeTgLiguJXCOc", "kid": "auth-key-01" } }, { "id": "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085#assert-key-01", "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "OqySiIDlP_OzFkOO3wvnWtjVYsPdc_u1q8vr1DHlouA", "y": "i0o3elG8YlP6AkPqHicIvMgmQfZ99ZWRLSYfcpTPi1A", "kid": "assert-key-01" } } ] }, "proof": [ { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2025-08-19T10:22:47Z", "verificationMethod": "did:key:z6MkpGZULZQdxiEuHvb26979gp1CzfqA3MJz61sXBFhoBkpj#z6MkpGZULZQdxiEuHvb26979gp1CzfqA3MJz61sXBFhoBkpj", "proofPurpose": "assertionMethod", "proofValue": "zau6HS96woyYY5o157TA6QoSaN3CTQXVNtbN69H11ApnFa7MsVak1SmupHAmepfzfTpJ6sTPV8GZZY7MCcgiBsnD" } ] }
"#, "Verification equation was not satisfied")]
    fn test_resolve_invalid_did_log(
        #[case] did: String,
        #[case] did_log_raw: String,
        #[case] error_message: String,
    ) {
        let did_obj = Did::new(did).unwrap(); // panic-safe unwrap call (as long as #case setup is correct)

        let result = did_obj.resolve_all(did_log_raw);
        assert!(result.is_err());
        let err = result.err().unwrap();
        assert!(err.to_string().contains(&error_message), "ERROR: {:?}", err);
    }

    #[rstest]
    #[case(
        "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085"
    )]
    fn test_resolve_invalid_did_log_with_no_entries(#[case] did: String) {
        let did_obj = Did::new(did).unwrap(); // panic-safe unwrap call (as long as #case setup is correct)

        let res = did_obj.resolve_all(String::new()); // empty string
        assert!(res.is_err(), "ERROR: {:?}", res.err().unwrap());
        assert_eq!(
            res.unwrap_err().kind(),
            DidResolveErrorKind::DeserializationFailed
        ); // panic-safe unwrap call (see the previous line)
    }

    #[rstest]
    // CAUTION A did_tdw (param #2) MUST match the one residing in did_log_raw_filepath (param #1)
    #[case(
        "test_data/tdw/non_incremented_version_did.jsonl",
        "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        DidResolveErrorKind::DeserializationFailed
    )]
    #[case(
        "test_data/tdw/unordered_did.jsonl",
        "did:tdw:QmPsui8ffosRTxUBP8vJoejauqEUGvhmWe77BNo1StgLk7:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        DidResolveErrorKind::DeserializationFailed
    )]
    #[case(
        "test_data/webvh/non_incremented_version_did.jsonl",
        "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        DidResolveErrorKind::InvalidDidLog
    )]
    #[case(
        "test_data/webvh/unordered_did.jsonl",
        "did:webvh:QmT4kPBFsHpJKvvvxgFUYxnSGPMeaQy1HWwyXMHj8NjLuy:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        DidResolveErrorKind::InvalidDidLog
    )]
    fn test_resolve_invalid_did_log_non_incremented_version(
        #[case] did_log_raw_filepath: String,
        #[case] did: String,
        #[case] kind: DidResolveErrorKind,
    ) {
        let did_log_raw_res = fs::read_to_string(Path::new(&did_log_raw_filepath));
        assert!(did_log_raw_res.is_ok());
        let did_log_raw = did_log_raw_res.unwrap(); // panic-safe unwrap call (see the previous line)

        let resolve_all_res = Did::new(did).unwrap().resolve_all(did_log_raw); // panic-safe unwrap call (as long as #case setup is correct)
        assert!(resolve_all_res.is_err());
        let err = resolve_all_res.unwrap_err(); // panic-safe unwrap call (see the previous line)
        assert_eq!(err.kind(), kind);
        assert!(err.to_string().contains("versionId"), "ERROR: {:?}", err);
    }

    #[rstest]
    #[case("did:jwk:did_method_not_yet_supported:my_domain")]
    #[case("did:web:did_method_not_yet_supported:my_domain")]
    #[case("did:XYZ:did_method_does_not_exist_at_all:my_domain")]
    fn test_did_not_supported(#[case] did: String) {
        let did_obj_res = Did::new(did);
        assert!(did_obj_res.is_err());
        assert_eq!(
            did_obj_res.unwrap_err().kind(), // panic-safe unwrap call (see the previous line)
            DidResolveErrorKind::DidNotSupported
        );
    }

    #[rstest]
    #[case("did:tdw:QMySCID:domain",
        DidMethod::TDW{
            scid: String::from("QMySCID"),
            https_url: String::from("https://domain/.well-known/did.jsonl")
            }
    )]
    #[case("did:tdw:QMySCID:domain:path",
        DidMethod::TDW{
            scid: String::from("QMySCID"), 
            https_url: String::from("https://domain/path/did.jsonl")
            }
    )]
    #[case("did:tdw:Q24hsDDvpZHmUyNwXWgy36jhB6SFMLT2Aq7HWmZSk6XyZaM7qJNPNYthtRwtz84GHX3Bui3ZSVCcrG8KvGracfbhC:127.0.0.1%3A52788:123456789",
        DidMethod::TDW{
            scid: String::from("Q24hsDDvpZHmUyNwXWgy36jhB6SFMLT2Aq7HWmZSk6XyZaM7qJNPNYthtRwtz84GHX3Bui3ZSVCcrG8KvGracfbhC"), 
            https_url: String::from("https://127.0.0.1:52788/123456789/did.jsonl")
            }
    )]
    #[case("did:webvh:QMySCID:domain",
        DidMethod::WEBVH{
            scid: String::from("QMySCID"), 
            https_url: String::from("https://domain/.well-known/did.jsonl")
            }
    )]
    #[case("did:webvh:QMySCID:domain:path",
        DidMethod::WEBVH{
            scid: String::from("QMySCID"), 
            https_url: String::from( "https://domain/path/did.jsonl")
            }
    )]
    #[case("did:webvh:QmSPEpPcSwb3fegq8YE8zotcPEgzHrSFyTJJDAzPo2CYBp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:18fa7c77-9dd1-4e20-a147-fb1bec146085",
        DidMethod::WEBVH{
            scid: String::from("QmSPEpPcSwb3fegq8YE8zotcPEgzHrSFyTJJDAzPo2CYBp"), 
            https_url: String::from( "https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/18fa7c77-9dd1-4e20-a147-fb1bec146085/did.jsonl")
            }
    )]
    fn test_did_ok(#[case] did: String, #[case] expected_method: DidMethod) {
        let did_obj_res = Did::new(did); // no errors expected here (as long as #case setup is correct)

        assert!(did_obj_res.is_ok());
        let did_obj = did_obj_res.unwrap(); // panic-safe unwrap call (see the previous line)

        let url = did_obj.get_https_url();
        assert!(!url.is_empty());
        assert!(url.starts_with("https://"));

        let method = did_obj.get_method();
        assert_ne!(method, DidMethod::UNKNOWN); // anything but this
        assert_eq!(method, expected_method);
    }

    #[rstest]
    #[case("did:tdw:malformed::::::")]
    #[case("did:tdw:malformed")]
    #[case("did:tdw:identifier#key01")]
    #[case("did:webvh:malformed::::::")]
    #[case("did:webvh:malformed")]
    #[case("did:webvh:identifier#key01")]
    fn test_did_malformed(#[case] did: String) {
        let did_obj_res = Did::new(did); // error is EXPECTED here

        assert!(did_obj_res.is_err());
        assert_eq!(
            did_obj_res.unwrap_err().kind(), // panic-safe unwrap call (see the previous line)
            DidResolveErrorKind::MalformedDid
        );
    }

    #[rstest]
    #[case(
        "did:webvh:QmSPEpPcSwb3fegq8YE8zotcPEgzHrSFyTJJDAzPo2CYBp:example.org:test#assert-key01",
        true
    )] // valid did webvh
    #[case(
        "did:tdw:QmSPEpPcSwb3fegq8YE8zotcPEgzHrSFyTJJDAzPo2CYBp:example.org:test#assert-key01",
        true
    )] // valid did tdw
    #[case("did:webvh::example.org:test#assert-key01", false)] // empty SCID
    #[case("did:tdw::example.org:test#assert-key01", false)] // empty SCID
    #[case("did:key:QinvalidSCID:example.org:test#assert-key01", false)] // unsupported method
    #[case(
        "did:key:QmSPEpPcSwb3fegq8YE8zotcPEgzHrSFyTJJDAzPo2CYBp:example.org:test:assert-key01",
        false
    )] // missing '#'
    #[case(
        "did:webvh:QmSPEpPcSwb3fegq8YE8zotcPEgzHrSFyTJJDAzPo2CYBp:example.org:test:assert-key01",
        false
    )] // missing '#'
    #[case("https://example.org", false)] // url
    #[case("https://example.org#fragment", false)] // url with fragment
    #[case(
        "did:webvh:QmSPEpPcSwb3fegq8YE8zotcPEgzHrSFyTJJDAzPo2CYBp:example.org:test#invalidFragmentö",
        false
    )] // invalid character in fragment
    #[case("fragmentOnly", false)] // fragment only
    fn test_get_did_from_absolute_kid(#[case] kid: String, #[case] valid: bool) {
        let res = get_did_from_absolute_kid(kid.clone());
        assert!(valid == res.is_ok());
        if !valid {
            return;
        }

        let did = res.unwrap();
        assert!(kid.contains(&did.to_string()));
    }

    #[rstest]
    #[case(
        "example.com",
        "example.com",
        "https://example.com/.well-known/did.jsonl"
    )]
    #[case("example.com:a:b", "example.com", "https://example.com/a/b/did.jsonl")]
    #[case(
        "example.com:a#key-1",
        "example.com",
        "https://example.com/a/did.jsonl"
    )] // kid
    #[case(
        "example.com:.hidden",
        "example.com",
        "https://example.com/.hidden/did.jsonl"
    )]
    #[case(
        "example.com:a%20b",
        "example.com",
        "https://example.com/a%20b/did.jsonl"
    )]
    #[case(
        "example.com",
        "EXAMPLE.com",
        "https://example.com/.well-known/did.jsonl"
    )]
    #[case(
        "example.com%3A443:a",
        "example.com",
        "https://example.com/a/did.jsonl"
    )] // default port
    #[case(
        "example.com%3A1:a",
        "example.com:1",
        "https://example.com:1/a/did.jsonl"
    )]
    #[case(
        "example.com%3A65535:a",
        "example.com:65535",
        "https://example.com:65535/a/did.jsonl"
    )]
    fn test_new_with_allowed_registries_ok(
        #[values("tdw", "webvh")] method: &str,
        #[case] domain_and_path: &str,
        #[case] registry: &str,
        #[case] expected_url: &str,
    ) {
        let did = Did::new_with_allowed_registries(
            format!("did:{method}:QMySCID:{domain_and_path}"),
            vec!["other.example.org".to_owned(), registry.to_owned()],
        )
        .unwrap();
        assert_eq!(did.get_https_url(), expected_url);
    }

    #[rstest]
    #[case("evil.com", vec!["example.com"])]
    #[case("kubernetes.default.svc", vec!["example.com"])] // internal host (EIDOMNI-1256)
    #[case("localhost", vec!["example.com"])]
    #[case("sub.example.com", vec!["example.com"])] // subdomain
    #[case("example.com.evil.com", vec!["example.com"])]
    #[case("example.com%3A8443", vec!["example.com"])] // other port
    #[case("example.com", vec!["example.com:8443"])]
    #[case("example.com", vec!["example.com/path"])] // not a registry
    #[case("example.com", vec!["https://example.com"])] // not a registry
    #[case("example.com", vec![""])]
    #[case("example.com", vec![])]
    fn test_new_with_allowed_registries_not_allowed(
        #[values("tdw", "webvh")] method: &str,
        #[case] domain_and_path: &str,
        #[case] registries: Vec<&str>,
    ) {
        let res = Did::new_with_allowed_registries(
            format!("did:{method}:QMySCID:{domain_and_path}"),
            registries.into_iter().map(str::to_owned).collect(),
        );
        assert_eq!(
            res.unwrap_err().kind(),
            DidResolveErrorKind::InvalidMethodSpecificId
        );
    }

    #[rstest]
    // IP addresses
    #[case("169.254.169.254#key-01")] // cloud metadata service (EIDOMNI-1256)
    #[case("127.0.0.1")]
    #[case("127.0.0.1%3A8000:a")]
    #[case("0x7f.1")]
    #[case("2130706433")]
    #[case("[::1]")]
    #[case("[%3A%3A1]")]
    // ports
    #[case("example.com%3A")]
    #[case("example.com%3A0")]
    #[case("example.com%3A65536")]
    #[case("example.com%3A000443")]
    #[case("example.com%3A-1")]
    #[case("example.com%3A+443")]
    #[case("example.com%3Aabc")]
    #[case("example.com%3A443%3A443")]
    // domain
    #[case("user@example.com")]
    #[case("example.com/a")]
    #[case("example.com\\a")]
    #[case("example.com%2Fa")]
    // path segments
    #[case("example.com:")]
    #[case("example.com:a::b")]
    #[case("example.com:a:")]
    #[case("example.com:.:a")]
    #[case("example.com:..:a")]
    #[case("example.com:%2e%2E:a")]
    #[case("example.com:.\t.:a")] // tab is removed by `Url::parse`
    #[case("example.com:a/b")]
    #[case("example.com:a%2Fb")]
    #[case("example.com:a\\b")]
    #[case("example.com:a%5Cb")]
    #[case("example.com:a\0b")]
    #[case("example.com:a%00b")]
    #[case("example.com: a")]
    #[case("example.com:a%20")]
    #[case("example.com:%09a")]
    #[case("example.com:a%C2%A0")] // no-break space
    #[case("example.com:a%")]
    #[case("example.com:a%2")]
    #[case("example.com:a%zz")]
    fn test_new_with_allowed_registries_malformed(
        #[values("tdw", "webvh")] method: &str,
        #[case] domain_and_path: &str,
    ) {
        // IP addresses must be rejected even if explicitly allowed
        let registries = [
            "example.com",
            "169.254.169.254",
            "127.0.0.1",
            "127.0.0.1:8000",
            "[::1]",
        ];
        let res = Did::new_with_allowed_registries(
            format!("did:{method}:QMySCID:{domain_and_path}"),
            registries.map(str::to_owned).to_vec(),
        );
        assert_eq!(res.unwrap_err().kind(), DidResolveErrorKind::MalformedDid);
    }
}
