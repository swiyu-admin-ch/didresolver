// SPDX-License-Identifier: MIT

//! Helpers functions for Ed25519 cryptography.
use base64::Engine as _;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;

use crate::errors::DidSidekicksError;
use crate::errors::DidSidekicksError::{
    HexConversionFailed, KeyDeserializationFailed, KeySerializationFailed, KeySignatureError,
    MultibaseConversionFailed,
};
use crate::multibase::{MultiBaseConvertible, MultibaseEncoderDecoder};
use ed25519_dalek::{
    PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SIGNATURE_LENGTH, Signature, Signer as _, SigningKey,
    VerifyingKey,
    pkcs8::{
        DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
        spki::der::pem::LineEnding,
    },
};
use hex::FromHex as from_hex;
use hex::decode as hex_decode;
use rand::rngs::OsRng;

/// A (Ed25519) [`Signature`] derivation implementing [`MultiBaseConvertible`] trait.
///
/// This type represents a container for the byte serialization of an Ed25519
/// signature, and does not necessarily represent well-formed field or curve
/// elements.
///
/// Furthermore, the type supports (de)serialization w.r.t [Multibase Data Format].
///
/// Multibase Data Format: <https://www.ietf.org/archive/id/draft-multiformats-multibase-08.html>.
#[derive(Clone)]
pub struct Ed25519Signature {
    signature: Signature,
}

impl Ed25519Signature {
    /// Parse an Ed25519 signature from a byte hex-encoded string.
    ///
    /// UniFFI-compliant constructor.
    ///
    /// # Errors
    ///
    /// [`HexConversionFailed`] if supplied `hex_encoded` string:
    /// - is malformed
    /// - is not malformed, but also not a 64-bytes slice
    #[inline]
    pub fn from_hex(hex_encoded: &str) -> Result<Self, DidSidekicksError> {
        Ok(Self {
            signature: Signature::from_slice(
                hex::decode(hex_encoded)
                    .map_err(|err| HexConversionFailed(format!("{err}")))?
                    .as_slice(),
            )
            .map_err(|err| {
                HexConversionFailed(format!(
                    "The hex-encoded value is not a 64-bytes slice: {err}"
                ))
            })?,
        })
    }

    /// Encode the hex strict representing this signature's bytes.
    ///
    /// Lower case letters are used (e.g. f9b4ca).
    ///
    /// UniFFI-compliant method.
    #[inline]
    pub fn to_hex(&self) -> String {
        hex::encode(self.signature.to_bytes())
    }
}

impl MultiBaseConvertible for Ed25519Signature {
    #[inline]
    fn to_multibase(&self) -> String {
        let signature_bytes = self.signature.to_bytes();
        MultibaseEncoderDecoder::default().encode_base58btc(&signature_bytes)
    }

    #[inline]
    fn from_multibase(multibase: &str) -> Result<Self, DidSidekicksError> {
        let mut signature_bytes: [u8; SIGNATURE_LENGTH] = [0; SIGNATURE_LENGTH];
        match MultibaseEncoderDecoder::default().decode_base58_onto(multibase, &mut signature_bytes)
        {
            Err(err) => Err(MultibaseConversionFailed(format!("{err}"))),
            Ok(_) => Ok(Self {
                signature: Signature::from_bytes(&signature_bytes),
            }),
        }
    }
}

/// A [`SigningKey`] derivation implementing [`MultiBaseConvertible`] trait.
///
/// Ed25519 secret key as defined in [RFC8032 § 5.1.5]:
///
/// > The private key is 32 octets (256 bits, corresponding to b) of
/// > cryptographically secure random data.
///
/// Furthermore, the type supports (de)serialization w.r.t [Multibase Data Format].
///
/// RFC8032 § 5.1.5: <https://www.rfc-editor.org/rfc/rfc8032#section-5.1.5>
/// Multibase Data Format: <https://www.ietf.org/archive/id/draft-multiformats-multibase-08.html>.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ed25519SigningKey {
    signing_key: SigningKey,
}

impl MultiBaseConvertible for Ed25519SigningKey {
    /// As specified by `Multikey`:
    ///
    /// The encoding of an Ed25519 secret key MUST start with the two-byte prefix 0x8026 (the varint expression of 0x1300),
    /// followed by the 32-byte secret key data. The resulting 34-byte value MUST then be encoded using the base-58-btc alphabet,
    /// according to Section 2.4 Multibase (<https://www.w3.org/TR/controller-document/#multibase-0>),
    /// and then prepended with the base-58-btc Multibase header (z).
    ///
    /// Multikey: <https://www.w3.org/TR/controller-document/#Multikey>.
    #[inline]
    fn to_multibase(&self) -> String {
        let signing_key_bytes = self.signing_key.to_bytes();
        let mut signing_key_with_prefix: [u8; PUBLIC_KEY_LENGTH + 2] = [0; PUBLIC_KEY_LENGTH + 2];
        signing_key_with_prefix[0] = 0x80;
        signing_key_with_prefix[1] = 0x26;
        signing_key_with_prefix[2..].copy_from_slice(&signing_key_bytes);
        MultibaseEncoderDecoder::default().encode_base58btc(&signing_key_with_prefix)
    }

    /// As specified by `Multikey`:
    ///
    /// The encoding of an Ed25519 secret key MUST start with the two-byte prefix 0x8026 (the varint expression of 0x1300),
    /// followed by the 32-byte secret key data. The resulting 34-byte value MUST then be encoded using the base-58-btc alphabet,
    /// according to Section 2.4 Multibase (<https://www.w3.org/TR/controller-document/#multibase-0>),
    /// and then prepended with the base-58-btc Multibase header (z).
    ///
    /// Multikey: <https://www.w3.org/TR/controller-document/#Multikey>.
    #[inline]
    fn from_multibase(multibase: &str) -> Result<Self, DidSidekicksError> {
        let mut signing_key_buff: [u8; SECRET_KEY_LENGTH + 2] = [0; SECRET_KEY_LENGTH + 2];
        if let Err(err) =
            MultibaseEncoderDecoder::default().decode_base58_onto(multibase, &mut signing_key_buff)
        {
            return Err(MultibaseConversionFailed(format!("{err}")));
        }

        let mut signing_key: [u8; SECRET_KEY_LENGTH] = [0; SECRET_KEY_LENGTH];

        // Verify prefix
        if signing_key_buff[0] != 0x80
            || signing_key_buff[1] != 0x26
        {
            dbg!(signing_key_buff[0]);
            dbg!(signing_key_buff[1]);
            return Err(MultibaseConversionFailed("Expected multibase key data to have prefix 0x80 0x26".to_owned()));
        }

        signing_key.copy_from_slice(&signing_key_buff[2..]); // get rid of the multibase header

        Ok(Self {
            signing_key: SigningKey::from_bytes(&signing_key),
        })
    }
}

impl Ed25519SigningKey {
    #[inline]
    pub const fn new(signing_key: SigningKey) -> Self {
        Self { signing_key }
    }

    /// Generate an ed25519 signing key.
    #[inline]
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        let signing_key: SigningKey = SigningKey::generate(&mut csprng);
        Self { signing_key }
    }

    /// Deserialize PKCS#8-encoded private key from PEM.
    #[inline]
    pub fn from_pkcs8_pem(pkcs8_pem: &str) -> Result<Self, DidSidekicksError> {
        SigningKey::from_pkcs8_pem(pkcs8_pem).map_or_else(
            |err| {
                Err(KeyDeserializationFailed(format!(
                    //"'{pksc8_pem}' is not a PKCS#8-encoded private key"
                    "supplied &str denotes no valid PKCS#8-encoded Ed25519 private/signing key: {err}"
                )))
            },
            |key| Ok(Self { signing_key: key }),
        )
    }

    /// Load public key object from a PEM-encoded file on the local filesystem.
    #[inline]
    pub fn read_pkcs8_pem_file(pkcs8_pem_file: &str) -> Result<Self, DidSidekicksError> {
        SigningKey::read_pkcs8_pem_file(Path::new(pkcs8_pem_file)).map_or_else(
            |err| {
                Err(KeyDeserializationFailed(format!(
                    "'{pkcs8_pem_file}' denotes no valid PKCS#8-encoded Ed25519 private/signing key file: {err}"
                )))
            },
            |key| Ok(Self { signing_key: key }),
        )
    }

    /// Write ASN.1 DER-encoded PKCS#8 private key to the given path.
    #[inline]
    pub fn write_pkcs8_pem_file(&self, public_key_pem_file: &str) -> Result<(), DidSidekicksError> {
        self.signing_key
            .write_pkcs8_pem_file(Path::new(public_key_pem_file), LineEnding::default())
            .map_err(|err| KeySerializationFailed(format!("{err}")))
    }

    /// Sign the given message and return a digital signature.
    ///
    /// UniFFI-compliant method.
    #[inline]
    pub fn sign(&self, message: &str) -> Arc<Ed25519Signature> {
        self.sign_bytes(message.as_bytes()).into()
    }

    /// The UniFFI-compliant version of [`Self::sign_hex_str`].
    #[inline]
    pub fn sign_hex(&self, message_hex: &str) -> Result<Arc<Ed25519Signature>, DidSidekicksError> {
        Ok(Arc::new(self.sign_hex_str(message_hex)?))
    }

    /// Sign the given hex-encoded message and return a digital signature.
    ///
    /// Basically, calling the method is the same as calling [`Self::sign_bytes`],
    /// but with previous decoding from a hex string.
    ///
    /// # Errors
    ///
    /// [`HexConversionFailed`] if:
    /// - `message_hex` is not properly hex-encoded, hence malformed
    #[inline]
    pub fn sign_hex_str(&self, message_hex: &str) -> Result<Ed25519Signature, DidSidekicksError> {
        Ok(self.sign_bytes(
            hex_decode(message_hex)
                .map_err(|err| HexConversionFailed(format!("{err}")))?
                .as_slice(),
        ))
    }

    /// Sign the given message and return a digital signature.
    ///
    /// UniFFI-irrelevant.
    #[inline]
    pub fn sign_bytes(&self, message: &[u8]) -> Ed25519Signature {
        let signature = self.signing_key.sign(message);
        Ed25519Signature { signature }
    }

    /// Get the [`Ed25519VerifyingKey`] for this [`Ed25519SigningKey`].
    #[inline]
    pub fn verifying_key(&self) -> Ed25519VerifyingKey {
        Ed25519VerifyingKey {
            verifying_key: self.signing_key.verifying_key(),
        }
    }

    /// Get the [`Ed25519VerifyingKey`] for this [`Ed25519SigningKey`].
    ///
    /// UniFFI-compliant getter.
    #[inline]
    pub fn get_verifying_key(&self) -> Arc<Ed25519VerifyingKey> {
        self.verifying_key().into()
    }
}

/// A [`VerifyingKey`] derivation implementing [`MultiBaseConvertible`] trait.
///
/// Represents an Ed25519 public key as defined in [RFC8032 § 5.1.5].
///
/// Furthermore, the type supports (de)serialization w.r.t [Multibase Data Format].
///
/// RFC8032 § 5.1.5: <https://www.rfc-editor.org/rfc/rfc8032#section-5.1.5>
/// Multibase Data Format: <https://www.ietf.org/archive/id/draft-multiformats-multibase-08.html>.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ed25519VerifyingKey {
    verifying_key: VerifyingKey,
}

impl MultiBaseConvertible for Ed25519VerifyingKey {
    /// As specified by `Multikey`:
    ///
    /// The encoding of an Ed25519 public key MUST start with the two-byte prefix 0xed01 (the varint expression of 0xed),
    /// followed by the 32-byte public key data.
    /// The resulting 34-byte value MUST then be encoded using the base-58-btc alphabet,
    /// according to Section 2.4 [Multibase](https://www.w3.org/TR/controller-document/#multibase-0),
    /// and then prepended with the base-58-btc Multibase header (z).
    ///
    /// [Multikey]: https://www.w3.org/TR/controller-document/#Multikey
    #[inline]
    fn to_multibase(&self) -> String {
        let public_key_without_prefix = self.verifying_key.to_bytes();
        let mut public_key_with_prefix: [u8; PUBLIC_KEY_LENGTH + 2] = [0; PUBLIC_KEY_LENGTH + 2];
        public_key_with_prefix[0] = 0xed;
        public_key_with_prefix[1] = 0x01;
        public_key_with_prefix[2..].copy_from_slice(&public_key_without_prefix);
        MultibaseEncoderDecoder::default().encode_base58btc(&public_key_with_prefix)
    }

    /// As specified by `Multikey`:
    ///
    /// The encoding of an Ed25519 public key MUST start with the two-byte prefix 0xed01 (the varint expression of 0xed),
    /// followed by the 32-byte public key data.
    /// The resulting 34-byte value MUST then be encoded using the base-58-btc alphabet,
    /// according to Section 2.4 [Multibase](https://www.w3.org/TR/controller-document/#multibase-0),
    /// and then prepended with the base-58-btc Multibase header (z).
    ///
    /// Multikey: <https://www.w3.org/TR/controller-document/#Multikey>.
    #[inline]
    fn from_multibase(multibase: &str) -> Result<Self, DidSidekicksError> {
        let mut verifying_key_buff: [u8; PUBLIC_KEY_LENGTH + 2] = [0; PUBLIC_KEY_LENGTH + 2];
        if let Err(err) = MultibaseEncoderDecoder::default()
            .decode_base58_onto(multibase, &mut verifying_key_buff)
        {
            return Err(MultibaseConversionFailed(format!("{err}")));
        }

        let mut verifying_key: [u8; PUBLIC_KEY_LENGTH] = [0; PUBLIC_KEY_LENGTH];
        
        // Verify prefix
        if verifying_key_buff[0] != 0xed 
            || verifying_key_buff[1] != 0x01 
        {
            return Err(MultibaseConversionFailed("Expected multibase key data to have prefix 0xed 0x01".to_owned()));
        }

        // https://github.com/cryptidtech/provenance-specifications/blob/main/specifications/multi-key.md
        verifying_key.copy_from_slice(&verifying_key_buff[2..]); // get rid of the multibase header

        VerifyingKey::from_bytes(&verifying_key).map_or_else(
            |_| {
                Err(MultibaseConversionFailed(format!(
                    "{multibase} is an invalid ed25519 verifying key"
                )))
            },
            |key| Ok(Self { verifying_key: key }),
        )
    }
}

impl Ed25519VerifyingKey {
    #[inline]
    pub const fn new(verifying_key: VerifyingKey) -> Self {
        Self { verifying_key }
    }

    /// Deserialize PKCS#8-encoded public key from PEM.
    #[inline]
    pub fn from_public_key_pem(public_key_pem: &str) -> Result<Self, DidSidekicksError> {
        VerifyingKey::from_public_key_pem(public_key_pem).map_or_else(
            |err| {
                Err(KeyDeserializationFailed(format!(
                    //"'{public_key_pem}' is not a PKCS#8-encoded public key"
                    "supplied &str denotes no valid PEM-encoded Ed25519 public/verifying key: {err}"
                )))
            },
            |key| Ok(Self { verifying_key: key }),
        )
    }

    /// Deserialize JWK-encoded public key.
    ///
    /// The JWK is expected to contain the properties `kty`, `crv`, and `x`.
    /// Other properties are ignored.
    ///
    /// Example JWK:
    /// ```json
    /// {
    ///     "kty": "OKP",
    ///     "crv": "Ed25519",
    ///     "x": "87Eihw4hpr8dKxzd-pJ1qV1sYZT0NlwnC1VL8btoJy0"
    /// }
    /// ```
    #[inline]
    pub fn from_public_key_jwk(public_key_jwk: &str) -> Result<Self, DidSidekicksError> {
        let jwk_json: Value = match serde_json::from_str(public_key_jwk) {
            Ok(j) => j,
            Err(err) => {
                return Err(DidSidekicksError::KeyDeserializationFailed(format!(
                    "Failed to parse JWK as json: {}",
                    err
                )));
            }
        };

        #[expect(clippy::pattern_type_mismatch, reason = "false positive")]
        let Some(Value::String(kty)) = jwk_json.get("kty") else {
            return Err(DidSidekicksError::KeyDeserializationFailed(
                "Missing property 'kty' in JWK".into(),
            ));
        };
        if kty != "OKP" {
            return Err(DidSidekicksError::KeyDeserializationFailed(
                "Unknown key type, expected property 'kty' to be 'OKP'".into(),
            ));
        }

        #[expect(clippy::pattern_type_mismatch, reason = "false positive")]
        let Some(Value::String(crv)) = jwk_json.get("crv") else {
            return Err(DidSidekicksError::KeyDeserializationFailed(
                "Missing property 'crv' in JWK".into(),
            ));
        };
        if crv != "Ed25519" {
            return Err(DidSidekicksError::KeyDeserializationFailed(
                "Unknown curve, expected property 'crv' to be 'Ed25519'".into(),
            ));
        }

        #[expect(clippy::pattern_type_mismatch, reason = "false positive")]
        let Some(serde_json::Value::String(x)) = jwk_json.get("x").as_ref() else {
            return Err(DidSidekicksError::KeyDeserializationFailed(
                "Missing property 'x' in JWK".into(),
            ));
        };

        // Convert x from base64url to base64
        // https://www.rfc-editor.org/info/rfc4648/#section-5
        #[expect(clippy::redundant_clone, reason = "need to do 2 replacements")]
        let mut url_safe_x = x.replace('-', "+").replace('_', "/").to_string();
        url_safe_x.push('='); // add padding

        let pem = format!(
            "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA{}
-----END PUBLIC KEY-----",
            url_safe_x,
        );

        let verifying_key = match VerifyingKey::from_public_key_pem(pem.as_str().trim()) {
            Ok(jwk) => jwk,
            Err(err) => {
                return Err(DidSidekicksError::KeyDeserializationFailed(format!(
                    "Failed to deserialize to PEM converted JWK: {err}"
                )));
            }
        };
        Ok(Self { verifying_key })
    }

    /// Converts the VerifyingKey into a JWK.
    ///
    /// Example JWK:
    /// ```json
    /// {
    ///     "kty": "OKP",
    ///     "crv": "Ed25519",
    ///     "x": "87Eihw4hpr8dKxzd-pJ1qV1sYZT0NlwnC1VL8btoJy0"
    /// }
    /// ```
    #[inline]
    pub fn to_jwk(&self) -> String {
        let x = BASE64_URL_SAFE_NO_PAD.encode(self.verifying_key.as_bytes());
        // JWK template adjusted and taken from https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A.2
        [r#"{"kty":"OKP","crv":"Ed25519","x":""#, x.as_str(), r#""}"#].join("")
    }

    /// Load public key object from a PEM-encoded file on the local filesystem.
    #[inline]
    pub fn read_public_key_pem_file(public_key_pem_file: &str) -> Result<Self, DidSidekicksError> {
        VerifyingKey::read_public_key_pem_file(Path::new(public_key_pem_file)).map_or_else(
            |err| {
                Err(KeyDeserializationFailed(format!(
                    "'{public_key_pem_file}' denotes no valid PEM-encoded Ed25519 public/verifying key file: {err}"
                )))
            },
            |key| Ok(Self { verifying_key: key }),
        )
    }

    /// Write ASN.1 DER-encoded public key to the given path.
    #[inline]
    pub fn write_public_key_pem_file(
        &self,
        public_key_pem_file: &str,
    ) -> Result<(), DidSidekicksError> {
        self.verifying_key
            .write_public_key_pem_file(Path::new(public_key_pem_file), LineEnding::default())
            .map_err(|err| KeySerializationFailed(format!("{err}")))
    }

    /// Strictly verify a signature on a message with this public key.
    ///
    /// Basically, calling the method is the same as calling [`Self::verify_strict_bytes`],
    /// but with previous conversion from a `&str`.
    ///
    /// # Errors
    ///
    /// See [`Self::verify_strict_bytes`].
    #[inline]
    pub fn verify_strict(
        &self,
        message: &str,
        signature: &Ed25519Signature,
    ) -> Result<(), DidSidekicksError> {
        self.verify_strict_bytes(message.as_bytes(), signature)
    }

    /// Strictly verify a signature on a message with this public key.
    ///
    /// UniFFI-irrelevant.
    ///
    /// # Errors
    ///
    /// [`KeySignatureError`] if:
    /// - supplied `signature` is invalid in terms of [`VerifyingKey::verify_strict`]
    #[inline]
    pub fn verify_strict_bytes(
        &self,
        message_bytes: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), DidSidekicksError> {
        // Strictly verify a signature on a message with this keypair's public key.
        // It may respond with: "signature error: Verification equation was not satisfied"
        self.verifying_key
            .verify_strict(message_bytes, &signature.signature)
            .map_err(|err| KeySignatureError(format!("{err}")))
    }

    /// Strictly verify a signature on a hex message with this public key.
    ///
    /// Basically, calling the method is the same as calling [`Self::verify_strict_bytes`],
    /// but with previous decoding from a hex string.
    ///
    /// # Errors
    ///
    /// [`KeySignatureError`] if:
    /// - `message_hex` is not hex-encoded
    /// - supplied `signature` is invalid in terms of [`Self::verify_strict_bytes`]
    #[inline]
    pub fn verify_strict_from_hex(
        &self,
        message_hex: &str,
        signature: &Ed25519Signature,
    ) -> Result<(), DidSidekicksError> {
        let hash_data_decoded: [u8; 64] = match from_hex::from_hex(message_hex) {
            Ok(decoded_hash) => decoded_hash,
            Err(_) => {
                return Err(KeySignatureError(
                    "Failed to decode from hex string.".to_owned(),
                ));
            }
        };
        // Strictly verify a signature on a message with this keypair's public key.
        // It may respond with: "signature error: Verification equation was not satisfied"
        self.verify_strict_bytes(&hash_data_decoded, signature)
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "unwrap calls are panic-safe as long as test case setup is correct"
)]
mod tests {
    use super::*;

    use serde_json::{Value, json};

    use rstest::{fixture, rstest};

    #[fixture]
    #[once]
    fn generated_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::generate()
    }

    #[fixture]
    #[once]
    fn signing_key_test_vector() -> Ed25519SigningKey {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-private-and-public-keys-for-signature-1:
        // {
        //     publicKeyMultibase: "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
        //     secretKeyMultibase: "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq"
        // }
        Ed25519SigningKey::from_multibase("z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq")
            .unwrap() // no panic expected here
    }

    #[fixture]
    #[once]
    fn verifying_key_test_vector() -> Ed25519VerifyingKey {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-private-and-public-keys-for-signature-1:
        // {
        //     publicKeyMultibase: "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
        //     secretKeyMultibase: "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq"
        // }
        Ed25519VerifyingKey::from_multibase("z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2")
            .unwrap() // no panic expected here
    }

    #[rstest]
    fn test_ed25519_signing_key_from_multibase(
        generated_signing_key: &Ed25519SigningKey, // fixture
    ) {
        let another_ed25519_signing_key =
            Ed25519SigningKey::from_multibase(&generated_signing_key.to_multibase()).unwrap();

        assert_eq!(generated_signing_key, &another_ed25519_signing_key);
        assert_eq!(
            generated_signing_key.to_multibase(),
            another_ed25519_signing_key.to_multibase()
        );
        assert_eq!(
            generated_signing_key.verifying_key().to_multibase(),
            another_ed25519_signing_key.verifying_key().to_multibase()
        );
    }

    #[rstest]
    fn test_ed25519_to_multibase_test_vectors(
        signing_key_test_vector: &Ed25519SigningKey,
        verifying_key_test_vector: &Ed25519VerifyingKey,
    ) {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-private-and-public-keys-for-signature-1:
        // {
        //     publicKeyMultibase: "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
        //     secretKeyMultibase: "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq"
        // }

        assert_eq!(
            signing_key_test_vector.to_multibase(),
            "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq"
        );
        assert_eq!(
            verifying_key_test_vector.to_multibase(),
            "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        );
    }

    #[rstest]
    fn test_ed25519_sign_and_verify_against_test_vectors(
        signing_key_test_vector: &Ed25519SigningKey,
        verifying_key_test_vector: &Ed25519VerifyingKey,
    ) {
        let message = "This is a test of the tsunami alert system.";
        let signature = signing_key_test_vector.sign(message.into());

        assert!(
            signing_key_test_vector
                .verifying_key()
                .verify_strict(message, &signature)
                .is_ok()
        );

        assert!(
            verifying_key_test_vector
                .verify_strict(message, &signature)
                .is_ok()
        );
    }

    #[rstest]
    fn test_ed25519_sign_hex_str_using_test_vectors(
        signing_key_test_vector: &Ed25519SigningKey,
        //verifying_key_test_vector: &Ed25519VerifyingKey,
    ) {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-signature-of-combined-hashes-hex-1
        assert_eq!("407cd12654b33d718ecbb99179a1506daaa849450bf3fc523cce3e1c96f8b80351da3f253d725c6f00b07c9e5448d50b3ef78012b9ab54255116d069c6dd2808",
                   signing_key_test_vector
                       // From https://www.w3.org/TR/vc-di-eddsa/#example-combine-hashes-of-proof-options-and-credential-hex-1
                       .sign_hex_str("66ab154f5c2890a140cb8388a22a160454f80575f6eae09e5a097cabe539a1db59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19") // MUT
                       .unwrap()
                       .to_hex());
    }

    #[rstest]
    fn test_ed25519_signature_from_hex() {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-signature-of-combined-hashes-hex-1
        assert_eq!("407cd12654b33d718ecbb99179a1506daaa849450bf3fc523cce3e1c96f8b80351da3f253d725c6f00b07c9e5448d50b3ef78012b9ab54255116d069c6dd2808",
            Ed25519Signature::from_hex("407cd12654b33d718ecbb99179a1506daaa849450bf3fc523cce3e1c96f8b80351da3f253d725c6f00b07c9e5448d50b3ef78012b9ab54255116d069c6dd2808")
            .unwrap().to_hex(),
        );
    }

    #[rstest]
    fn test_ed25519_signature_from_multibase() {
        // From https://www.w3.org/TR/vc-di-eddsa/#example-signature-of-combined-hashes-hex-1
        assert_eq!("z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX",
            Ed25519Signature::from_multibase("z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX")
            .unwrap().to_multibase(),
        );
    }


    #[rstest]
    #[case("z67rpwLCuS5DGA8KGZXKsVQ7dnPb9goRLoKfgGbLfQg9WoLUgNY77E2jT11fem3coV9nAkguBACzrU1iyZM4B8roQ")]
    #[case("z167rpwLCuS5DGA8KGZXKsVQ7dnPb9goRLoKfgGbLfQg9WoLUgNY77E2jT11fem3coV9nAkguBACzrU1iyZM4B8roQ")]
    #[case("z6MkoifLcS5CxYV7z4yzLxU5WhgkQjjiGMWDtaU18A1tAKE")] // too short
    #[case("z6MkoifLcS5CxYV7z4yzLxU5WhgkQjjiGMWDtaU18A1tAKEmm")] // too long
    fn test_ed25519_from_invalidmultibase(#[case] key: &str) {
        let res = Ed25519VerifyingKey::from_multibase(key);
        assert!(res.is_err());
    }

    #[rstest]
    fn test_ed25519_signing_key_from_pkcs8_pem() {
        /*
        The test data used here may be easily generated using openssl command by running the following script:

        openssl genpkey -algorithm ed25519 -out private.pem
        openssl pkey -in private.pem -pubout -out public.pem
        openssl pkey -inform pem -in private.pem -outform der -out private.der
        cat private.pem | openssl pkey -pubout -outform der -out public.der
        # CAUTION The bs58 command MUST be installed first by running 'cargo install bs58-cli'
        secret_key_multibase=z$(echo 8026$(xxd -plain -cols 32 -s -32 private.der) | xxd -r -p | bs58)
        public_key_multibase=z$(echo ed01$(xxd -plain -cols 32 -s -32 public.der)  | xxd -r -p | bs58)
        echo "{\"${secret_key_multibase}\", \"${public_key_multibase}\"}"
         */

        let signing_key = Ed25519SigningKey::from_pkcs8_pem(
            "
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIPf7l3y23VrVWsZVrsN2+YuICyrZeAKIZfyyp6iSolRI
-----END PRIVATE KEY-----
",
        )
        .unwrap();

        // matches signing_key
        let verifying_key = Ed25519VerifyingKey::from_public_key_pem(
            "
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA8ETLwQBKgk9fM2V0tQV5AdjrMvetLrgj5C+FOmYGTJg=
-----END PUBLIC KEY-----
",
        )
        .unwrap();

        assert_eq!(
            signing_key.to_multibase(),
            "z3u2hupzknQ8uB64d7RudVnXhyzHXnya3jfrSNkoXZ116XwD"
        );
        assert_eq!(
            signing_key.verifying_key().to_multibase(),
            "z6MkvdAjfVZ2CWa38V2VgZvZVjSkENZpiuiV5gyRKsXDA8UP"
        );
        assert_eq!(
            signing_key.verifying_key().to_multibase(),
            verifying_key.to_multibase()
        );

        let message = "This is a test of the tsunami alert system.";
        let signature = signing_key.sign(message.into());
        assert!(
            signing_key
                .verifying_key()
                .verify_strict(message, &signature)
                .is_ok()
        );
        assert!(verifying_key.verify_strict(message, &signature).is_ok());
    }

    #[rstest]
    #[case("test_data/keys/private.pem", "test_data/keys/public.pem")]
    fn test_ed25519_signing_key_read_pkcs8_pem_file(
        #[case] pkcs8_pem_file: &str,
        #[case] public_key_pem_file: &str,
    ) {
        /*
        The test data used here may be easily generated using openssl command by running the following script:

        openssl genpkey -algorithm ed25519 -out private.pem
        openssl pkey -in private.pem -pubout -out public.pem
         */

        let signing_key = Ed25519SigningKey::read_pkcs8_pem_file(pkcs8_pem_file).unwrap();

        // matches signing_key
        let verifying_key =
            Ed25519VerifyingKey::read_public_key_pem_file(public_key_pem_file).unwrap();

        assert_eq!(
            signing_key.verifying_key().to_multibase(),
            verifying_key.to_multibase()
        );

        let message = "This is a test of the tsunami alert system.";
        let signature = signing_key.sign(message.into());
        assert!(
            signing_key
                .verifying_key()
                .verify_strict(message, &signature)
                .is_ok()
        );
        assert!(verifying_key.verify_strict(message, &signature).is_ok());
    }

    #[rstest]
    fn test_ed25519_verifying_key_from_jwk() {
        let pem = r#"
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA87Eihw4hpr8dKxzd+pJ1qV1sYZT0NlwnC1VL8btoJy0=
-----END PUBLIC KEY-----
         "#
        .trim();
        let pem_key = Ed25519VerifyingKey::from_public_key_pem(pem).unwrap();

        let jwk = r#"{
            "kty": "OKP",
            "alg": "EdDSA",
            "kid": "3aa60842-4352-42e2-95c3-2cfa971fb687",
            "crv": "Ed25519",
            "x": "87Eihw4hpr8dKxzd-pJ1qV1sYZT0NlwnC1VL8btoJy0"
        }"#;
        let key = Ed25519VerifyingKey::from_public_key_jwk(jwk).unwrap();

        let jwk_multibase = key.to_multibase();
        let pem_multibase = pem_key.to_multibase();
        assert_eq!(jwk_multibase, pem_multibase);
    }

    #[rstest]
    // Pem instead of JSON, so invalid JSON
    #[case(
        r#"-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEArUIA54HjUDaT0NFxPs3yz/yd3asozWdYD+P09YfsJOY=
-----END PUBLIC KEY-----"#,
        "parse JWK as json"
    )]
    // Missing kty
    #[case(r#"{"crv": "Ed25519", "x":"AAAAAAAAAAAAA"}"#, "Missing property 'kty'")]
    // Unknown kty
    #[case(
        r#"{"kty": "EC", "crv": "Ed25519", "x":"AAAAAAAAAAAAA"}"#,
        "Unknown key type"
    )]
    // Missing crv
    #[case(r#"{"kty": "OKP", "x":"AAAAAAAAAAAAA"}"#, "Missing property 'crv'")]
    // Unknown crv
    #[case(
        r#"{"kty": "OKP", "crv": "P-256", "x":"AAAAAAAAAAAAA"}"#,
        "Unknown curve"
    )]
    // Missing x
    #[case(r#"{"kty": "OKP", "crv": "Ed25519"}"#, "Missing property 'x'")]
    // Incorrect X
    #[case(
        r#"{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}"#,
        "Failed to deserialize to PEM converted JWK"
    )]
    // EC Key instead of JWK
    #[case(
        r#"{ "kty": "EC", "crv": "P-256", "x": "WqLccrJ0NOQwVgFLP4cHCtEfR2M_SNguTsx9US5Ui7o", "y": "nhBUhaovZ6aw2tFeT25b1NFE96wYpY4z6WO5etAHfTw", "kid": "assert-key-01" }"#,
       "")] // any error is okay
    fn test_ed25519_verifying_key_from_invalid_jwk(#[case] jwk: &str, #[case] error: &str) {
        let result = Ed25519VerifyingKey::from_public_key_jwk(jwk);
        let err = result.err().expect("Expected jwk parsing to fail.");
        assert!(
            err.to_string().contains(error),
            "Expected error to contain '{}' but got instead:\n{}",
            error,
            err
        );
    }

    #[rstest]
    fn test_ed25519_verifying_key_to_jwk() {
        let jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "87Eihw4hpr8dKxzd-pJ1qV1sYZT0NlwnC1VL8btoJy0"
        });
        let key = Ed25519VerifyingKey::from_public_key_jwk(jwk.to_string().as_str()).unwrap();
        let new_jwk = key.to_jwk();
        let parsed_jwk: Value = serde_json::from_str(new_jwk.as_str()).unwrap();

        let jwk = jwk.as_object().unwrap();
        for (key, value) in jwk.iter() {
            let v = parsed_jwk.get(key.as_str());
            if Some(value) != v {
                panic!(
                    "Expected property '{}' to be '{:?}' but got '{:?}' instead.",
                    key,
                    Some(value),
                    v
                );
            }
        }
    }
}
