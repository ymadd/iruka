// Copyright 2019-2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::cbor_map::{
    FromCbor, MapReader, MapWriter, RawCbor, ToCbor, fail, key, read_array, read_str,
};
use super::status_code::Ctap2StatusCode;
use crate::api::crypto::EC_FIELD_SIZE;
#[cfg(feature = "es384")]
use crate::api::crypto::EC_P384_FIELD_SIZE;
use crate::api::crypto::ec_signing::EcPublicKey;
#[cfg(feature = "ed25519")]
use crate::api::crypto::ec_signing::EdPublicKey;
use crate::api::crypto::ecdh::PublicKey as _;
use crate::ctap::status_code::CtapResult;
#[cfg(feature = "es384")]
use crate::env::Ecdsa384Pk;
#[cfg(feature = "ed25519")]
use crate::env::Ed25519Pk;
use crate::env::{EcdhPk, EcdsaPk, Env};
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "fuzz")]
use arbitrary::Arbitrary;
#[cfg(test)]
use enum_iterator::{Sequence, all};

// Used as the identifier for ECDSA in assertion signatures and COSE.
pub const ES256_ALGORITHM: i64 = -7;
#[cfg(feature = "es384")]
pub const ES384_ALGORITHM: i64 = -35;
#[cfg(any(test, feature = "ed25519"))]
pub const EDDSA_ALGORITHM: i64 = -8;

/// The maximum length of a Relying Party ID, in bytes.
///
/// The WebAuthn level 3 specification requires the RP ID to be a valid domain string, which
/// RFC 1035 limits to 255 octets on the wire (or 253 bytes in presentation format).
pub(crate) const MAX_RP_ID_LENGTH: usize = 253;

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialrpentity
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialRpEntity {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub rp_icon: Option<String>,
}

impl FromCbor for PublicKeyCredentialRpEntity {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        Self {
            rp_id: map.required(key!("id")),
            rp_name: map.optional(key!("name")),
            rp_icon: map.optional(key!("icon")),
        }
    }
}

impl ToCbor for PublicKeyCredentialRpEntity {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!("id"), &self.rp_id);
        map.put(key!("icon"), &self.rp_icon);
        map.put(key!("name"), &self.rp_name);
    }
}

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialuserentity
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialUserEntity {
    pub user_id: Vec<u8>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub user_icon: Option<String>,
}

impl FromCbor for PublicKeyCredentialUserEntity {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        Self {
            user_id: map.required(key!("id")),
            user_name: map.optional(key!("name")),
            user_display_name: map.optional(key!("displayName")),
            user_icon: map.optional(key!("icon")),
        }
    }
}

impl ToCbor for PublicKeyCredentialUserEntity {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!("id"), &self.user_id);
        map.put(key!("icon"), &self.user_icon);
        map.put(key!("name"), &self.user_name);
        map.put(key!("displayName"), &self.user_display_name);
    }
}

// https://www.w3.org/TR/webauthn/#enumdef-publickeycredentialtype
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum PublicKeyCredentialType {
    PublicKey,
    // This is the default for all strings not covered above.
    // Unknown types should be ignored, instead of returning errors.
    Unknown,
}

impl ToCbor for PublicKeyCredentialType {
    fn write(&self, data: &mut Vec<u8>) {
        match self {
            PublicKeyCredentialType::PublicKey => "public-key",
            // We should never create this credential type.
            PublicKeyCredentialType::Unknown => "unknown",
        }
        .write(data);
    }
}

impl FromCbor for PublicKeyCredentialType {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        match read_str(data, status) {
            "public-key" => PublicKeyCredentialType::PublicKey,
            _ => PublicKeyCredentialType::Unknown,
        }
    }
}

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialparameters
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialParameter {
    pub cred_type: PublicKeyCredentialType,
    pub alg: SignatureAlgorithm,
}

impl FromCbor for PublicKeyCredentialParameter {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        Self {
            cred_type: map.required(key!("type")),
            alg: map.required(key!("alg")),
        }
    }
}

impl ToCbor for PublicKeyCredentialParameter {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!("alg"), &self.alg);
        map.put(key!("type"), &self.cred_type);
    }
}

// https://www.w3.org/TR/webauthn/#enumdef-authenticatortransport
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Sequence))]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum AuthenticatorTransport {
    Usb,
    Nfc,
    Ble,
    Hybrid,
    Internal,
}

impl ToCbor for AuthenticatorTransport {
    fn write(&self, data: &mut Vec<u8>) {
        match self {
            AuthenticatorTransport::Usb => "usb",
            AuthenticatorTransport::Nfc => "nfc",
            AuthenticatorTransport::Ble => "ble",
            AuthenticatorTransport::Hybrid => "hybrid",
            AuthenticatorTransport::Internal => "internal",
        }
        .write(data);
    }
}

impl TryFrom<&str> for AuthenticatorTransport {
    type Error = Ctap2StatusCode;

    fn try_from(transport: &str) -> CtapResult<Self> {
        match transport {
            "usb" => Ok(AuthenticatorTransport::Usb),
            "nfc" => Ok(AuthenticatorTransport::Nfc),
            "ble" => Ok(AuthenticatorTransport::Ble),
            "hybrid" => Ok(AuthenticatorTransport::Hybrid),
            "internal" => Ok(AuthenticatorTransport::Internal),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE),
        }
    }
}

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialdescriptor
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialDescriptor {
    pub key_type: PublicKeyCredentialType,
    pub key_id: Vec<u8>,
    pub transports: Option<Vec<AuthenticatorTransport>>,
}

struct KnownTransports(Vec<AuthenticatorTransport>);

impl FromCbor for KnownTransports {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut transports = Vec::new();
        read_array(data, status, &mut |data, status| {
            if let Ok(transport) = read_str(data, status).try_into() {
                transports.push(transport);
            }
        });
        KnownTransports(transports)
    }
}

impl FromCbor for PublicKeyCredentialDescriptor {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        let key_type = map.required(key!("type"));
        let key_id = map.required(key!("id"));
        // Unknown transports are ignored.
        let transports: Option<KnownTransports> = map.optional(key!("transports"));
        Self {
            key_type,
            key_id,
            transports: transports.map(|t| t.0),
        }
    }
}

impl ToCbor for PublicKeyCredentialDescriptor {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!("id"), &self.key_id);
        map.put(key!("type"), &self.key_type);
        map.put(key!("transports"), &self.transports);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct MakeCredentialExtensions {
    pub hmac_secret: bool,
    pub cred_protect: Option<CredentialProtectionPolicy>,
    pub min_pin_length: bool,
    pub cred_blob: Option<Vec<u8>>,
    pub large_blob_key: Option<bool>,
}

impl FromCbor for MakeCredentialExtensions {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        let hmac_secret = map.optional(key!("hmac-secret")).unwrap_or_default();
        let cred_protect = map.optional(key!("credProtect"));
        let min_pin_length = map.optional(key!("minPinLength")).unwrap_or_default();
        let cred_blob = map.optional(key!("credBlob"));
        let large_blob_key = map.optional(key!("largeBlobKey"));
        // Only true is a valid input.
        if large_blob_key == Some(false) {
            map.fail(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        Self {
            hmac_secret,
            cred_protect,
            min_pin_length,
            cred_blob,
            large_blob_key,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct GetAssertionExtensions {
    pub hmac_secret: Option<GetAssertionHmacSecretInput>,
    pub cred_blob: bool,
    pub large_blob_key: Option<bool>,
}

impl FromCbor for GetAssertionExtensions {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        let hmac_secret = map.optional(key!("hmac-secret"));
        let cred_blob = map.optional(key!("credBlob")).unwrap_or_default();
        let large_blob_key = map.optional(key!("largeBlobKey"));
        // Only true is a valid input.
        if large_blob_key == Some(false) {
            map.fail(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        Self {
            hmac_secret,
            cred_blob,
            large_blob_key,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct GetAssertionHmacSecretInput {
    pub key_agreement: CoseKey,
    pub salt_enc: Vec<u8>,
    pub salt_auth: Vec<u8>,
    pub pin_uv_auth_protocol: PinUvAuthProtocol,
}

impl FromCbor for GetAssertionHmacSecretInput {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        Self {
            key_agreement: map.required(key!(1)),
            salt_enc: map.required(key!(2)),
            salt_auth: map.required(key!(3)),
            pin_uv_auth_protocol: map.optional(key!(4)).unwrap_or(PinUvAuthProtocol::V1),
        }
    }
}

// Even though options are optional, we can use the default if not present.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct MakeCredentialOptions {
    pub rk: bool,
    pub uv: bool,
}

impl FromCbor for MakeCredentialOptions {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        let rk = map.optional(key!("rk")).unwrap_or(false);
        // In CTAP2.0, the up option is supposed to always fail when present.
        if map.optional(key!("up")) == Some(false) {
            map.fail(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        let uv = map.optional(key!("uv")).unwrap_or(false);
        Self { rk, uv }
    }
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct GetAssertionOptions {
    pub up: bool,
    pub uv: bool,
}

impl Default for GetAssertionOptions {
    fn default() -> Self {
        GetAssertionOptions {
            up: true,
            uv: false,
        }
    }
}

impl FromCbor for GetAssertionOptions {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        // Reading the value is only for returning the correct status code.
        if map.optional::<bool>(key!("rk")).is_some() {
            map.fail(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        Self {
            up: map.optional(key!("up")).unwrap_or(true),
            uv: map.optional(key!("uv")).unwrap_or(false),
        }
    }
}

// https://www.w3.org/TR/webauthn/#packed-attestation
#[derive(Debug, PartialEq, Eq)]
pub struct PackedAttestationStatement {
    pub alg: i64,
    pub sig: Vec<u8>,
    pub x5c: Option<Vec<Vec<u8>>>,
    pub ecdaa_key_id: Option<Vec<u8>>,
}

impl ToCbor for PackedAttestationStatement {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!("alg"), &self.alg);
        map.put(key!("sig"), &self.sig);
        map.put(key!("x5c"), &self.x5c);
        map.put(key!("ecdaaKeyId"), &self.ecdaa_key_id);
    }
}

/// Signature algorithm identifier, as specified for COSE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum SignatureAlgorithm {
    Es256 = ES256_ALGORITHM as isize,
    #[cfg(feature = "es384")]
    Es384 = ES384_ALGORITHM as isize,
    #[cfg(feature = "ed25519")]
    Eddsa = EDDSA_ALGORITHM as isize,
    // This is the default for all numbers not covered above.
    // Unknown types should be ignored, instead of returning errors.
    Unknown = 0,
}

impl ToCbor for SignatureAlgorithm {
    fn write(&self, data: &mut Vec<u8>) {
        (*self as i64).write(data);
    }
}

impl From<i64> for SignatureAlgorithm {
    fn from(int: i64) -> Self {
        match int {
            ES256_ALGORITHM => SignatureAlgorithm::Es256,
            #[cfg(feature = "es384")]
            ES384_ALGORITHM => SignatureAlgorithm::Es384,
            #[cfg(feature = "ed25519")]
            EDDSA_ALGORITHM => SignatureAlgorithm::Eddsa,
            _ => SignatureAlgorithm::Unknown,
        }
    }
}

impl FromCbor for SignatureAlgorithm {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        i64::read(data, status).into()
    }
}

/// The credProtect extension's policies for resident credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd)]
#[cfg_attr(test, derive(Sequence))]
#[allow(clippy::enum_variant_names)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum CredentialProtectionPolicy {
    /// The credential is always discoverable, as if it had no protection level.
    UserVerificationOptional = 0x01,
    /// The credential is discoverable with
    /// - an allowList,
    /// - an excludeList,
    /// - user verification.
    UserVerificationOptionalWithCredentialIdList = 0x02,
    /// The credentials is discoverable with user verification only.
    UserVerificationRequired = 0x03,
}

impl ToCbor for CredentialProtectionPolicy {
    fn write(&self, data: &mut Vec<u8>) {
        (*self as i64).write(data);
    }
}

impl FromCbor for CredentialProtectionPolicy {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        match i64::read(data, status) {
            0x01 => CredentialProtectionPolicy::UserVerificationOptional,
            0x02 => CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList,
            0x03 => CredentialProtectionPolicy::UserVerificationRequired,
            _ => {
                fail(status, Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                CredentialProtectionPolicy::UserVerificationRequired
            }
        }
    }
}

// https://www.w3.org/TR/webauthn/#public-key-credential-source
//
// Note that we only use the WebAuthn definition as an example. This data-structure is not specified
// by FIDO. In particular we may choose how we serialize and deserialize it.
#[derive(Clone, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct PublicKeyCredentialSource {
    pub key_type: PublicKeyCredentialType,
    pub credential_id: Vec<u8>,
    pub wrapped_private_key: RawCbor,
    pub rp_id: String,
    pub user_handle: Vec<u8>, // not optional, but nullable
    pub user_display_name: Option<String>,
    pub cred_protect_policy: Option<CredentialProtectionPolicy>,
    pub creation_order: u64,
    pub user_name: Option<String>,
    pub user_icon: Option<String>,
    pub cred_blob: Option<Vec<u8>>,
    pub large_blob_key: Option<Vec<u8>>,
}

// We serialize credentials for the persistent storage using CBOR maps. Each field of a credential
// is associated with a unique tag, implemented with a CBOR unsigned key.
enum PublicKeyCredentialSourceField {
    CredentialId = 0,
    RpId = 2,
    UserHandle = 3,
    UserDisplayName = 4,
    CredProtectPolicy = 6,
    CreationOrder = 7,
    UserName = 8,
    UserIcon = 9,
    CredBlob = 10,
    LargeBlobKey = 11,
    PrivateKey = 12,
    // When a field is removed, its tag should be reserved and not used for new fields. We document
    // those reserved tags below.
    // Reserved tags:
    // - EcdsaPrivateKey = 1,
    // - CredRandom = 5,
}

impl PublicKeyCredentialSource {
    /// Whether the private key can only be read with the credential ID, which is not stored.
    ///
    /// Then `credential_id` is `split_credential_tag` of the ID, and `wrapped_private_key` is a byte
    /// string instead of an array. That survives versions that drop unknown fields.
    pub fn is_split(&self) -> bool {
        matches!(self.wrapped_private_key.0.first(), Some(0x40..=0x5F))
    }

    // Relying parties do not need to provide the credential ID in an allow_list if true.
    pub fn is_discoverable(&self) -> bool {
        self.cred_protect_policy.is_none()
            || self.cred_protect_policy
                == Some(CredentialProtectionPolicy::UserVerificationOptional)
    }
}

impl FromCbor for PublicKeyCredentialSource {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        // We don't return whether there were unknown fields in the CBOR value. This means that
        // deserialization is not injective. In particular deserialization is only an inverse of
        // serialization at a given version of OpenSK. This is not a problem because:
        // 1. When a field is deprecated, its tag is reserved and never reused in future versions,
        //    including to be reintroduced with the same semantics. In other words, removing a field
        //    is permanent.
        // 2. OpenSK is never used with a more recent version of the storage. In particular, OpenSK
        //    is never rolled-back.
        // As a consequence, the unknown fields are only reserved fields and don't need to be
        // preserved.
        let mut map = MapReader::new(data, status);
        PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: map.required(key!(PublicKeyCredentialSourceField::CredentialId as i32)),
            rp_id: map.required(key!(PublicKeyCredentialSourceField::RpId as i32)),
            user_handle: map.required(key!(PublicKeyCredentialSourceField::UserHandle as i32)),
            user_display_name: map
                .optional(key!(PublicKeyCredentialSourceField::UserDisplayName as i32)),
            cred_protect_policy: map.optional(key!(
                PublicKeyCredentialSourceField::CredProtectPolicy as i32
            )),
            creation_order: map
                .optional(key!(PublicKeyCredentialSourceField::CreationOrder as i32))
                .unwrap_or(0),
            user_name: map.optional(key!(PublicKeyCredentialSourceField::UserName as i32)),
            user_icon: map.optional(key!(PublicKeyCredentialSourceField::UserIcon as i32)),
            cred_blob: map.optional(key!(PublicKeyCredentialSourceField::CredBlob as i32)),
            large_blob_key: map.optional(key!(PublicKeyCredentialSourceField::LargeBlobKey as i32)),
            wrapped_private_key: map
                .required(key!(PublicKeyCredentialSourceField::PrivateKey as i32)),
        }
    }
}

impl ToCbor for PublicKeyCredentialSource {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(
            key!(PublicKeyCredentialSourceField::CredentialId as i32),
            &self.credential_id,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::RpId as i32),
            &self.rp_id,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::UserHandle as i32),
            &self.user_handle,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::UserDisplayName as i32),
            &self.user_display_name,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::CredProtectPolicy as i32),
            &self.cred_protect_policy,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::CreationOrder as i32),
            &self.creation_order,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::UserName as i32),
            &self.user_name,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::UserIcon as i32),
            &self.user_icon,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::CredBlob as i32),
            &self.cred_blob,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::LargeBlobKey as i32),
            &self.large_blob_key,
        );
        map.put(
            key!(PublicKeyCredentialSourceField::PrivateKey as i32),
            &self.wrapped_private_key,
        );
    }
}

// The COSE key is used for both ECDH and ECDSA public keys for transmission.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct CoseKey {
    x_bytes: Vec<u8>,
    y_bytes: Option<Vec<u8>>,
    algorithm: i64,
    key_type: i64,
    curve: i64,
}

impl CoseKey {
    // This is the algorithm specifier for ECDH.
    // CTAP requests -25 which represents ECDH-ES + HKDF-256 here:
    // https://www.iana.org/assignments/cose/cose.xhtml#algorithms
    const ECDH_ALGORITHM: i64 = -25;
    // The parameter behind map key 1.
    const EC2_KEY_TYPE: i64 = 2;
    #[cfg(any(test, feature = "ed25519"))]
    const OKP_KEY_TYPE: i64 = 1;
    // The parameter behind map key -1.
    const P_256_CURVE: i64 = 1;
    #[cfg(feature = "es384")]
    const P_384_CURVE: i64 = 2;
    #[cfg(any(test, feature = "ed25519"))]
    const ED25519_CURVE: i64 = 6;

    /// Checks that the parameters are supported and match.
    fn check(&self) -> CtapResult<()> {
        let coordinate_size = match (self.algorithm, self.key_type, self.curve) {
            (Self::ECDH_ALGORITHM | ES256_ALGORITHM, Self::EC2_KEY_TYPE, Self::P_256_CURVE) => {
                EC_FIELD_SIZE
            }
            #[cfg(feature = "es384")]
            (ES384_ALGORITHM, Self::EC2_KEY_TYPE, Self::P_384_CURVE) => EC_P384_FIELD_SIZE,
            #[cfg(feature = "ed25519")]
            (EDDSA_ALGORITHM, Self::OKP_KEY_TYPE, Self::ED25519_CURVE) => EC_FIELD_SIZE,
            _ => return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM),
        };
        if self.x_bytes.len() != coordinate_size
            || self
                .y_bytes
                .as_ref()
                .is_some_and(|y| y.len() != coordinate_size)
        {
            return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
        }
        match (self.key_type, &self.y_bytes) {
            (Self::EC2_KEY_TYPE, None) => return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER),
            #[cfg(feature = "ed25519")]
            (Self::OKP_KEY_TYPE, Some(_)) => {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            _ => (),
        }
        Ok(())
    }

    pub fn from_ecdh_public_key<E: Env>(pk: EcdhPk<E>) -> Self {
        let mut x_bytes = [0; EC_FIELD_SIZE];
        let mut y_bytes = [0; EC_FIELD_SIZE];
        pk.to_coordinates(&mut x_bytes, &mut y_bytes);
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            algorithm: CoseKey::ECDH_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::P_256_CURVE,
        }
    }

    pub fn from_ecdsa_public_key<E: Env>(pk: EcdsaPk<E>) -> Self {
        Self::from_ecdsa_key(pk, ES256_ALGORITHM, Self::P_256_CURVE)
    }

    #[cfg(feature = "es384")]
    pub fn from_es384_public_key<E: Env>(pk: Ecdsa384Pk<E>) -> Self {
        Self::from_ecdsa_key(pk, ES384_ALGORITHM, Self::P_384_CURVE)
    }

    fn from_ecdsa_key<const N: usize>(pk: impl EcPublicKey<N>, algorithm: i64, curve: i64) -> Self {
        let mut x_bytes = [0; N];
        let mut y_bytes = [0; N];
        pk.to_coordinates(&mut x_bytes, &mut y_bytes);
        Self {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            algorithm,
            key_type: Self::EC2_KEY_TYPE,
            curve,
        }
    }

    #[cfg(feature = "ed25519")]
    pub fn from_ed25519_public_key<E: Env>(pk: Ed25519Pk<E>) -> Self {
        let mut x_bytes = [0; EC_FIELD_SIZE];
        pk.to_slice(&mut x_bytes);
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: None,
            algorithm: EDDSA_ALGORITHM,
            key_type: CoseKey::OKP_KEY_TYPE,
            curve: CoseKey::ED25519_CURVE,
        }
    }

    /// Returns the x and y coordinates, if the key is an ECDH public key.
    pub fn try_into_ecdh_public_key<E: Env>(&self) -> Result<EcdhPk<E>, Ctap2StatusCode> {
        let CoseKey {
            x_bytes,
            y_bytes,
            algorithm,
            key_type,
            curve,
        } = self;

        // Since algorithm can be used for different COSE key types, we check
        // whether the current type is correct for ECDH. For an OpenSSH bugfix,
        // the algorithm ES256_ALGORITHM is allowed here too.
        // https://github.com/google/OpenSK/issues/90
        if *algorithm != CoseKey::ECDH_ALGORITHM && *algorithm != ES256_ALGORITHM {
            return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
        }
        if *key_type != CoseKey::EC2_KEY_TYPE || *curve != CoseKey::P_256_CURVE {
            return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
        }
        let y_bytes = y_bytes
            .as_ref()
            .ok_or(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
        let invalid = Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER;
        let x = x_bytes.as_slice().try_into().map_err(|_| invalid)?;
        let y = y_bytes.as_slice().try_into().map_err(|_| invalid)?;
        EcdhPk::<E>::from_coordinates(x, y).ok_or(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
    }

    #[cfg(test)]
    pub fn example_ecdh_pubkey() -> Self {
        let x_bytes = [
            0x74, 0x4A, 0x48, 0xA0, 0xDC, 0x56, 0x9A, 0x42, 0x0B, 0x3F, 0x58, 0xBF, 0xD8, 0xD9,
            0x62, 0xCF, 0x3A, 0xEA, 0xB1, 0x5A, 0x32, 0x03, 0xC1, 0xA4, 0x23, 0x8B, 0x57, 0x75,
            0x74, 0xA4, 0x29, 0x50,
        ];
        let y_bytes = [
            0xCD, 0x93, 0x26, 0x4A, 0xAF, 0x2A, 0xBA, 0xD1, 0x09, 0x3D, 0x2E, 0xD6, 0x8C, 0xC0,
            0x59, 0xB1, 0xD9, 0xAB, 0xD7, 0x81, 0x71, 0x60, 0x35, 0xFE, 0xFF, 0xE8, 0xE1, 0x94,
            0x05, 0x60, 0xA0, 0xBC,
        ];
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            algorithm: CoseKey::ECDH_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::P_256_CURVE,
        }
    }
}

// This conversion accepts ECDH, ECDSA and Ed25519.
impl FromCbor for CoseKey {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        let key = CoseKey {
            x_bytes: map.required(key!(-2)),
            y_bytes: map.optional(key!(-3)),
            algorithm: map.required(key!(3)),
            key_type: map.required(key!(1)),
            curve: map.required(key!(-1)),
        };
        if let Err(error) = key.check() {
            map.fail(error);
        }
        key
    }
}

impl ToCbor for CoseKey {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(1), &self.key_type);
        map.put(key!(3), &self.algorithm);
        map.put(key!(-1), &self.curve);
        map.put(key!(-2), &self.x_bytes);
        map.put(key!(-3), &self.y_bytes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum PinUvAuthProtocol {
    V1 = 1,
    V2 = 2,
}

impl FromCbor for PinUvAuthProtocol {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        match u64::read(data, status) {
            1 => PinUvAuthProtocol::V1,
            2 => PinUvAuthProtocol::V2,
            _ => {
                fail(status, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                PinUvAuthProtocol::V2
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Sequence))]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum ClientPinSubCommand {
    GetPinRetries = 0x01,
    GetKeyAgreement = 0x02,
    SetPin = 0x03,
    ChangePin = 0x04,
    GetPinToken = 0x05,
    GetPinUvAuthTokenUsingUvWithPermissions = 0x06,
    GetUvRetries = 0x07,
    GetPinUvAuthTokenUsingPinWithPermissions = 0x09,
}

#[cfg(test)]
impl From<ClientPinSubCommand> for sk_cbor::Value {
    fn from(subcommand: ClientPinSubCommand) -> Self {
        (subcommand as u64).into()
    }
}

impl FromCbor for ClientPinSubCommand {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        match u64::read(data, status) {
            0x01 => ClientPinSubCommand::GetPinRetries,
            0x02 => ClientPinSubCommand::GetKeyAgreement,
            0x03 => ClientPinSubCommand::SetPin,
            0x04 => ClientPinSubCommand::ChangePin,
            0x05 => ClientPinSubCommand::GetPinToken,
            0x06 => ClientPinSubCommand::GetPinUvAuthTokenUsingUvWithPermissions,
            0x07 => ClientPinSubCommand::GetUvRetries,
            0x09 => ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions,
            _ => {
                fail(status, Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND);
                ClientPinSubCommand::GetPinRetries
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Sequence))]
pub enum ConfigSubCommand {
    EnableEnterpriseAttestation = 0x01,
    ToggleAlwaysUv = 0x02,
    SetMinPinLength = 0x03,
    VendorPrototype = 0xFF,
}

#[cfg(test)]
impl From<ConfigSubCommand> for sk_cbor::Value {
    fn from(subcommand: ConfigSubCommand) -> Self {
        (subcommand as u64).into()
    }
}

impl FromCbor for ConfigSubCommand {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        match u64::read(data, status) {
            0x01 => ConfigSubCommand::EnableEnterpriseAttestation,
            0x02 => ConfigSubCommand::ToggleAlwaysUv,
            0x03 => ConfigSubCommand::SetMinPinLength,
            0xFF => ConfigSubCommand::VendorPrototype,
            _ => {
                fail(status, Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND);
                ConfigSubCommand::EnableEnterpriseAttestation
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SetMinPinLengthParams {
    pub new_min_pin_length: Option<u8>,
    pub min_pin_length_rp_ids: Option<Vec<String>>,
    pub force_change_pin: Option<bool>,
}

struct RpIds(Vec<String>);

impl FromCbor for RpIds {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut rp_ids = Vec::new();
        read_array(data, status, &mut |data, status| {
            let rp_id = String::read(data, status);
            // An empty or longer entry is not a valid domain name, so compliant
            // platforms never send one. Such an input is only rejected later, when
            // storing the list fails because the serialized value is too large for
            // the persistent store.
            if rp_id.is_empty() || rp_id.len() > MAX_RP_ID_LENGTH {
                fail(status, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            rp_ids.push(rp_id);
        });
        RpIds(rp_ids)
    }
}

impl FromCbor for SetMinPinLengthParams {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        let new_min_pin_length = map.optional::<u64>(key!(0x01)).map(|length| {
            u8::try_from(length).unwrap_or_else(|_| {
                map.fail(Ctap2StatusCode::CTAP2_ERR_PIN_POLICY_VIOLATION);
                0
            })
        });
        let min_pin_length_rp_ids: Option<RpIds> = map.optional(key!(0x02));
        Self {
            new_min_pin_length,
            min_pin_length_rp_ids: min_pin_length_rp_ids.map(|r| r.0),
            force_change_pin: map.optional(key!(0x03)),
        }
    }
}

/// The level of enterprise attestation allowed in MakeCredential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum EnterpriseAttestationMode {
    /// Enterprise attestation is restricted to a list of RP IDs. Add your
    /// enterprises domain, e.g. "example.com", to the list below.
    VendorFacilitated = 0x01,
    /// All relying parties can request an enterprise attestation. The authenticator
    /// trusts the platform to filter requests.
    PlatformManaged = 0x02,
}

impl TryFrom<u64> for EnterpriseAttestationMode {
    type Error = Ctap2StatusCode;

    fn try_from(value: u64) -> CtapResult<Self> {
        match value {
            1 => Ok(EnterpriseAttestationMode::VendorFacilitated),
            2 => Ok(EnterpriseAttestationMode::PlatformManaged),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Sequence))]
pub enum CredentialManagementSubCommand {
    GetCredsMetadata = 0x01,
    EnumerateRpsBegin = 0x02,
    EnumerateRpsGetNextRp = 0x03,
    EnumerateCredentialsBegin = 0x04,
    EnumerateCredentialsGetNextCredential = 0x05,
    DeleteCredential = 0x06,
    UpdateUserInformation = 0x07,
}

#[cfg(test)]
impl From<CredentialManagementSubCommand> for sk_cbor::Value {
    fn from(subcommand: CredentialManagementSubCommand) -> Self {
        (subcommand as u64).into()
    }
}

impl FromCbor for CredentialManagementSubCommand {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        match u64::read(data, status) {
            0x01 => CredentialManagementSubCommand::GetCredsMetadata,
            0x02 => CredentialManagementSubCommand::EnumerateRpsBegin,
            0x03 => CredentialManagementSubCommand::EnumerateRpsGetNextRp,
            0x04 => CredentialManagementSubCommand::EnumerateCredentialsBegin,
            0x05 => CredentialManagementSubCommand::EnumerateCredentialsGetNextCredential,
            0x06 => CredentialManagementSubCommand::DeleteCredential,
            0x07 => CredentialManagementSubCommand::UpdateUserInformation,
            _ => {
                fail(status, Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND);
                CredentialManagementSubCommand::GetCredsMetadata
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CredentialManagementSubCommandParameters {
    pub rp_id_hash: Option<Vec<u8>>,
    pub credential_id: Option<PublicKeyCredentialDescriptor>,
    pub user: Option<PublicKeyCredentialUserEntity>,
}

impl FromCbor for CredentialManagementSubCommandParameters {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut map = MapReader::new(data, status);
        Self {
            rp_id_hash: map.optional(key!(0x01)),
            credential_id: map.optional(key!(0x02)),
            user: map.optional(key!(0x03)),
        }
    }
}

pub fn ok_or_missing<T>(value_option: Option<T>) -> CtapResult<T> {
    value_option.ok_or(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER)
}

#[cfg(test)]
mod test {
    use self::Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    use super::*;
    use crate::api::crypto::ec_signing::EcSecretKey;
    #[cfg(feature = "ed25519")]
    use crate::api::crypto::ec_signing::EdSecretKey;
    use crate::api::private_key::PrivateKey;
    use crate::api::rng::Rng;
    use crate::ctap::cbor_map::{convert_with_values, parse};
    #[cfg(feature = "es384")]
    use crate::env::Ecdsa384Sk;
    #[cfg(feature = "ed25519")]
    use crate::env::Ed25519Sk;
    use crate::env::test::TestEnv;
    use crate::env::{EcdsaSk, Env};
    use cbor::{
        cbor_array, cbor_bool, cbor_bytes, cbor_bytes_lit, cbor_false, cbor_int, cbor_map,
        cbor_null, cbor_text, cbor_unsigned,
    };
    use sk_cbor as cbor;

    convert_with_values! {
        read: PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity, PublicKeyCredentialType,
            PublicKeyCredentialParameter, PublicKeyCredentialDescriptor, MakeCredentialExtensions,
            GetAssertionExtensions, MakeCredentialOptions, GetAssertionOptions, SignatureAlgorithm,
            CredentialProtectionPolicy, PublicKeyCredentialSource, CoseKey, PinUvAuthProtocol,
            ClientPinSubCommand, ConfigSubCommand, SetMinPinLengthParams,
            CredentialManagementSubCommand, CredentialManagementSubCommandParameters;
        write: PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity, PublicKeyCredentialType,
            PublicKeyCredentialParameter, AuthenticatorTransport, PublicKeyCredentialDescriptor,
            PackedAttestationStatement, SignatureAlgorithm, CredentialProtectionPolicy,
            PublicKeyCredentialSource, CoseKey;
    }

    impl TryFrom<cbor::Value> for AuthenticatorTransport {
        type Error = Ctap2StatusCode;

        fn try_from(value: cbor::Value) -> CtapResult<Self> {
            extract_text_string(value)?.as_str().try_into()
        }
    }

    fn extract<T: FromCbor>(value: cbor::Value) -> CtapResult<T> {
        let mut data = Vec::new();
        cbor::write(value, &mut data).unwrap();
        parse(&data)
    }

    fn extract_unsigned(value: cbor::Value) -> CtapResult<u64> {
        extract(value)
    }

    fn extract_usize(value: cbor::Value) -> CtapResult<usize> {
        extract(value)
    }

    fn extract_integer(value: cbor::Value) -> CtapResult<i64> {
        extract(value)
    }

    fn extract_byte_string(value: cbor::Value) -> CtapResult<Vec<u8>> {
        extract(value)
    }

    fn extract_text_string(value: cbor::Value) -> CtapResult<String> {
        extract(value)
    }

    fn extract_bool(value: cbor::Value) -> CtapResult<bool> {
        extract(value)
    }

    fn extract_array(value: cbor::Value) -> CtapResult<Vec<cbor::Value>> {
        let items: Vec<RawCbor> = extract(value)?;
        Ok(items.into_iter().map(cbor::Value::from).collect())
    }

    fn extract_map(value: cbor::Value) -> CtapResult<Vec<(cbor::Value, cbor::Value)>> {
        let mut data = Vec::new();
        cbor::write(value.clone(), &mut data).unwrap();
        let mut status = Ok(());
        MapReader::new(&data, &mut status);
        status.map(|()| value.extract_map().unwrap())
    }

    #[test]
    fn test_extract_unsigned() {
        assert_eq!(extract_unsigned(cbor_int!(123)), Ok(123));
        assert_eq!(
            extract_unsigned(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_unsigned_limits() {
        assert_eq!(extract_unsigned(cbor_unsigned!(u64::MAX)), Ok(u64::MAX));
        assert_eq!(
            extract_unsigned(cbor_unsigned!((i64::MAX as u64) + 1)),
            Ok((i64::MAX as u64) + 1)
        );
        assert_eq!(extract_unsigned(cbor_int!(i64::MAX)), Ok(i64::MAX as u64));
        assert_eq!(extract_unsigned(cbor_int!(123)), Ok(123));
        assert_eq!(extract_unsigned(cbor_int!(1)), Ok(1));
        assert_eq!(extract_unsigned(cbor_int!(0)), Ok(0));
        assert_eq!(
            extract_unsigned(cbor_int!(-1)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_int!(-123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_int!(i64::MIN)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_usize() {
        assert_eq!(extract_usize(cbor_int!(123)), Ok(123));
        assert_eq!(extract_usize(cbor_int!(0)), Ok(0));
        // The largest value that fits a 32-bit usize is still accepted.
        assert_eq!(
            extract_usize(cbor_int!(u32::MAX as i64)),
            Ok(u32::MAX as usize)
        );
        assert_eq!(
            extract_usize(cbor_int!(-1)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_usize(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_usize(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_integer() {
        assert_eq!(extract_integer(cbor_int!(123)), Ok(123));
        assert_eq!(extract_integer(cbor_int!(-123)), Ok(-123));
        assert_eq!(
            extract_integer(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_integer_limits() {
        assert_eq!(
            extract_integer(cbor_unsigned!(u64::MAX)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_unsigned!((i64::MAX as u64) + 1)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_integer(cbor_int!(i64::MAX)), Ok(i64::MAX));
        assert_eq!(extract_integer(cbor_int!(123)), Ok(123));
        assert_eq!(extract_integer(cbor_int!(1)), Ok(1));
        assert_eq!(extract_integer(cbor_int!(0)), Ok(0));
        assert_eq!(extract_integer(cbor_int!(-1)), Ok(-1));
        assert_eq!(extract_integer(cbor_int!(-123)), Ok(-123));
        assert_eq!(extract_integer(cbor_int!(i64::MIN)), Ok(i64::MIN));
    }

    #[test]
    fn test_extract_byte_string() {
        assert_eq!(
            extract_byte_string(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_byte_string(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_byte_string(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_byte_string(cbor_bytes_lit!(b"")), Ok(Vec::new()));
        assert_eq!(
            extract_byte_string(cbor_bytes_lit!(b"bar")),
            Ok(b"bar".to_vec())
        );
        assert_eq!(
            extract_byte_string(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_byte_string(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_text_string() {
        assert_eq!(
            extract_text_string(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_text_string(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_text_string(cbor_text!("")), Ok(String::new()));
        assert_eq!(
            extract_text_string(cbor_text!("foo")),
            Ok(String::from("foo"))
        );
        assert_eq!(
            extract_text_string(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_text_string(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_text_string(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_array() {
        assert_eq!(
            extract_array(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_array(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_array(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_array(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_array(cbor_array![]), Ok(Vec::new()));
        assert_eq!(
            extract_array(cbor_array![
                123,
                cbor_null!(),
                "foo",
                cbor_array![],
                cbor_map! {},
            ]),
            Ok(vec![
                cbor_int!(123),
                cbor_null!(),
                cbor_text!("foo"),
                cbor_array![],
                cbor_map! {},
            ])
        );
        assert_eq!(
            extract_array(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_map() {
        assert_eq!(
            extract_map(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_map(cbor_map! {}), Ok(Vec::new()));
        assert_eq!(
            extract_map(cbor_map! {
                1 => cbor_false!(),
                b"bin" => -42,
                "foo" => b"bar",
            }),
            Ok(vec![
                (cbor_unsigned!(1), cbor_false!()),
                (cbor_bytes_lit!(b"bin"), cbor_int!(-42)),
                (cbor_text!("foo"), cbor_bytes_lit!(b"bar")),
            ])
        );
    }

    #[test]
    fn test_extract_bool() {
        assert_eq!(
            extract_bool(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_bool(cbor_bool!(true)), Ok(true));
        assert_eq!(extract_bool(cbor_bool!(false)), Ok(false));
        assert_eq!(
            extract_bool(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_bool(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_bool(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_bool(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_from_public_key_credential_rp_entity() {
        let cbor_rp_entity = cbor_map! {
            "id" => "example.com",
            "icon" => "example.com/icon.png",
            "name" => "Example",
        };
        let rp_entity = PublicKeyCredentialRpEntity::try_from(cbor_rp_entity);
        let expected_rp_entity = PublicKeyCredentialRpEntity {
            rp_id: "example.com".to_string(),
            rp_name: Some("Example".to_string()),
            rp_icon: Some("example.com/icon.png".to_string()),
        };
        assert_eq!(rp_entity, Ok(expected_rp_entity));
    }

    #[test]
    fn test_from_into_public_key_credential_user_entity() {
        let cbor_user_entity = cbor_map! {
            "id" => vec![0x1D, 0x1D, 0x1D, 0x1D],
            "icon" => "example.com/foo/icon.png",
            "name" => "foo",
            "displayName" => "bar",
        };
        let user_entity = PublicKeyCredentialUserEntity::try_from(cbor_user_entity.clone());
        let expected_user_entity = PublicKeyCredentialUserEntity {
            user_id: vec![0x1D, 0x1D, 0x1D, 0x1D],
            user_name: Some("foo".to_string()),
            user_display_name: Some("bar".to_string()),
            user_icon: Some("example.com/foo/icon.png".to_string()),
        };
        assert_eq!(user_entity, Ok(expected_user_entity));
        let created_cbor: cbor::Value = user_entity.unwrap().into();
        assert_eq!(created_cbor, cbor_user_entity);
    }

    #[test]
    fn test_from_into_public_key_credential_type() {
        let cbor_credential_type: cbor::Value = cbor_text!("public-key");
        let credential_type = PublicKeyCredentialType::try_from(cbor_credential_type.clone());
        let expected_credential_type = PublicKeyCredentialType::PublicKey;
        assert_eq!(credential_type, Ok(expected_credential_type));
        let created_cbor: cbor::Value = credential_type.unwrap().into();
        assert_eq!(created_cbor, cbor_credential_type);

        let cbor_unknown_type: cbor::Value = cbor_text!("unknown-type");
        let unknown_type = PublicKeyCredentialType::try_from(cbor_unknown_type);
        let expected_unknown_type = PublicKeyCredentialType::Unknown;
        assert_eq!(unknown_type, Ok(expected_unknown_type));
    }

    #[test]
    fn test_from_into_signature_algorithm_int() {
        let alg_int = SignatureAlgorithm::Es256 as i64;
        let signature_algorithm = SignatureAlgorithm::from(alg_int);
        assert_eq!(signature_algorithm, SignatureAlgorithm::Es256);

        #[cfg(feature = "ed25519")]
        {
            let alg_int = SignatureAlgorithm::Eddsa as i64;
            let signature_algorithm = SignatureAlgorithm::from(alg_int);
            assert_eq!(signature_algorithm, SignatureAlgorithm::Eddsa);
        }

        let unknown_alg_int = -1;
        let unknown_algorithm = SignatureAlgorithm::from(unknown_alg_int);
        assert_eq!(unknown_algorithm, SignatureAlgorithm::Unknown);
    }

    #[test]
    fn test_from_into_signature_algorithm() {
        let cbor_signature_algorithm: cbor::Value = cbor_int!(ES256_ALGORITHM);
        let signature_algorithm = SignatureAlgorithm::try_from(cbor_signature_algorithm.clone());
        let expected_signature_algorithm = SignatureAlgorithm::Es256;
        assert_eq!(signature_algorithm, Ok(expected_signature_algorithm));
        let created_cbor: cbor::Value = signature_algorithm.unwrap().into();
        assert_eq!(created_cbor, cbor_signature_algorithm);

        #[cfg(feature = "ed25519")]
        {
            let cbor_signature_algorithm: cbor::Value = cbor_int!(EDDSA_ALGORITHM);
            let signature_algorithm =
                SignatureAlgorithm::try_from(cbor_signature_algorithm.clone());
            let expected_signature_algorithm = SignatureAlgorithm::Eddsa;
            assert_eq!(signature_algorithm, Ok(expected_signature_algorithm));
            let created_cbor: cbor::Value = signature_algorithm.unwrap().into();
            assert_eq!(created_cbor, cbor_signature_algorithm);
        }

        let cbor_unknown_algorithm: cbor::Value = cbor_int!(-1);
        let unknown_algorithm = SignatureAlgorithm::try_from(cbor_unknown_algorithm);
        let expected_unknown_algorithm = SignatureAlgorithm::Unknown;
        assert_eq!(unknown_algorithm, Ok(expected_unknown_algorithm));
    }

    #[test]
    fn test_cred_protection_policy_order() {
        assert!(
            CredentialProtectionPolicy::UserVerificationOptional
                < CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList
        );
        assert!(
            CredentialProtectionPolicy::UserVerificationOptional
                < CredentialProtectionPolicy::UserVerificationRequired
        );
        assert!(
            CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList
                < CredentialProtectionPolicy::UserVerificationRequired
        );
    }

    #[test]
    fn test_from_into_cred_protection_policy() {
        let cbor_policy: cbor::Value = CredentialProtectionPolicy::UserVerificationOptional.into();
        let policy = CredentialProtectionPolicy::try_from(cbor_policy.clone());
        let expected_policy = CredentialProtectionPolicy::UserVerificationOptional;
        assert_eq!(policy, Ok(expected_policy));
        let created_cbor: cbor::Value = policy.unwrap().into();
        assert_eq!(created_cbor, cbor_policy);

        let cbor_policy_error: cbor::Value = cbor_int!(-1);
        let policy_error = CredentialProtectionPolicy::try_from(cbor_policy_error);
        let expected_error = Err(Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
        assert_eq!(policy_error, expected_error);

        for policy in all::<CredentialProtectionPolicy>() {
            let created_cbor: cbor::Value = policy.into();
            let reconstructed = CredentialProtectionPolicy::try_from(created_cbor).unwrap();
            assert_eq!(policy, reconstructed);
        }
    }

    #[test]
    fn test_from_into_authenticator_transport() {
        let cbor_authenticator_transport: cbor::Value = cbor_text!("usb");
        let authenticator_transport =
            AuthenticatorTransport::try_from(cbor_authenticator_transport.clone());
        let expected_authenticator_transport = AuthenticatorTransport::Usb;
        assert_eq!(
            authenticator_transport,
            Ok(expected_authenticator_transport)
        );
        let created_cbor: cbor::Value = authenticator_transport.unwrap().into();
        assert_eq!(created_cbor, cbor_authenticator_transport);

        for transport in all::<AuthenticatorTransport>() {
            let created_cbor: cbor::Value = transport.clone().into();
            let reconstructed = AuthenticatorTransport::try_from(created_cbor).unwrap();
            assert_eq!(transport, reconstructed);
        }
    }

    fn test_from_into_public_key_credential_parameter(
        alg_int: i64,
        signature_algorithm: SignatureAlgorithm,
    ) {
        let cbor_credential_parameter = cbor_map! {
            "alg" => alg_int,
            "type" => "public-key",
        };
        let credential_parameter =
            PublicKeyCredentialParameter::try_from(cbor_credential_parameter.clone());
        let expected_credential_parameter = PublicKeyCredentialParameter {
            cred_type: PublicKeyCredentialType::PublicKey,
            alg: signature_algorithm,
        };
        assert_eq!(credential_parameter, Ok(expected_credential_parameter));
        let created_cbor: cbor::Value = credential_parameter.unwrap().into();
        assert_eq!(created_cbor, cbor_credential_parameter);
    }

    #[test]
    fn test_from_into_ecdsa_public_key_credential_parameter() {
        test_from_into_public_key_credential_parameter(ES256_ALGORITHM, SignatureAlgorithm::Es256);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_into_ed25519_public_key_credential_parameter() {
        test_from_into_public_key_credential_parameter(EDDSA_ALGORITHM, SignatureAlgorithm::Eddsa);
    }

    #[test]
    fn test_from_into_public_key_credential_descriptor() {
        let cbor_credential_descriptor = cbor_map! {
            "id" => vec![0x2D, 0x2D, 0x2D, 0x2D],
            "type" => "public-key",
            "transports" => cbor_array!["usb"],
        };
        let credential_descriptor =
            PublicKeyCredentialDescriptor::try_from(cbor_credential_descriptor.clone());
        let expected_credential_descriptor = PublicKeyCredentialDescriptor {
            key_type: PublicKeyCredentialType::PublicKey,
            key_id: vec![0x2D, 0x2D, 0x2D, 0x2D],
            transports: Some(vec![AuthenticatorTransport::Usb]),
        };
        assert_eq!(credential_descriptor, Ok(expected_credential_descriptor));
        let created_cbor: cbor::Value = credential_descriptor.unwrap().into();
        assert_eq!(created_cbor, cbor_credential_descriptor);

        let cbor_unknown_transport_descriptor = cbor_map! {
            "id" => vec![0x2D, 0x2D, 0x2D, 0x2D],
            "type" => "public-key",
            "transports" => cbor_array!["usb", "hybrid", "unknown-transport"],
        };
        assert_eq!(
            PublicKeyCredentialDescriptor::try_from(cbor_unknown_transport_descriptor),
            Ok(PublicKeyCredentialDescriptor {
                key_type: PublicKeyCredentialType::PublicKey,
                key_id: vec![0x2D, 0x2D, 0x2D, 0x2D],
                transports: Some(vec![
                    AuthenticatorTransport::Usb,
                    AuthenticatorTransport::Hybrid,
                ]),
            })
        );

        let cbor_invalid_transport_descriptor = cbor_map! {
            "id" => vec![0x2D, 0x2D, 0x2D, 0x2D],
            "type" => "public-key",
            "transports" => cbor_array![123],
        };
        assert_eq!(
            PublicKeyCredentialDescriptor::try_from(cbor_invalid_transport_descriptor),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_from_make_credential_extensions() {
        let cbor_extensions = cbor_map! {
            "credBlob" => vec![0xCB],
            "credProtect" => CredentialProtectionPolicy::UserVerificationRequired,
            "hmac-secret" => true,
            "largeBlobKey" => true,
            "minPinLength" => true,
        };
        let extensions = MakeCredentialExtensions::try_from(cbor_extensions);
        let expected_extensions = MakeCredentialExtensions {
            hmac_secret: true,
            cred_protect: Some(CredentialProtectionPolicy::UserVerificationRequired),
            min_pin_length: true,
            cred_blob: Some(vec![0xCB]),
            large_blob_key: Some(true),
        };
        assert_eq!(extensions, Ok(expected_extensions));
    }

    #[test]
    fn test_from_get_assertion_extensions_default_protocol() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let cbor_extensions = cbor_map! {
            "credBlob" => true,
            "hmac-secret" => cbor_map! {
                1 => cbor::Value::from(cose_key.clone()),
                2 => vec![0x02; 32],
                3 => vec![0x03; 16],
            },
            "largeBlobKey" => true,
        };
        let extensions = GetAssertionExtensions::try_from(cbor_extensions);
        let expected_input = GetAssertionHmacSecretInput {
            key_agreement: cose_key,
            salt_enc: vec![0x02; 32],
            salt_auth: vec![0x03; 16],
            pin_uv_auth_protocol: PinUvAuthProtocol::V1,
        };
        let expected_extensions = GetAssertionExtensions {
            hmac_secret: Some(expected_input),
            cred_blob: true,
            large_blob_key: Some(true),
        };
        assert_eq!(extensions, Ok(expected_extensions));
    }

    #[test]
    fn test_from_get_assertion_extensions_with_protocol() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let cbor_extensions = cbor_map! {
            "credBlob" => true,
            "hmac-secret" => cbor_map! {
                1 => cbor::Value::from(cose_key.clone()),
                2 => vec![0x02; 32],
                3 => vec![0x03; 16],
                4 => 2,
            },
            "largeBlobKey" => true,
        };
        let extensions = GetAssertionExtensions::try_from(cbor_extensions);
        let expected_input = GetAssertionHmacSecretInput {
            key_agreement: cose_key,
            salt_enc: vec![0x02; 32],
            salt_auth: vec![0x03; 16],
            pin_uv_auth_protocol: PinUvAuthProtocol::V2,
        };
        let expected_extensions = GetAssertionExtensions {
            hmac_secret: Some(expected_input),
            cred_blob: true,
            large_blob_key: Some(true),
        };
        assert_eq!(extensions, Ok(expected_extensions));
        // TODO more tests, check default
    }

    #[test]
    fn test_from_make_credential_options() {
        let cbor_make_options = cbor_map! {
            "rk" => true,
            "uv" => false,
        };
        let make_options = MakeCredentialOptions::try_from(cbor_make_options);
        let expected_make_options = MakeCredentialOptions {
            rk: true,
            uv: false,
        };
        assert_eq!(make_options, Ok(expected_make_options));
    }

    #[test]
    fn test_from_get_assertion_options() {
        let cbor_get_assertion = cbor_map! {
            "up" => true,
            "uv" => false,
        };
        let get_assertion = GetAssertionOptions::try_from(cbor_get_assertion);
        let expected_get_assertion = GetAssertionOptions {
            up: true,
            uv: false,
        };
        assert_eq!(get_assertion, Ok(expected_get_assertion));
    }

    #[test]
    fn test_into_packed_attestation_statement() {
        let certificate = cbor_bytes![vec![0x5C, 0x5C, 0x5C, 0x5C]];
        let cbor_packed_attestation_statement = cbor_map! {
            "alg" => 1,
            "sig" => vec![0x55, 0x55, 0x55, 0x55],
            "x5c" => cbor_array![certificate],
            "ecdaaKeyId" => vec![0xEC, 0xDA, 0x1D],
        };
        let packed_attestation_statement = PackedAttestationStatement {
            alg: 1,
            sig: vec![0x55, 0x55, 0x55, 0x55],
            x5c: Some(vec![vec![0x5C, 0x5C, 0x5C, 0x5C]]),
            ecdaa_key_id: Some(vec![0xEC, 0xDA, 0x1D]),
        };
        let created_cbor: cbor::Value = packed_attestation_statement.into();
        assert_eq!(created_cbor, cbor_packed_attestation_statement);
    }

    #[test]
    fn test_from_into_cose_key_cbor_double_coordinates() {
        for algorithm in &[CoseKey::ECDH_ALGORITHM, ES256_ALGORITHM] {
            let cbor_value = cbor_map! {
                1 => CoseKey::EC2_KEY_TYPE,
                3 => algorithm,
                -1 => CoseKey::P_256_CURVE,
                -2 => [0u8; 32],
                -3 => [0u8; 32],
            };
            let cose_key = CoseKey::try_from(cbor_value.clone()).unwrap();
            let created_cbor_value = cbor::Value::from(cose_key);
            assert_eq!(created_cbor_value, cbor_value);
        }
    }

    #[test]
    fn test_cose_key_from_incorrect_cbor() {
        let cbor_value = cbor_map! {
            1 => CoseKey::OKP_KEY_TYPE,
            3 => ES256_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(
            cose_key,
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => EDDSA_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(
            cose_key,
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::ED25519_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(
            cose_key,
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => ES256_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 33],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(cose_key, Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER));

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(cose_key, Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER));
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_into_cose_key_cbor_ed25519() {
        let cbor_value = cbor_map! {
            1 => CoseKey::OKP_KEY_TYPE,
            3 => EDDSA_ALGORITHM,
            -1 => CoseKey::ED25519_CURVE,
            -2 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone()).unwrap();
        let created_cbor_value = cbor::Value::from(cose_key);
        assert_eq!(created_cbor_value, cbor_value);
    }

    #[test]
    #[cfg(feature = "es384")]
    fn es384_cose_coordinates() {
        let key = |curve: i64, x_size, y_size| {
            cbor_map! {
                1 => 2, 3 => -35, -1 => curve, -2 => vec![0u8; x_size], -3 => vec![0u8; y_size],
            }
        };
        let encoded = key(2, EC_P384_FIELD_SIZE, EC_P384_FIELD_SIZE);
        let parsed = CoseKey::try_from(encoded.clone()).unwrap();
        assert_eq!(cbor::Value::from(parsed.clone()), encoded);
        assert_eq!(
            parsed.try_into_ecdh_public_key::<TestEnv>().err(),
            Some(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
        assert_eq!(
            CoseKey::try_from(key(1, EC_P384_FIELD_SIZE, EC_P384_FIELD_SIZE)),
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
        assert_eq!(
            CoseKey::try_from(key(2, EC_FIELD_SIZE, EC_P384_FIELD_SIZE)),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
        assert_eq!(
            CoseKey::try_from(key(2, EC_P384_FIELD_SIZE, EC_P384_FIELD_SIZE - 1)),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
        let missing_y = cbor_map! {
            1 => 2, 3 => -35, -1 => 2, -2 => vec![0u8; EC_P384_FIELD_SIZE],
        };
        assert_eq!(
            CoseKey::try_from(missing_y),
            Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER)
        );
    }

    #[test]
    fn test_cose_key_unknown_algorithm() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            // unknown algorithm
            3 => 0,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
    }

    #[test]
    fn test_cose_key_unknown_type() {
        let cbor_value = cbor_map! {
            // unknown type
            1 => 0,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
    }

    #[test]
    fn test_cose_key_unknown_curve() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            // unknown curve
            -1 => 0,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
    }

    #[test]
    fn test_cose_key_wrong_length_x() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            // wrong length
            -2 => [0u8; 31],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn test_cose_key_wrong_length_y() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            // wrong length
            -3 => [0u8; 33],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn test_from_into_cose_key_ecdh() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let created_pk = cose_key
            .clone()
            .try_into_ecdh_public_key::<TestEnv>()
            .unwrap();
        let new_cose_key = CoseKey::from_ecdh_public_key::<TestEnv>(created_pk);
        assert_eq!(cose_key, new_cose_key);
    }

    #[test]
    fn test_from_cose_key_ecdsa() {
        let mut env = TestEnv::default();
        let ecdsa_sk = EcdsaSk::<TestEnv>::random(env.rng()).unwrap();
        let ecdsa_pk = ecdsa_sk.public_key();
        let mut x_bytes = [0u8; EC_FIELD_SIZE];
        let mut y_bytes = [0u8; EC_FIELD_SIZE];
        ecdsa_pk.to_coordinates(&mut x_bytes, &mut y_bytes);
        let cose_key = CoseKey::from_ecdsa_public_key::<TestEnv>(ecdsa_pk);
        assert_eq!(cose_key.x_bytes, x_bytes);
        assert_eq!(cose_key.y_bytes.as_deref(), Some(y_bytes.as_slice()));
        assert_eq!(cose_key.algorithm, ES256_ALGORITHM);
    }

    #[test]
    #[cfg(feature = "es384")]
    fn test_from_cose_key_es384() {
        let mut env = TestEnv::default();
        let es384_sk = Ecdsa384Sk::<TestEnv>::random(env.rng()).unwrap();
        let es384_pk = es384_sk.public_key();
        let mut x_bytes = [0u8; EC_P384_FIELD_SIZE];
        let mut y_bytes = [0u8; EC_P384_FIELD_SIZE];
        es384_pk.to_coordinates(&mut x_bytes, &mut y_bytes);
        let cose_key = CoseKey::from_es384_public_key::<TestEnv>(es384_pk);
        assert_eq!(cose_key.x_bytes, x_bytes);
        assert_eq!(cose_key.y_bytes.as_deref(), Some(y_bytes.as_slice()));
        assert_eq!(cose_key.algorithm, ES384_ALGORITHM);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_cose_key_ed25519() {
        let mut env = TestEnv::default();
        let ed25519_sk = Ed25519Sk::<TestEnv>::random(env.rng()).unwrap();
        let ed25519_pk = ed25519_sk.public_key();
        let mut x_bytes = [0u8; EC_FIELD_SIZE];
        ed25519_pk.to_slice(&mut x_bytes);
        let cose_key = CoseKey::from_ed25519_public_key::<TestEnv>(ed25519_pk);
        assert_eq!(cose_key.x_bytes, x_bytes);
        assert_eq!(cose_key.y_bytes, None);
        assert_eq!(cose_key.algorithm, EDDSA_ALGORITHM);
    }

    #[test]
    fn test_from_pin_uv_auth_protocol() {
        let cbor_protocol: cbor::Value = cbor_int!(0x01);
        assert_eq!(
            PinUvAuthProtocol::try_from(cbor_protocol),
            Ok(PinUvAuthProtocol::V1)
        );
        let cbor_protocol: cbor::Value = cbor_int!(0x02);
        assert_eq!(
            PinUvAuthProtocol::try_from(cbor_protocol),
            Ok(PinUvAuthProtocol::V2)
        );
        let cbor_protocol: cbor::Value = cbor_int!(0x03);
        assert_eq!(
            PinUvAuthProtocol::try_from(cbor_protocol),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn test_from_into_client_pin_sub_command() {
        let cbor_sub_command: cbor::Value = cbor_int!(0x01);
        let sub_command = ClientPinSubCommand::try_from(cbor_sub_command.clone());
        let expected_sub_command = ClientPinSubCommand::GetPinRetries;
        assert_eq!(sub_command, Ok(expected_sub_command));
        let created_cbor: cbor::Value = sub_command.unwrap().into();
        assert_eq!(created_cbor, cbor_sub_command);

        for command in all::<ClientPinSubCommand>() {
            let created_cbor: cbor::Value = command.clone().into();
            let reconstructed = ClientPinSubCommand::try_from(created_cbor).unwrap();
            assert_eq!(command, reconstructed);
        }
    }

    #[test]
    fn test_from_into_config_sub_command() {
        let cbor_sub_command: cbor::Value = cbor_int!(0x01);
        let sub_command = ConfigSubCommand::try_from(cbor_sub_command.clone());
        let expected_sub_command = ConfigSubCommand::EnableEnterpriseAttestation;
        assert_eq!(sub_command, Ok(expected_sub_command));
        let created_cbor: cbor::Value = sub_command.unwrap().into();
        assert_eq!(created_cbor, cbor_sub_command);

        for command in all::<ConfigSubCommand>() {
            let created_cbor: cbor::Value = command.into();
            let reconstructed = ConfigSubCommand::try_from(created_cbor).unwrap();
            assert_eq!(command, reconstructed);
        }
    }

    #[test]
    fn test_from_set_min_pin_length_params() {
        let params = SetMinPinLengthParams {
            new_min_pin_length: Some(6),
            min_pin_length_rp_ids: Some(vec!["example.com".to_string()]),
            force_change_pin: Some(true),
        };
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!("example.com".to_string()),
            0x03 => true,
        };
        let reconstructed_params = SetMinPinLengthParams::try_from(cbor_params);
        assert_eq!(reconstructed_params, Ok(params));
    }

    #[test]
    fn test_from_set_min_pin_length_params_empty_rp_id() {
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!(""),
            0x03 => true,
        };
        assert_eq!(
            SetMinPinLengthParams::try_from(cbor_params),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER),
        );
    }

    #[test]
    fn test_from_set_min_pin_length_params_rp_id_too_long() {
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!("r".repeat(MAX_RP_ID_LENGTH + 1)),
            0x03 => true,
        };
        assert_eq!(
            SetMinPinLengthParams::try_from(cbor_params),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER),
        );
    }

    #[test]
    fn test_from_set_min_pin_length_params_longest_rp_id() {
        let params = SetMinPinLengthParams {
            new_min_pin_length: Some(6),
            min_pin_length_rp_ids: Some(vec!["r".repeat(MAX_RP_ID_LENGTH)]),
            force_change_pin: None,
        };
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!("r".repeat(MAX_RP_ID_LENGTH)),
        };
        assert_eq!(SetMinPinLengthParams::try_from(cbor_params), Ok(params));
    }

    #[test]
    fn test_from_enterprise_attestation_mode() {
        assert_eq!(
            EnterpriseAttestationMode::try_from(0),
            Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION),
        );
        assert_eq!(
            EnterpriseAttestationMode::try_from(1),
            Ok(EnterpriseAttestationMode::VendorFacilitated),
        );
        assert_eq!(
            EnterpriseAttestationMode::try_from(2),
            Ok(EnterpriseAttestationMode::PlatformManaged),
        );
        assert_eq!(
            EnterpriseAttestationMode::try_from(3),
            Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION),
        );
    }

    #[test]
    fn test_from_into_cred_management_sub_command() {
        let cbor_sub_command: cbor::Value = cbor_int!(0x01);
        let sub_command = CredentialManagementSubCommand::try_from(cbor_sub_command.clone());
        let expected_sub_command = CredentialManagementSubCommand::GetCredsMetadata;
        assert_eq!(sub_command, Ok(expected_sub_command));
        let created_cbor: cbor::Value = sub_command.unwrap().into();
        assert_eq!(created_cbor, cbor_sub_command);

        for command in all::<CredentialManagementSubCommand>() {
            let created_cbor: cbor::Value = command.into();
            let reconstructed = CredentialManagementSubCommand::try_from(created_cbor).unwrap();
            assert_eq!(command, reconstructed);
        }
    }

    #[test]
    fn test_from_cred_management_sub_command_params() {
        let credential_id = PublicKeyCredentialDescriptor {
            key_type: PublicKeyCredentialType::PublicKey,
            key_id: vec![0x2D, 0x2D, 0x2D, 0x2D],
            transports: Some(vec![AuthenticatorTransport::Usb]),
        };
        let user_entity = PublicKeyCredentialUserEntity {
            user_id: vec![0x1D, 0x1D, 0x1D, 0x1D],
            user_name: Some("foo".to_string()),
            user_display_name: Some("bar".to_string()),
            user_icon: Some("example.com/foo/icon.png".to_string()),
        };
        let cbor_sub_command_params = cbor_map! {
            0x01 => vec![0x1D; 32],
            0x02 => credential_id.clone(),
            0x03 => user_entity.clone(),
        };
        let sub_command_params =
            CredentialManagementSubCommandParameters::try_from(cbor_sub_command_params);
        let expected_sub_command_params = CredentialManagementSubCommandParameters {
            rp_id_hash: Some(vec![0x1D; 32]),
            credential_id: Some(credential_id),
            user: Some(user_entity),
        };
        assert_eq!(sub_command_params, Ok(expected_sub_command_params));
    }

    #[test]
    fn test_credential_source_cbor_round_trip() {
        let mut env = TestEnv::default();
        let private_key = PrivateKey::new_ecdsa(&mut env).unwrap();
        let credential = PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: env.rng().gen_uniform_u8x32().to_vec(),
            wrapped_private_key: private_key.to_cbor(),
            rp_id: "example.com".to_string(),
            user_handle: b"foo".to_vec(),
            user_display_name: None,
            cred_protect_policy: None,
            creation_order: 0,
            user_name: None,
            user_icon: None,
            cred_blob: None,
            large_blob_key: None,
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            user_display_name: Some("Display Name".to_string()),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            cred_protect_policy: Some(CredentialProtectionPolicy::UserVerificationOptional),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            user_name: Some("name".to_string()),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            user_icon: Some("icon".to_string()),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            cred_blob: Some(vec![0xCB]),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            large_blob_key: Some(vec![0x1B]),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential)
        );
    }

    #[test]
    fn test_credential_source_invalid_cbor() {
        assert!(PublicKeyCredentialSource::try_from(cbor_false!()).is_err());
        assert!(PublicKeyCredentialSource::try_from(cbor_array!(false)).is_err());
        assert!(PublicKeyCredentialSource::try_from(cbor_array!(b"foo".to_vec())).is_err());
    }
}
