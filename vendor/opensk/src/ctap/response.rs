// Copyright 2019-2021 Google LLC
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

use super::cbor_map::{MAP, MapWriter, ToCbor, key, write_head};
use super::data_formats::{
    AuthenticatorTransport, CoseKey, CredentialProtectionPolicy, PackedAttestationStatement,
    PublicKeyCredentialDescriptor, PublicKeyCredentialParameter, PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
};
#[cfg(feature = "fingerprint")]
use super::fingerprint::TemplateInfo;
#[cfg(feature = "fingerprint")]
use crate::api::fingerprint::Ctap2EnrollFeedback;
use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum ResponseData {
    AuthenticatorMakeCredential(AuthenticatorMakeCredentialResponse),
    AuthenticatorGetAssertion(AuthenticatorGetAssertionResponse),
    AuthenticatorGetNextAssertion(AuthenticatorGetAssertionResponse),
    AuthenticatorGetInfo(AuthenticatorGetInfoResponse),
    AuthenticatorClientPin(Option<AuthenticatorClientPinResponse>),
    AuthenticatorReset,
    #[cfg(feature = "fingerprint")]
    AuthenticatorBioEnrollment(Option<AuthenticatorBioEnrollmentResponse>),
    AuthenticatorCredentialManagement(Option<AuthenticatorCredentialManagementResponse>),
    AuthenticatorSelection,
    AuthenticatorLargeBlobs(Option<AuthenticatorLargeBlobsResponse>),
    #[cfg(feature = "config_command")]
    AuthenticatorConfig,
}

impl ToCbor for ResponseData {
    fn write(&self, data: &mut Vec<u8>) {
        match self {
            ResponseData::AuthenticatorMakeCredential(response) => response.write(data),
            ResponseData::AuthenticatorGetAssertion(response) => response.write(data),
            ResponseData::AuthenticatorGetNextAssertion(response) => response.write(data),
            ResponseData::AuthenticatorGetInfo(response) => response.write(data),
            ResponseData::AuthenticatorClientPin(response) => response.write(data),
            ResponseData::AuthenticatorReset => (),
            #[cfg(feature = "fingerprint")]
            ResponseData::AuthenticatorBioEnrollment(response) => response.write(data),
            ResponseData::AuthenticatorCredentialManagement(response) => response.write(data),
            ResponseData::AuthenticatorSelection => (),
            ResponseData::AuthenticatorLargeBlobs(response) => response.write(data),
            #[cfg(feature = "config_command")]
            ResponseData::AuthenticatorConfig => (),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticatorMakeCredentialResponse {
    pub fmt: &'static str,
    pub auth_data: Vec<u8>,
    pub att_stmt: PackedAttestationStatement,
    pub ep_att: Option<bool>,
    pub large_blob_key: Option<Vec<u8>>,
}

impl ToCbor for AuthenticatorMakeCredentialResponse {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(0x01), &self.fmt);
        map.put(key!(0x02), &self.auth_data);
        map.put(key!(0x03), &self.att_stmt);
        map.put(key!(0x04), &self.ep_att);
        map.put(key!(0x05), &self.large_blob_key);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticatorGetAssertionResponse {
    pub credential: Option<PublicKeyCredentialDescriptor>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user: Option<PublicKeyCredentialUserEntity>,
    pub number_of_credentials: Option<u64>,
    // 0x06: userSelected missing as we don't support displays.
    pub large_blob_key: Option<Vec<u8>>,
}

impl ToCbor for AuthenticatorGetAssertionResponse {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(0x01), &self.credential);
        map.put(key!(0x02), &self.auth_data);
        map.put(key!(0x03), &self.signature);
        map.put(key!(0x04), &self.user);
        map.put(key!(0x05), &self.number_of_credentials);
        map.put(key!(0x07), &self.large_blob_key);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticatorGetInfoResponse {
    pub versions: Vec<&'static str>,
    pub extensions: Option<Vec<&'static str>>,
    pub aaguid: [u8; 16],
    pub options: Option<Vec<(&'static str, bool)>>,
    pub max_msg_size: Option<u64>,
    pub pin_protocols: Option<Vec<u64>>,
    pub max_credential_count_in_list: Option<u64>,
    pub max_credential_id_length: Option<u64>,
    pub transports: Option<Vec<AuthenticatorTransport>>,
    pub algorithms: Option<Vec<PublicKeyCredentialParameter>>,
    pub max_serialized_large_blob_array: Option<u64>,
    pub force_pin_change: Option<bool>,
    pub min_pin_length: u8,
    pub firmware_version: Option<u64>,
    pub max_cred_blob_length: Option<u64>,
    pub max_rp_ids_for_set_min_pin_length: Option<u64>,
    pub preferred_platform_uv_attempts: Option<u64>,
    pub uv_modality: Option<u64>,
    pub certifications: Option<Vec<(&'static str, i64)>>,
    pub remaining_discoverable_credentials: Option<u64>,
    // - 0x15: vendorPrototypeConfigCommands missing as we don't support it.
    pub uv_count_since_last_pin_entry: Option<u64>,
}

/// A map with text keys, which must be in canonical order.
struct TextMap<'a, T>(&'a Vec<(&'static str, T)>);

impl<T: ToCbor> ToCbor for TextMap<'_, T> {
    fn write(&self, data: &mut Vec<u8>) {
        write_head(data, MAP, self.0.len() as u64);
        for (key, value) in self.0 {
            key.write(data);
            value.write(data);
        }
    }
}

impl ToCbor for AuthenticatorGetInfoResponse {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(0x01), &self.versions);
        map.put(key!(0x02), &self.extensions);
        map.put(key!(0x03), &&self.aaguid[..]);
        map.put(key!(0x04), &self.options.as_ref().map(TextMap));
        map.put(key!(0x05), &self.max_msg_size);
        map.put(key!(0x06), &self.pin_protocols);
        map.put(key!(0x07), &self.max_credential_count_in_list);
        map.put(key!(0x08), &self.max_credential_id_length);
        map.put(key!(0x09), &self.transports);
        map.put(key!(0x0A), &self.algorithms);
        map.put(key!(0x0B), &self.max_serialized_large_blob_array);
        map.put(key!(0x0C), &self.force_pin_change);
        map.put(key!(0x0D), &(self.min_pin_length as u64));
        map.put(key!(0x0E), &self.firmware_version);
        map.put(key!(0x0F), &self.max_cred_blob_length);
        map.put(key!(0x10), &self.max_rp_ids_for_set_min_pin_length);
        map.put(key!(0x11), &self.preferred_platform_uv_attempts);
        map.put(key!(0x12), &self.uv_modality);
        map.put(key!(0x13), &self.certifications.as_ref().map(TextMap));
        map.put(key!(0x14), &self.remaining_discoverable_credentials);
        map.put(key!(0x17), &self.uv_count_since_last_pin_entry);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AuthenticatorClientPinResponse {
    pub key_agreement: Option<CoseKey>,
    pub pin_uv_auth_token: Option<Vec<u8>>,
    pub retries: Option<u64>,
    pub power_cycle_state: Option<bool>,
    pub uv_retries: Option<u64>,
}

impl ToCbor for AuthenticatorClientPinResponse {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(0x01), &self.key_agreement);
        map.put(key!(0x02), &self.pin_uv_auth_token);
        map.put(key!(0x03), &self.retries);
        map.put(key!(0x04), &self.power_cycle_state);
        map.put(key!(0x05), &self.uv_retries);
    }
}

#[cfg(feature = "fingerprint")]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AuthenticatorBioEnrollmentResponse {
    pub modality: Option<u64>,
    pub fingerprint_kind: Option<u64>,
    pub max_capture_samples_required_for_enroll: Option<u64>,
    pub template_id: Option<Vec<u8>>,
    pub last_enroll_sample_status: Option<Ctap2EnrollFeedback>,
    pub remaining_samples: Option<u64>,
    pub template_infos: Option<Vec<TemplateInfo>>,
    pub max_template_friendly_name: Option<u64>,
}

#[cfg(feature = "fingerprint")]
impl ToCbor for AuthenticatorBioEnrollmentResponse {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(0x01), &self.modality);
        map.put(key!(0x02), &self.fingerprint_kind);
        map.put(key!(0x03), &self.max_capture_samples_required_for_enroll);
        map.put(key!(0x04), &self.template_id);
        map.put(key!(0x05), &self.last_enroll_sample_status);
        map.put(key!(0x06), &self.remaining_samples);
        map.put(key!(0x07), &self.template_infos);
        map.put(key!(0x08), &self.max_template_friendly_name);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticatorLargeBlobsResponse {
    pub config: Vec<u8>,
}

impl ToCbor for AuthenticatorLargeBlobsResponse {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(0x01), &self.config);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AuthenticatorCredentialManagementResponse {
    pub existing_resident_credentials_count: Option<u64>,
    pub max_possible_remaining_resident_credentials_count: Option<u64>,
    pub rp: Option<PublicKeyCredentialRpEntity>,
    pub rp_id_hash: Option<Vec<u8>>,
    pub total_rps: Option<u64>,
    pub user: Option<PublicKeyCredentialUserEntity>,
    pub credential_id: Option<PublicKeyCredentialDescriptor>,
    pub public_key: Option<CoseKey>,
    pub total_credentials: Option<u64>,
    pub cred_protect: Option<CredentialProtectionPolicy>,
    pub large_blob_key: Option<Vec<u8>>,
}

impl ToCbor for AuthenticatorCredentialManagementResponse {
    fn write(&self, data: &mut Vec<u8>) {
        let mut map = MapWriter::new(data);
        map.put(key!(0x01), &self.existing_resident_credentials_count);
        map.put(
            key!(0x02),
            &self.max_possible_remaining_resident_credentials_count,
        );
        map.put(key!(0x03), &self.rp);
        map.put(key!(0x04), &self.rp_id_hash);
        map.put(key!(0x05), &self.total_rps);
        map.put(key!(0x06), &self.user);
        map.put(key!(0x07), &self.credential_id);
        map.put(key!(0x08), &self.public_key);
        map.put(key!(0x09), &self.total_credentials);
        map.put(key!(0x0A), &self.cred_protect);
        map.put(key!(0x0B), &self.large_blob_key);
    }
}

#[cfg(test)]
mod test {
    use super::super::ES256_CRED_PARAM;
    use super::super::data_formats::{PackedAttestationStatement, PublicKeyCredentialType};
    use super::*;
    use crate::ctap::cbor_map::encode;
    use cbor::{cbor_array, cbor_bytes, cbor_map};
    use sk_cbor as cbor;
    use sk_cbor::{cbor_array_vec, cbor_map_options};

    impl From<ResponseData> for Option<cbor::Value> {
        fn from(response: ResponseData) -> Self {
            let data = encode(&response);
            (!data.is_empty()).then(|| crate::ctap::cbor_read(&data).unwrap())
        }
    }

    #[test]
    fn test_make_credential_into_cbor() {
        let certificate = cbor_bytes![vec![0x5C, 0x5C, 0x5C, 0x5C]];
        let att_stmt = PackedAttestationStatement {
            alg: 1,
            sig: vec![0x55, 0x55, 0x55, 0x55],
            x5c: Some(vec![vec![0x5C, 0x5C, 0x5C, 0x5C]]),
            ecdaa_key_id: Some(vec![0xEC, 0xDA, 0x1D]),
        };
        let cbor_packed_attestation_statement = cbor_map! {
            "alg" => 1,
            "sig" => vec![0x55, 0x55, 0x55, 0x55],
            "x5c" => cbor_array![certificate],
            "ecdaaKeyId" => vec![0xEC, 0xDA, 0x1D],
        };

        let make_credential_response = AuthenticatorMakeCredentialResponse {
            fmt: "packed",
            auth_data: vec![0xAD],
            att_stmt,
            ep_att: Some(true),
            large_blob_key: Some(vec![0x1B]),
        };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorMakeCredential(make_credential_response).into();
        let expected_cbor = cbor_map_options! {
            0x01 => "packed",
            0x02 => vec![0xAD],
            0x03 => cbor_packed_attestation_statement,
            0x04 => true,
            0x05 => vec![0x1B],
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_get_assertion_into_cbor() {
        let pub_key_cred_descriptor = PublicKeyCredentialDescriptor {
            key_type: PublicKeyCredentialType::PublicKey,
            key_id: vec![0x2D, 0x2D, 0x2D, 0x2D],
            transports: Some(vec![AuthenticatorTransport::Usb]),
        };
        let user = PublicKeyCredentialUserEntity {
            user_id: vec![0x1D, 0x1D, 0x1D, 0x1D],
            user_name: Some("foo".to_string()),
            user_display_name: Some("bar".to_string()),
            user_icon: Some("example.com/foo/icon.png".to_string()),
        };
        let get_assertion_response = AuthenticatorGetAssertionResponse {
            credential: Some(pub_key_cred_descriptor),
            auth_data: vec![0xAD],
            signature: vec![0x51],
            user: Some(user),
            number_of_credentials: Some(2),
            large_blob_key: Some(vec![0x1B]),
        };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorGetAssertion(get_assertion_response).into();
        let expected_cbor = cbor_map_options! {
            0x01 => cbor_map! {
                "id" => vec![0x2D, 0x2D, 0x2D, 0x2D],
                "type" => "public-key",
                "transports" => cbor_array!["usb"],
            },
            0x02 => vec![0xAD],
            0x03 => vec![0x51],
            0x04 => cbor_map! {
                "id" => vec![0x1D, 0x1D, 0x1D, 0x1D],
                "icon" => "example.com/foo/icon.png".to_string(),
                "name" => "foo".to_string(),
                "displayName" => "bar".to_string(),
            },
            0x05 => 2,
            0x07 => vec![0x1B],
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_get_info_into_cbor() {
        let versions = vec!["FIDO_2_0"];
        let get_info_response = AuthenticatorGetInfoResponse {
            versions: versions.clone(),
            extensions: None,
            aaguid: [0x00; 16],
            options: None,
            max_msg_size: None,
            pin_protocols: None,
            max_credential_count_in_list: None,
            max_credential_id_length: None,
            transports: None,
            algorithms: None,
            max_serialized_large_blob_array: None,
            force_pin_change: None,
            min_pin_length: 4,
            firmware_version: None,
            max_cred_blob_length: None,
            max_rp_ids_for_set_min_pin_length: None,
            preferred_platform_uv_attempts: None,
            uv_modality: None,
            certifications: None,
            remaining_discoverable_credentials: None,
            uv_count_since_last_pin_entry: None,
        };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorGetInfo(get_info_response).into();
        let expected_cbor = cbor_map_options! {
            0x01 => cbor_array_vec![versions],
            0x03 => vec![0x00; 16],
            0x0D => 4,
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_get_info_optionals_into_cbor() {
        let get_info_response = AuthenticatorGetInfoResponse {
            versions: vec!["FIDO_2_0"],
            extensions: Some(vec!["extension"]),
            aaguid: [0x00; 16],
            options: Some(vec![("rk", true)]),
            max_msg_size: Some(1024),
            pin_protocols: Some(vec![1]),
            max_credential_count_in_list: Some(20),
            max_credential_id_length: Some(256),
            transports: Some(vec![AuthenticatorTransport::Usb]),
            algorithms: Some(vec![ES256_CRED_PARAM]),
            max_serialized_large_blob_array: Some(1024),
            force_pin_change: Some(false),
            min_pin_length: 4,
            firmware_version: Some(0),
            max_cred_blob_length: Some(1024),
            max_rp_ids_for_set_min_pin_length: Some(8),
            preferred_platform_uv_attempts: Some(1),
            uv_modality: Some(1),
            certifications: Some(vec![("example-cert", 1)]),
            remaining_discoverable_credentials: Some(150),
            uv_count_since_last_pin_entry: Some(3),
        };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorGetInfo(get_info_response).into();
        let expected_cbor = cbor_map_options! {
            0x01 => cbor_array!["FIDO_2_0"],
            0x02 => cbor_array!["extension"],
            0x03 => vec![0x00; 16],
            0x04 => cbor_map! {"rk" => true},
            0x05 => 1024,
            0x06 => cbor_array![1],
            0x07 => 20,
            0x08 => 256,
            0x09 => cbor_array!["usb"],
            0x0A => cbor_array![ES256_CRED_PARAM],
            0x0B => 1024,
            0x0C => false,
            0x0D => 4,
            0x0E => 0,
            0x0F => 1024,
            0x10 => 8,
            0x11 => 1,
            0x12 => 1,
            0x13 => cbor_map! {"example-cert" => 1},
            0x14 => 150,
            0x17 => 3,
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_used_client_pin_into_cbor() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let client_pin_response = AuthenticatorClientPinResponse {
            key_agreement: Some(cose_key.clone()),
            pin_uv_auth_token: Some(vec![70]),
            retries: Some(8),
            power_cycle_state: Some(false),
            uv_retries: Some(0),
        };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorClientPin(Some(client_pin_response)).into();
        let expected_cbor = cbor_map_options! {
            0x01 => cbor::Value::from(cose_key),
            0x02 => vec![70],
            0x03 => 8,
            0x04 => false,
            0x05 => 0,
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_empty_client_pin_into_cbor() {
        let response_cbor: Option<cbor::Value> = ResponseData::AuthenticatorClientPin(None).into();
        assert_eq!(response_cbor, None);
    }

    #[test]
    fn test_reset_into_cbor() {
        let response_cbor: Option<cbor::Value> = ResponseData::AuthenticatorReset.into();
        assert_eq!(response_cbor, None);
    }

    #[test]
    #[cfg(feature = "fingerprint")]
    fn test_used_bio_enrollment_into_cbor() {
        let template_info = TemplateInfo {
            template_id: vec![1],
            template_friendly_name: Some(String::from("Name")),
        };
        let bio_enrollment_response = AuthenticatorBioEnrollmentResponse {
            modality: Some(1),
            fingerprint_kind: Some(2),
            max_capture_samples_required_for_enroll: Some(3),
            template_id: Some(vec![4]),
            last_enroll_sample_status: Some(Ctap2EnrollFeedback::FpTooFast),
            remaining_samples: Some(6),
            template_infos: Some(vec![template_info]),
            max_template_friendly_name: Some(8),
        };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorBioEnrollment(Some(bio_enrollment_response)).into();
        let expected_cbor = cbor_map_options! {
            0x01 => 1,
            0x02 => 2,
            0x03 => 3,
            0x04 => vec![4],
            0x05 => 5,
            0x06 => 6,
            0x07 => cbor_array![cbor_map! {
                0x01 => vec![1],
                0x02 => "Name",
            }],
            0x08 => 8,
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    #[cfg(feature = "fingerprint")]
    fn test_empty_bio_enrollment_into_cbor() {
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorBioEnrollment(None).into();
        assert_eq!(response_cbor, None);
    }

    #[test]
    fn test_used_credential_management_into_cbor() {
        let cred_management_response = AuthenticatorCredentialManagementResponse::default();
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorCredentialManagement(Some(cred_management_response)).into();
        let expected_cbor = cbor_map_options! {};
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_used_credential_management_optionals_into_cbor() {
        let cose_key = CoseKey::example_ecdh_pubkey();

        let rp = PublicKeyCredentialRpEntity {
            rp_id: String::from("example.com"),
            rp_name: None,
            rp_icon: None,
        };
        let user = PublicKeyCredentialUserEntity {
            user_id: vec![0xFA, 0xB1, 0xA2],
            user_name: None,
            user_display_name: None,
            user_icon: None,
        };
        let cred_descriptor = PublicKeyCredentialDescriptor {
            key_type: PublicKeyCredentialType::PublicKey,
            key_id: vec![0x1D; 32],
            transports: None,
        };

        let cred_management_response = AuthenticatorCredentialManagementResponse {
            existing_resident_credentials_count: Some(100),
            max_possible_remaining_resident_credentials_count: Some(96),
            rp: Some(rp.clone()),
            rp_id_hash: Some(vec![0x1D; 32]),
            total_rps: Some(3),
            user: Some(user.clone()),
            credential_id: Some(cred_descriptor.clone()),
            public_key: Some(cose_key.clone()),
            total_credentials: Some(2),
            cred_protect: Some(CredentialProtectionPolicy::UserVerificationOptional),
            large_blob_key: Some(vec![0xBB; 64]),
        };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorCredentialManagement(Some(cred_management_response)).into();
        let expected_cbor = cbor_map_options! {
            0x01 => 100,
            0x02 => 96,
            0x03 => rp,
            0x04 => vec![0x1D; 32],
            0x05 => 3,
            0x06 => user,
            0x07 => cred_descriptor,
            0x08 => cbor::Value::from(cose_key),
            0x09 => 2,
            0x0A => 0x01,
            0x0B => vec![0xBB; 64],
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_empty_credential_management_into_cbor() {
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorCredentialManagement(None).into();
        assert_eq!(response_cbor, None);
    }

    #[test]
    fn test_selection_into_cbor() {
        let response_cbor: Option<cbor::Value> = ResponseData::AuthenticatorSelection.into();
        assert_eq!(response_cbor, None);
    }

    #[test]
    fn test_large_blobs_into_cbor() {
        let large_blobs_response = AuthenticatorLargeBlobsResponse { config: vec![0xC0] };
        let response_cbor: Option<cbor::Value> =
            ResponseData::AuthenticatorLargeBlobs(Some(large_blobs_response)).into();
        let expected_cbor = cbor_map_options! {
            0x01 => vec![0xC0],
        };
        assert_eq!(response_cbor, Some(expected_cbor));
    }

    #[test]
    fn test_empty_large_blobs_into_cbor() {
        let response_cbor: Option<cbor::Value> = ResponseData::AuthenticatorLargeBlobs(None).into();
        assert_eq!(response_cbor, None);
    }

    #[test]
    #[cfg(feature = "config_command")]
    fn test_config_into_cbor() {
        let response_cbor: Option<cbor::Value> = ResponseData::AuthenticatorConfig.into();
        assert_eq!(response_cbor, None);
    }
}
