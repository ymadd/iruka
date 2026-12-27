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

use crate::api::customization::Customization;
use crate::api::key_store::{CredentialSource, split_credential_tag, unwrap_split_credential};
use crate::api::persist::{CredentialSummary, Persist};
use crate::ctap::cbor_map::{encode, parse};
use crate::ctap::data_formats::{PublicKeyCredentialSource, PublicKeyCredentialUserEntity};
use crate::ctap::has_only_proximity;
use crate::ctap::status_code::{Ctap2StatusCode, CtapResult};
use crate::env::Env;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::borrow::BorrowMut;

pub const SPLIT_CREDENTIAL_ID_SIZE: usize = 32;

/// Returns the credential at the given key.
///
/// # Errors
///
/// Returns `CTAP2_ERR_VENDOR_INTERNAL_ERROR` if the key does not hold a valid credential.
pub fn get_credential<E: Env>(
    env: &mut E,
    key: usize,
) -> CtapResult<Box<PublicKeyCredentialSource>> {
    let credential_entry = env.persist().credential_bytes(key)?;
    deserialize_credential(&credential_entry)
        .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)
}

/// Finds the key and value for a given credential ID, or for the tag of a split credential.
///
/// # Errors
///
/// Returns `CTAP2_ERR_NO_CREDENTIALS` if the credential is not found.
pub fn find_credential_item(
    env: &mut impl Env,
    credential_id: &[u8],
) -> Result<(usize, Box<PublicKeyCredentialSource>), Ctap2StatusCode> {
    let mut result = Err(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS);
    let id = CredentialSummary::tag(credential_id);
    for_each_match(env, &|s| s.credential_id == id, &mut |key, credential| {
        if credential.credential_id == credential_id {
            result = match result {
                Err(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS) => Ok((key, credential)),
                _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
            };
        }
        true
    })?;
    result
}

/// Returns the first matching credential.
///
/// Returns `None` if no credentials are matched or if `check_cred_protect` is set and the first
/// matched credential requires user verification.
pub fn find_credential(
    env: &mut impl Env,
    rp_id: &str,
    credential_id: &[u8],
) -> CtapResult<Option<Box<PublicKeyCredentialSource>>> {
    find_for_rp(env, rp_id, credential_id, false)
}

/// Finds and decrypts the split credential with the given ID.
pub fn find_split_credential<E: Env>(
    env: &mut E,
    rp_id: &str,
    rp_id_hash: &[u8],
    credential_id: &[u8],
) -> CtapResult<Option<CredentialSource>> {
    if credential_id.len() != SPLIT_CREDENTIAL_ID_SIZE {
        return Ok(None);
    }
    let tag = split_credential_tag::<E>(credential_id);
    let Some(credential) = find_for_rp(env, rp_id, &tag, true)? else {
        return Ok(None);
    };
    let wrapped: Vec<u8> = parse(&credential.wrapped_private_key.0)?;
    Ok(unwrap_split_credential::<E>(
        credential_id,
        &wrapped,
        rp_id_hash,
    )?)
}

fn find_for_rp(
    env: &mut impl Env,
    rp_id: &str,
    credential_id: &[u8],
    is_split: bool,
) -> CtapResult<Option<Box<PublicKeyCredentialSource>>> {
    match find_credential_item(env, credential_id) {
        Err(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS) => Ok(None),
        Err(e) => Err(e),
        Ok((_key, credential)) => {
            Ok(Some(credential).filter(|c| c.rp_id == rp_id && c.is_split() == is_split))
        }
    }
}

/// Stores or updates a credential.
///
/// If a credential with the same RP id and user handle already exists, it is replaced. Split
/// credentials neither replace others nor are they replaced: OpenSSH uses the same user for all.
///
/// # Errors
///
/// Returns `CTAP2_ERR_CREDENTIAL_EXCLUDED` instead of replacing it if only proximity was proven.
pub fn store_credential<E: Env>(
    env: &mut E,
    new_credential: PublicKeyCredentialSource,
) -> CtapResult<()> {
    // Holds the key of the existing credential if this is an update.
    let mut old_key = None;
    let rp = CredentialSummary::tag(new_credential.rp_id.as_bytes());
    let user = CredentialSummary::tag(&new_credential.user_handle);
    let is_split = new_credential.is_split();
    let same_account = |s: &CredentialSummary| {
        !is_split && !s.is_split && s.rp_id == rp && s.user_handle == user
    };
    for_each_match(env, &same_account, &mut |key, credential| {
        if credential.rp_id == new_credential.rp_id
            && credential.user_handle == new_credential.user_handle
        {
            old_key = Some(key);
        }
        old_key.is_none()
    })?;
    if old_key.is_some() && has_only_proximity(env)? {
        return Err(Ctap2StatusCode::CTAP2_ERR_CREDENTIAL_EXCLUDED);
    }
    let max_supported_resident_keys = env.customization().max_supported_resident_keys();
    if old_key.is_none() && count_credentials(env)? >= max_supported_resident_keys {
        return Err(Ctap2StatusCode::CTAP2_ERR_KEY_STORE_FULL);
    }
    let key = match old_key {
        // This is a new credential being added, we need to allocate a free key. We choose the
        // first available key.
        None => env.persist().free_credential_key()?,
        // This is an existing credential being updated, we reuse its key.
        Some(x) => x,
    };
    let value = encode(&new_credential);
    env.persist().write_credential_bytes(key, &value)?;
    Ok(())
}

/// Deletes a credential.
///
/// # Errors
///
/// Returns `CTAP2_ERR_NO_CREDENTIALS` if the credential is not found.
pub fn delete_credential(env: &mut impl Env, credential_id: &[u8]) -> CtapResult<()> {
    let (key, _) = find_credential_item(env, credential_id)?;
    env.persist().remove_credential(key)
}

/// Updates a credential's user information.
///
/// # Errors
///
/// Returns `CTAP2_ERR_NO_CREDENTIALS` if the credential is not found.
pub fn update_credential<E: Env>(
    env: &mut E,
    credential_id: &[u8],
    mut user: impl BorrowMut<PublicKeyCredentialUserEntity>,
) -> CtapResult<()> {
    let user = user.borrow_mut();
    let (key, mut credential) = find_credential_item(env, credential_id)?;
    if user.user_id != credential.user_handle {
        return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
    }
    credential.user_name = user.user_name.take().filter(|s| !s.is_empty());
    credential.user_display_name = user.user_display_name.take().filter(|s| !s.is_empty());
    credential.user_icon = user.user_icon.take().filter(|s| !s.is_empty());
    let value = encode(&*credential);
    env.persist().write_credential_bytes(key, &value)
}

/// Returns the number of credentials.
pub fn count_credentials(env: &mut impl Env) -> CtapResult<usize> {
    Ok(env.persist().credential_summaries()?.len())
}

/// Returns the estimated number of credentials that can still be stored.
pub fn remaining_credentials(env: &mut impl Env) -> CtapResult<usize> {
    env.customization()
        .max_supported_resident_keys()
        .checked_sub(count_credentials(env)?)
        .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)
}

/// Calls the function with each key and credential, except split ones, until it returns false.
pub fn for_each_credential(
    env: &mut impl Env,
    f: &mut dyn FnMut(usize, Box<PublicKeyCredentialSource>) -> bool,
) -> CtapResult<()> {
    for_each_match(env, &|s| !s.is_split, f)
}

/// Like `for_each_credential`, but only reads credentials whose summary is wanted.
///
/// Summaries can match by accident, so the function has to compare the credential.
///
/// Size: The callbacks are trait objects, so that reading credentials is only compiled once.
pub fn for_each_match(
    env: &mut impl Env,
    wanted: &dyn Fn(&CredentialSummary) -> bool,
    f: &mut dyn FnMut(usize, Box<PublicKeyCredentialSource>) -> bool,
) -> CtapResult<()> {
    for summary in env.persist().credential_summaries()? {
        let key = summary.key.into();
        if wanted(&summary) && !f(key, get_credential(env, key)?) {
            break;
        }
    }
    Ok(())
}

/// Returns the next creation order.
pub fn new_creation_order(env: &mut impl Env) -> CtapResult<u64> {
    let summaries = env.persist().credential_summaries()?;
    let max = summaries.iter().map(|s| s.creation_order).max();
    Ok(max.unwrap_or(0).wrapping_add(1))
}

/// Deserializes a credential from storage representation.
fn deserialize_credential(data: &[u8]) -> Option<Box<PublicKeyCredentialSource>> {
    parse(data).ok().map(Box::new)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::api::private_key::PrivateKey;
    use crate::api::rng::Rng;
    use crate::ctap::data_formats::{
        CredentialProtectionPolicy, PublicKeyCredentialSource, PublicKeyCredentialType,
    };
    use crate::ctap::{init, reset};
    use crate::env::test::TestEnv;
    use alloc::string::String;

    fn create_credential_source(
        env: &mut TestEnv,
        rp_id: &str,
        user_handle: Vec<u8>,
    ) -> PublicKeyCredentialSource {
        let private_key = PrivateKey::new_ecdsa(env).unwrap();
        PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: env.rng().gen_uniform_u8x32().to_vec(),
            wrapped_private_key: private_key.to_cbor(),
            rp_id: String::from(rp_id),
            user_handle,
            user_display_name: None,
            cred_protect_policy: None,
            creation_order: 0,
            user_name: None,
            user_icon: None,
            cred_blob: None,
            large_blob_key: None,
        }
    }

    #[test]
    fn test_store() {
        let mut env = TestEnv::default();
        assert_eq!(count_credentials(&mut env).unwrap(), 0);
        let credential_source = create_credential_source(&mut env, "example.com", vec![]);
        assert!(store_credential(&mut env, credential_source).is_ok());
        assert!(count_credentials(&mut env).unwrap() > 0);
    }

    #[test]
    fn test_delete_credential() {
        let mut env = TestEnv::default();
        assert_eq!(count_credentials(&mut env).unwrap(), 0);

        let mut credential_ids = vec![];
        for i in 0..env.customization().max_supported_resident_keys() {
            let user_handle = (i as u32).to_ne_bytes().to_vec();
            let credential_source = create_credential_source(&mut env, "example.com", user_handle);
            credential_ids.push(credential_source.credential_id.clone());
            assert!(store_credential(&mut env, credential_source).is_ok());
            assert_eq!(count_credentials(&mut env).unwrap(), i + 1);
        }
        let mut count = count_credentials(&mut env).unwrap();
        for credential_id in credential_ids {
            assert!(delete_credential(&mut env, &credential_id).is_ok());
            count -= 1;
            assert_eq!(count_credentials(&mut env).unwrap(), count);
        }
    }

    #[test]
    fn test_update_credential() {
        let mut env = TestEnv::default();
        let mut user = PublicKeyCredentialUserEntity {
            user_id: vec![0x00],
            user_name: Some("name".to_string()),
            user_display_name: Some("display_name".to_string()),
            user_icon: Some("icon".to_string()),
        };
        assert_eq!(
            update_credential(&mut env, &[0x1D], user.clone()),
            Err(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)
        );

        let credential_source = create_credential_source(&mut env, "example.com", vec![0x1D]);
        let credential_id = credential_source.credential_id.clone();
        assert!(store_credential(&mut env, credential_source).is_ok());
        let stored_credential = find_credential(&mut env, "example.com", &credential_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored_credential.user_name, None);
        assert_eq!(stored_credential.user_display_name, None);
        assert_eq!(stored_credential.user_icon, None);
        assert_eq!(
            update_credential(&mut env, &credential_id, user.clone()),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
        user.user_id = vec![0x1D];
        assert!(update_credential(&mut env, &credential_id, user.clone()).is_ok());
        let stored_credential = find_credential(&mut env, "example.com", &credential_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored_credential.user_name, user.user_name);
        assert_eq!(stored_credential.user_display_name, user.user_display_name);
        assert_eq!(stored_credential.user_icon, user.user_icon);
    }

    #[test]
    fn test_credential_order() {
        let mut env = TestEnv::default();
        let credential_source = create_credential_source(&mut env, "example.com", vec![]);
        let current_latest_creation = credential_source.creation_order;
        assert!(store_credential(&mut env, credential_source).is_ok());
        let mut credential_source = create_credential_source(&mut env, "example.com", vec![]);
        credential_source.creation_order = new_creation_order(&mut env).unwrap();
        assert!(credential_source.creation_order > current_latest_creation);
        let current_latest_creation = credential_source.creation_order;
        assert!(store_credential(&mut env, credential_source).is_ok());
        assert!(new_creation_order(&mut env).unwrap() > current_latest_creation);
    }

    #[test]
    fn test_same_tag() {
        let mut env = TestEnv::default();
        let [first, second] = ["user449599", "user612382"].map(|name| {
            assert_eq!(
                CredentialSummary::tag(name.as_bytes()),
                CredentialSummary::tag(b"user449599")
            );
            let mut credential = create_credential_source(&mut env, name, name.into());
            credential.credential_id = name.into();
            store_credential(&mut env, credential.clone()).unwrap();
            credential
        });
        assert_eq!(count_credentials(&mut env).unwrap(), 2);
        for credential in [first, second] {
            let found = find_credential(&mut env, &credential.rp_id, &credential.credential_id);
            assert_eq!(found, Ok(Some(Box::new(credential))));
        }
    }

    #[test]
    fn test_fill_store() {
        let mut env = TestEnv::default();
        assert_eq!(count_credentials(&mut env).unwrap(), 0);

        let max_supported_resident_keys = env.customization().max_supported_resident_keys();
        for i in 0..max_supported_resident_keys {
            let user_handle = (i as u32).to_ne_bytes().to_vec();
            let credential_source = create_credential_source(&mut env, "example.com", user_handle);
            assert!(store_credential(&mut env, credential_source).is_ok());
            assert_eq!(count_credentials(&mut env).unwrap(), i + 1);
        }
        let credential_source = create_credential_source(
            &mut env,
            "example.com",
            vec![max_supported_resident_keys as u8],
        );
        assert_eq!(
            store_credential(&mut env, credential_source),
            Err(Ctap2StatusCode::CTAP2_ERR_KEY_STORE_FULL)
        );
        assert_eq!(
            count_credentials(&mut env).unwrap(),
            max_supported_resident_keys
        );
    }

    #[test]
    fn test_overwrite() {
        let mut env = TestEnv::default();
        init(&mut env).unwrap();

        assert_eq!(count_credentials(&mut env).unwrap(), 0);
        // These should have different IDs.
        let credential_source0 = create_credential_source(&mut env, "example.com", vec![0x00]);
        let credential_source1 = create_credential_source(&mut env, "example.com", vec![0x00]);
        let credential_id0 = credential_source0.credential_id.clone();
        let credential_id1 = credential_source1.credential_id.clone();

        assert!(store_credential(&mut env, credential_source0).is_ok());
        assert!(store_credential(&mut env, credential_source1).is_ok());
        assert_eq!(count_credentials(&mut env).unwrap(), 1);
        assert!(
            find_credential(&mut env, "example.com", &credential_id0)
                .unwrap()
                .is_none()
        );
        assert!(
            find_credential(&mut env, "example.com", &credential_id1)
                .unwrap()
                .is_some()
        );

        reset(&mut env).unwrap();
        let max_supported_resident_keys = env.customization().max_supported_resident_keys();
        for i in 0..max_supported_resident_keys {
            let user_handle = (i as u32).to_ne_bytes().to_vec();
            let credential_source = create_credential_source(&mut env, "example.com", user_handle);
            assert!(store_credential(&mut env, credential_source).is_ok());
            assert_eq!(count_credentials(&mut env).unwrap(), i + 1);
        }
        let credential_source = create_credential_source(
            &mut env,
            "example.com",
            vec![max_supported_resident_keys as u8],
        );
        assert_eq!(
            store_credential(&mut env, credential_source),
            Err(Ctap2StatusCode::CTAP2_ERR_KEY_STORE_FULL)
        );
        assert_eq!(
            count_credentials(&mut env).unwrap(),
            max_supported_resident_keys
        );
    }

    #[test]
    fn test_get_credential() {
        let mut env = TestEnv::default();
        let credential_source0 = create_credential_source(&mut env, "example.com", vec![0x00]);
        let credential_source1 = create_credential_source(&mut env, "example.com", vec![0x01]);
        let credential_source2 =
            create_credential_source(&mut env, "another.example.com", vec![0x02]);
        let credential_sources = vec![credential_source0, credential_source1, credential_source2];
        for credential_source in credential_sources.into_iter() {
            let cred_id = credential_source.credential_id.clone();
            assert!(store_credential(&mut env, credential_source).is_ok());
            let (key, _) = find_credential_item(&mut env, &cred_id).unwrap();
            let cred = get_credential(&mut env, key).unwrap();
            assert_eq!(&cred_id, &cred.credential_id);
        }
    }

    #[test]
    fn test_find() {
        let mut env = TestEnv::default();
        assert_eq!(count_credentials(&mut env).unwrap(), 0);
        let credential_source0 = create_credential_source(&mut env, "example.com", vec![0x00]);
        let credential_source1 = create_credential_source(&mut env, "example.com", vec![0x01]);
        let id0 = credential_source0.credential_id.clone();
        let key0 = credential_source0.wrapped_private_key.clone();
        assert!(store_credential(&mut env, credential_source0).is_ok());
        assert!(store_credential(&mut env, credential_source1).is_ok());

        let no_credential = find_credential(&mut env, "another.example.com", &id0).unwrap();
        assert_eq!(no_credential, None);
        let found_credential = find_credential(&mut env, "example.com", &id0).unwrap();
        let expected_credential = PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: id0,
            wrapped_private_key: key0,
            rp_id: String::from("example.com"),
            user_handle: vec![0x00],
            user_display_name: None,
            cred_protect_policy: None,
            creation_order: 0,
            user_name: None,
            user_icon: None,
            cred_blob: None,
            large_blob_key: None,
        };
        assert_eq!(found_credential, Some(Box::new(expected_credential)));
    }

    #[test]
    fn test_serialize_deserialize_credential() {
        let mut env = TestEnv::default();
        let private_key = PrivateKey::new_ecdsa(&mut env).unwrap();
        let credential = PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: env.rng().gen_uniform_u8x32().to_vec(),
            wrapped_private_key: private_key.to_cbor(),
            rp_id: String::from("example.com"),
            user_handle: vec![0x00],
            user_display_name: Some(String::from("Display Name")),
            cred_protect_policy: Some(CredentialProtectionPolicy::UserVerificationOptional),
            creation_order: 0,
            user_name: Some(String::from("name")),
            user_icon: Some(String::from("icon")),
            cred_blob: Some(vec![0xCB]),
            large_blob_key: Some(vec![0x1B]),
        };
        let serialized = encode(&credential);
        let reconstructed = deserialize_credential(&serialized).unwrap();
        assert_eq!(credential, *reconstructed);
    }
}
