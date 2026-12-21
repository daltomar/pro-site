//! Time-based one-time codes (RFC 6238) and encryption of their secrets.

use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use constant_time_eq::constant_time_eq;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, Rng, RngCore};
use sha1::Sha1;
use uuid::Uuid;

pub type EncryptionKey = [u8; 32];

pub const SECRET_LEN: usize = 20;
const NONCE_LEN: usize = 24;
const STEP_SECS: i64 = 30;

/// No characters that are easily confused when copied by hand (0/O, 1/l/I).
const PASSWORD_CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

pub fn generate_password() -> String {
    (0..20)
        .map(|_| PASSWORD_CHARSET[OsRng.gen_range(0..PASSWORD_CHARSET.len())] as char)
        .collect()
}

pub fn generate_secret() -> [u8; SECRET_LEN] {
    let mut secret = [0u8; SECRET_LEN];
    OsRng.fill_bytes(&mut secret);
    secret
}

pub fn parse_key(hex_key: &str) -> Option<EncryptionKey> {
    hex::decode(hex_key.trim()).ok()?.try_into().ok()
}

/// Encrypts a secret. The user id is bound to the result, so an encrypted secret
/// copied onto another account's row does not decrypt.
pub fn encrypt(key: &EncryptionKey, user_id: Uuid, secret: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: secret, aad: user_id.as_bytes() },
        )
        .expect("encrypting a short secret cannot fail");
    [nonce.as_slice(), &ciphertext].concat()
}

pub fn decrypt(key: &EncryptionKey, user_id: Uuid, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < NONCE_LEN {
        return None;
    }
    let (nonce, ciphertext) = data.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload { msg: ciphertext, aad: user_id.as_bytes() },
        )
        .ok()
}

pub fn code_at_step(secret: &[u8], step: i64) -> String {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bytes: [u8; 4] = digest[offset..offset + 4].try_into().unwrap();
    format!("{:06}", (u32::from_be_bytes(bytes) & 0x7fff_ffff) % 1_000_000)
}

pub fn step_at(unix_time: i64) -> i64 {
    unix_time / STEP_SECS
}

/// Returns the time step a code belongs to, if it is valid now and newer than
/// `last_step`. One step either side is accepted to allow for clock drift.
pub fn matching_step(secret: &[u8], code: &str, unix_time: i64, last_step: i64) -> Option<i64> {
    let now = step_at(unix_time);
    (now - 1..=now + 1)
        .filter(|step| *step > last_step)
        .find(|step| constant_time_eq(code_at_step(secret, *step).as_bytes(), code.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_the_rfc_6238_test_vectors() {
        let secret = b"12345678901234567890";
        // The RFC lists 8 digits; authenticator apps show the last 6.
        for (time, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(code_at_step(secret, step_at(time)), code);
        }
    }

    #[test]
    fn codes_are_accepted_one_step_either_side_and_only_once() {
        let secret = generate_secret();
        let time = 1_800_000_000;
        let now = step_at(time);
        for (step, accepted) in [(-2, false), (-1, true), (0, true), (1, true), (2, false)] {
            let code = code_at_step(&secret, now + step);
            assert_eq!(matching_step(&secret, &code, time, 0).is_some(), accepted, "step {step}");
        }
        let code = code_at_step(&secret, now);
        assert_eq!(matching_step(&secret, &code, time, now), None);
    }

    #[test]
    fn secrets_decrypt_only_with_the_same_key_and_user() {
        let (key, user, secret) = ([7u8; 32], Uuid::new_v4(), generate_secret());
        let mut data = encrypt(&key, user, &secret);
        assert_eq!(decrypt(&key, user, &data).as_deref(), Some(secret.as_slice()));
        assert_eq!(decrypt(&[8u8; 32], user, &data), None);
        assert_eq!(decrypt(&key, Uuid::new_v4(), &data), None);
        *data.last_mut().unwrap() ^= 1;
        assert_eq!(decrypt(&key, user, &data), None);
        assert_eq!(decrypt(&key, user, &[]), None);
    }
}
