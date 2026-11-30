use crate::errors::{CoseError, CoseField, CoseResult, CoseResultWithRet};
use crate::keys;
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm::{
    aead::consts::{U12, U13, U16, U7, U8},
    Aes128Gcm, Aes256Gcm, AesGcm,
};
use aes_kw::{KwAes128, KwAes192, KwAes256};
use cbc_mac::CbcMac;
use ccm::Ccm;
use chacha20poly1305::ChaCha20Poly1305;
use getrandom::fill;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pkcs1::der::Encode;
use pkcs1::{OtherPrimeInfo, RsaPrivateKey, RsaPublicKey, UintRef};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use wasm_bindgen::prelude::*;

type Aes192Gcm = AesGcm<Aes192, U12>;

cose_ids! {
    Alg {
        ES256 = -7,
        ES256K = -47,
        ES384 = -35,
        ES512 = -36,
        EDDSA = -8,
        PS256 = -37,
        PS384 = -38,
        PS512 = -39,
        SHA_256 = -16,
        A128GCM = 1,
        A192GCM = 2,
        A256GCM = 3,
        CHACHA20 = 24,
        AES_CCM_16_64_128 = 10,
        AES_CCM_16_64_256 = 11,
        AES_CCM_64_64_128 = 12,
        AES_CCM_64_64_256 = 13,
        AES_CCM_16_128_128 = 30,
        AES_CCM_16_128_256 = 31,
        AES_CCM_64_128_128 = 32,
        AES_CCM_64_128_256 = 33,
        HMAC_256_64 = 4,
        HMAC_256_256 = 5,
        HMAC_384_384 = 6,
        HMAC_512_512 = 7,
        AES_MAC_128_64 = 14,
        AES_MAC_256_64 = 15,
        AES_MAC_128_128 = 25,
        AES_MAC_256_128 = 26,
        DIRECT = -6,
        DIRECT_HKDF_SHA_256 = -10,
        DIRECT_HKDF_SHA_512 = -11,
        DIRECT_HKDF_AES_128 = -12,
        DIRECT_HKDF_AES_256 = -13,
        A128KW = -3,
        A192KW = -4,
        A256KW = -5,
        ECDH_ES_HKDF_256 = -25,
        ECDH_ES_HKDF_512 = -26,
        ECDH_SS_HKDF_256 = -27,
        ECDH_SS_HKDF_512 = -28,
        ECDH_ES_A128KW = -29,
        ECDH_ES_A192KW = -30,
        ECDH_ES_A256KW = -31,
        ECDH_SS_A128KW = -32,
        ECDH_SS_A192KW = -33,
        ECDH_SS_A256KW = -34,
        RSA_OAEP_1 = -40,
        RSA_OAEP_256 = -41,
        RSA_OAEP_512 = -42,
    }
}

pub(crate) const ALG_NAMES: &[(&str, i32)] = &[
    ("ES256", ES256),
    ("ES384", ES384),
    ("ES512", ES512),
    ("EdDSA", EDDSA),
    ("PS256", PS256),
    ("PS384", PS384),
    ("PS512", PS512),
    ("ES256K", ES256K),
    ("A128GCM", A128GCM),
    ("A192GCM", A192GCM),
    ("A256GCM", A256GCM),
    ("ChaCha20/Poly1305", CHACHA20),
    ("AES-CCM-16-64-128", AES_CCM_16_64_128),
    ("AES-CCM-16-64-256", AES_CCM_16_64_256),
    ("AES-CCM-64-64-128", AES_CCM_64_64_128),
    ("AES-CCM-64-64-256", AES_CCM_64_64_256),
    ("AES-CCM-16-128-128", AES_CCM_16_128_128),
    ("AES-CCM-16-128-256", AES_CCM_16_128_256),
    ("AES-CCM-64-128-128", AES_CCM_64_128_128),
    ("AES-CCM-64-128-256", AES_CCM_64_128_256),
    ("HMAC 256/64", HMAC_256_64),
    ("HMAC 256/256", HMAC_256_256),
    ("HMAC 384/384", HMAC_384_384),
    ("HMAC 512/512", HMAC_512_512),
    ("AES-MAC 128/64", AES_MAC_128_64),
    ("AES-MAC 256/64", AES_MAC_256_64),
    ("AES-MAC 128/128", AES_MAC_128_128),
    ("AES-MAC 256/128", AES_MAC_256_128),
    ("direct", DIRECT),
    ("direct+HKDF-SHA-256", DIRECT_HKDF_SHA_256),
    ("direct+HKDF-SHA-512", DIRECT_HKDF_SHA_512),
    ("direct+HKDF-AES-128", DIRECT_HKDF_AES_128),
    ("direct+HKDF-AES-256", DIRECT_HKDF_AES_256),
    ("A128KW", A128KW),
    ("A192KW", A192KW),
    ("A256KW", A256KW),
    ("RSAES-OAEP w/ RFC 8017 default parameters", RSA_OAEP_1),
    ("RSAES-OAEP w/ SHA-256", RSA_OAEP_256),
    ("RSAES-OAEP w/ SHA-512", RSA_OAEP_512),
    ("ECDH-ES + HKDF-256", ECDH_ES_HKDF_256),
    ("ECDH-ES + HKDF-512", ECDH_ES_HKDF_512),
    ("ECDH-SS + HKDF-256", ECDH_SS_HKDF_256),
    ("ECDH-SS + HKDF-512", ECDH_SS_HKDF_512),
    ("ECDH-ES + A128KW", ECDH_ES_A128KW),
    ("ECDH-ES + A192KW", ECDH_ES_A192KW),
    ("ECDH-ES + A256KW", ECDH_ES_A256KW),
    ("ECDH-SS + A128KW", ECDH_SS_A128KW),
    ("ECDH-SS + A192KW", ECDH_SS_A192KW),
    ("ECDH-SS + A256KW", ECDH_SS_A256KW),
    ("SHA-256", SHA_256),
];

pub(crate) const SIGNING_ALGS: [i32; 8] = [ES256, ES384, ES512, EDDSA, PS256, PS384, PS512, ES256K];
pub(crate) const CONTENT_ALGS: [&[i32]; 3] = [&SIGNING_ALGS, &MAC_ALGS, &ENCRYPT_ALGS];
pub const HASH_ALGS: [i32; 1] = [SHA_256];
pub(crate) const ENCRYPT_ALGS: [i32; 12] = [
    A128GCM,
    A192GCM,
    A256GCM,
    CHACHA20,
    AES_CCM_16_64_128,
    AES_CCM_16_64_256,
    AES_CCM_64_64_128,
    AES_CCM_64_64_256,
    AES_CCM_16_128_128,
    AES_CCM_16_128_256,
    AES_CCM_64_128_128,
    AES_CCM_64_128_256,
];
pub(crate) const MAC_ALGS: [i32; 8] = [
    HMAC_256_64,
    HMAC_256_256,
    HMAC_384_384,
    HMAC_512_512,
    AES_MAC_128_64,
    AES_MAC_256_64,
    AES_MAC_128_128,
    AES_MAC_256_128,
];
pub(crate) const KEY_DISTRIBUTION_ALGS: [i32; 21] = [
    DIRECT,
    DIRECT_HKDF_SHA_256,
    DIRECT_HKDF_SHA_512,
    DIRECT_HKDF_AES_128,
    DIRECT_HKDF_AES_256,
    A128KW,
    A192KW,
    A256KW,
    RSA_OAEP_1,
    RSA_OAEP_256,
    RSA_OAEP_512,
    ECDH_ES_HKDF_256,
    ECDH_ES_HKDF_512,
    ECDH_SS_HKDF_256,
    ECDH_SS_HKDF_512,
    ECDH_ES_A128KW,
    ECDH_ES_A192KW,
    ECDH_ES_A256KW,
    ECDH_SS_A128KW,
    ECDH_SS_A192KW,
    ECDH_SS_A256KW,
];
pub(crate) const RSA_OAEP: [i32; 3] = [RSA_OAEP_1, RSA_OAEP_256, RSA_OAEP_512];
pub(crate) const A_KW: [i32; 3] = [A128KW, A192KW, A256KW];
pub(crate) const DIRECT_HKDF: [i32; 4] = [
    DIRECT_HKDF_SHA_256,
    DIRECT_HKDF_SHA_512,
    DIRECT_HKDF_AES_128,
    DIRECT_HKDF_AES_256,
];
pub(crate) const ECDH_H: [i32; 4] = [
    ECDH_ES_HKDF_256,
    ECDH_ES_HKDF_512,
    ECDH_SS_HKDF_256,
    ECDH_SS_HKDF_512,
];
pub(crate) const ECDH_A: [i32; 6] = [
    ECDH_ES_A128KW,
    ECDH_ES_A192KW,
    ECDH_ES_A256KW,
    ECDH_SS_A128KW,
    ECDH_SS_A192KW,
    ECDH_SS_A256KW,
];

#[wasm_bindgen(module = "/js/node_crypto.js")]
extern "C" {
    #[wasm_bindgen(catch)]
    fn ecdsaSign(key: &[u8], content: &[u8], digest: &str, crv: &str) -> Result<Vec<u8>, JsValue>;
    #[wasm_bindgen(catch)]
    fn ecdsaVerify(
        key: &[u8],
        content: &[u8],
        sig: &[u8],
        digest: &str,
        crv: &str,
    ) -> Result<bool, JsValue>;
    #[wasm_bindgen(catch)]
    fn eddsaSign(key: &[u8], content: &[u8], crv: &str) -> Result<Vec<u8>, JsValue>;
    #[wasm_bindgen(catch)]
    fn eddsaVerify(key: &[u8], content: &[u8], sig: &[u8], crv: &str) -> Result<bool, JsValue>;
    #[wasm_bindgen(catch)]
    fn rsaPssSign(key: &[u8], content: &[u8], digest: &str) -> Result<Vec<u8>, JsValue>;
    #[wasm_bindgen(catch)]
    fn rsaPssVerify(key: &[u8], content: &[u8], sig: &[u8], digest: &str) -> Result<bool, JsValue>;
    #[wasm_bindgen(catch)]
    fn rsaOaepEnc(key: &[u8], cek: &[u8], digest: &str) -> Result<Vec<u8>, JsValue>;
    #[wasm_bindgen(catch)]
    fn rsaOaepDec(key: &[u8], cek: &[u8], digest: &str) -> Result<Vec<u8>, JsValue>;
    #[wasm_bindgen(catch)]
    fn ecdhDerive(
        key_rec: &[u8],
        crv_rec: Option<&str>,
        key_send: &[u8],
        crv_send: Option<&str>,
    ) -> Result<Vec<u8>, JsValue>;
    #[wasm_bindgen(catch)]
    fn verifyChain(cert: &[u8], issuer: &[u8]) -> Result<bool, JsValue>;
}

fn digest(alg: i32) -> CoseResultWithRet<&'static str> {
    Ok(match alg {
        ES256 | ES256K | PS256 | RSA_OAEP_256 => "sha256",
        ES384 | PS384 => "sha384",
        ES512 | PS512 | RSA_OAEP_512 => "sha512",
        RSA_OAEP_1 => "sha1",
        _ => return Err(CoseError::Invalid(CoseField::Alg)),
    })
}

fn curve(crv: i32) -> CoseResultWithRet<&'static str> {
    Ok(match crv {
        keys::P_256 => "prime256v1",
        keys::P_384 => "secp384r1",
        keys::P_521 => "secp521r1",
        keys::SECP256K1 => "secp256k1",
        keys::ED25519 => "ed25519",
        keys::ED448 => "ed448",
        keys::X25519 => "x25519",
        keys::X448 => "x448",
        _ => return Err(CoseError::Invalid(CoseField::Crv)),
    })
}

fn require_crv(crv: Option<i32>, allowed: &[i32]) -> CoseResultWithRet<i32> {
    let crv = crv.ok_or(CoseError::Missing(CoseField::Crv))?;
    if !allowed.contains(&crv) {
        return Err(CoseError::Invalid(CoseField::Crv));
    }
    Ok(crv)
}

// --- Signatures ---

pub(crate) fn sign(
    alg: i32,
    crv: Option<i32>,
    key: &Vec<u8>,
    content: &Vec<u8>,
) -> CoseResultWithRet<Vec<u8>> {
    match alg {
        EDDSA => {
            let crv = require_crv(crv, &[keys::ED25519, keys::ED448])?;
            Ok(eddsaSign(key, content, curve(crv)?)?)
        }
        ES256 | ES384 | ES512 | ES256K => {
            let crv = match alg {
                ES256K => require_crv(crv, &[keys::SECP256K1])?,
                _ => require_crv(crv, &[keys::P_256, keys::P_384, keys::P_521])?,
            };
            Ok(ecdsaSign(key, content, digest(alg)?, curve(crv)?)?)
        }
        PS256 | PS384 | PS512 => Ok(rsaPssSign(key, content, digest(alg)?)?),
        _ => Err(CoseError::Invalid(CoseField::Alg)),
    }
}

fn ec_size(crv: i32) -> usize {
    match crv {
        keys::P_384 => 48,
        keys::P_521 => 66,
        _ => 32,
    }
}

pub(crate) fn verify(
    alg: i32,
    crv: Option<i32>,
    key: &Vec<u8>,
    content: &Vec<u8>,
    signature: &Vec<u8>,
) -> CoseResultWithRet<bool> {
    match alg {
        EDDSA => {
            let crv = require_crv(crv, &[keys::ED25519, keys::ED448])?;
            Ok(eddsaVerify(key, content, signature, curve(crv)?)?)
        }
        ES256 | ES384 | ES512 | ES256K => {
            let crv = match alg {
                ES256K => require_crv(crv, &[keys::SECP256K1])?,
                _ => require_crv(crv, &[keys::P_256, keys::P_384, keys::P_521])?,
            };
            if signature.len() != 2 * ec_size(crv) {
                return Ok(false);
            }
            Ok(ecdsaVerify(
                key,
                content,
                signature,
                digest(alg)?,
                curve(crv)?,
            )?)
        }
        PS256 | PS384 | PS512 => Ok(rsaPssVerify(key, content, signature, digest(alg)?)?),
        _ => Err(CoseError::Invalid(CoseField::Alg)),
    }
}

// --- MAC ---

fn verify_mac_key(alg: i32, l: usize) -> CoseResult {
    let size = match alg {
        AES_MAC_128_64 | AES_MAC_128_128 => 16,
        AES_MAC_256_64 | AES_MAC_256_128 => 32,
        _ => return Ok(()),
    };
    if l != size {
        return Err(CoseError::Invalid(CoseField::K));
    }
    Ok(())
}

fn get_mac_size(alg: i32) -> CoseResultWithRet<usize> {
    match alg {
        AES_MAC_256_64 | AES_MAC_128_64 | HMAC_256_64 => Ok(8),
        AES_MAC_128_128 | AES_MAC_256_128 => Ok(16),
        HMAC_256_256 => Ok(32),
        HMAC_384_384 => Ok(48),
        HMAC_512_512 => Ok(64),
        _ => Err(CoseError::Invalid(CoseField::Alg)),
    }
}
fn tag_with<M: Mac + KeyInit>(key: &[u8], content: &[u8]) -> CoseResultWithRet<Vec<u8>> {
    let mut mac =
        <M as KeyInit>::new_from_slice(key).map_err(|_| CoseError::Invalid(CoseField::K))?;
    mac.update(content);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub(crate) fn mac(alg: i32, key: &Vec<u8>, content: &Vec<u8>) -> CoseResultWithRet<Vec<u8>> {
    verify_mac_key(alg, key.len())?;
    let mut tag = match alg {
        HMAC_256_64 | HMAC_256_256 => tag_with::<Hmac<Sha256>>(key, content)?,
        HMAC_384_384 => tag_with::<Hmac<Sha384>>(key, content)?,
        HMAC_512_512 => tag_with::<Hmac<Sha512>>(key, content)?,
        AES_MAC_128_64 | AES_MAC_128_128 => tag_with::<CbcMac<Aes128>>(key, content)?,
        AES_MAC_256_64 | AES_MAC_256_128 => tag_with::<CbcMac<Aes256>>(key, content)?,
        _ => return Err(CoseError::Invalid(CoseField::Alg)),
    };
    tag.truncate(get_mac_size(alg)?);
    Ok(tag)
}
pub(crate) fn mac_verify(
    alg: i32,
    key: &Vec<u8>,
    content: &Vec<u8>,
    tag: &Vec<u8>,
) -> CoseResultWithRet<bool> {
    let expected = mac(alg, key, content)?;
    Ok(expected.len() == tag.len() && bool::from(expected.ct_eq(tag)))
}

// --- Encrypt ---

pub(crate) fn get_iv_size(alg: i32) -> CoseResultWithRet<usize> {
    match alg {
        A128GCM | A192GCM | A256GCM | CHACHA20 => Ok(12),
        AES_CCM_16_64_128 | AES_CCM_16_64_256 | AES_CCM_16_128_128 | AES_CCM_16_128_256 => Ok(13),
        AES_CCM_64_64_128 | AES_CCM_64_64_256 | AES_CCM_64_128_128 | AES_CCM_64_128_256 => Ok(7),
        _ => Err(CoseError::Invalid(CoseField::Alg)),
    }
}

pub(crate) fn gen_iv(
    partial_iv: &Vec<u8>,
    base_iv: &Vec<u8>,
    alg: &i32,
) -> CoseResultWithRet<Vec<u8>> {
    let size = get_iv_size(*alg)?;
    let padding = size
        .checked_sub(partial_iv.len())
        .ok_or(CoseError::Invalid(CoseField::PartialIv))?;
    let mut iv = vec![0; padding];
    iv.extend_from_slice(partial_iv);
    for (byte, base) in iv.iter_mut().zip(base_iv) {
        *byte ^= base;
    }
    Ok(iv)
}

fn seal<C: KeyInit + AeadInOut>(
    key: &[u8],
    iv: &[u8],
    payload: &[u8],
    aad: &[u8],
) -> CoseResultWithRet<Vec<u8>> {
    let cipher = C::new_from_slice(key).map_err(|_| CoseError::Invalid(CoseField::K))?;
    let nonce = Nonce::<C>::try_from(iv).map_err(|_| CoseError::Invalid(CoseField::Iv))?;
    let mut buf = payload.to_vec();
    cipher
        .encrypt_in_place(&nonce, aad, &mut buf)
        .map_err(|_| CoseError::Invalid(CoseField::Payload))?;
    Ok(buf)
}

fn open<C: KeyInit + AeadInOut>(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> CoseResultWithRet<Vec<u8>> {
    let cipher = C::new_from_slice(key).map_err(|_| CoseError::Invalid(CoseField::K))?;
    let nonce = Nonce::<C>::try_from(iv).map_err(|_| CoseError::Invalid(CoseField::Iv))?;
    let mut buf = ciphertext.to_vec();
    cipher
        .decrypt_in_place(&nonce, aad, &mut buf)
        .map_err(|_| CoseError::Invalid(CoseField::Ciphertext))?;
    Ok(buf)
}

macro_rules! with_aead {
    ($alg:expr, $f:ident($($arg:expr),*)) => {
        match $alg {
            A128GCM => $f::<Aes128Gcm>($($arg),*),
            A192GCM => $f::<Aes192Gcm>($($arg),*),
            A256GCM => $f::<Aes256Gcm>($($arg),*),
            CHACHA20 => $f::<ChaCha20Poly1305>($($arg),*),
            AES_CCM_16_64_128 => $f::<Ccm<Aes128, U8, U13>>($($arg),*),
            AES_CCM_16_64_256 => $f::<Ccm<Aes256, U8, U13>>($($arg),*),
            AES_CCM_64_64_128 => $f::<Ccm<Aes128, U8, U7>>($($arg),*),
            AES_CCM_64_64_256 => $f::<Ccm<Aes256, U8, U7>>($($arg),*),
            AES_CCM_16_128_128 => $f::<Ccm<Aes128, U16, U13>>($($arg),*),
            AES_CCM_16_128_256 => $f::<Ccm<Aes256, U16, U13>>($($arg),*),
            AES_CCM_64_128_128 => $f::<Ccm<Aes128, U16, U7>>($($arg),*),
            AES_CCM_64_128_256 => $f::<Ccm<Aes256, U16, U7>>($($arg),*),
            _ => Err(CoseError::Invalid(CoseField::Alg)),
        }
    }
}
pub(crate) fn encrypt(
    alg: i32,
    key: &Vec<u8>,
    iv: &Vec<u8>,
    payload: &Vec<u8>,
    aad: &[u8],
) -> CoseResultWithRet<Vec<u8>> {
    with_aead!(alg, seal(key, iv, payload, aad))
}

pub(crate) fn decrypt(
    alg: i32,
    key: &Vec<u8>,
    iv: &Vec<u8>,
    ciphertext: &Vec<u8>,
    aad: &[u8],
) -> CoseResultWithRet<Vec<u8>> {
    with_aead!(alg, open(key, iv, ciphertext, aad))
}

// --- Key Wrap ---

macro_rules! with_kw {
    ($key:expr, |$kw:ident| $body:expr) => {
        match $key.len() {
            16 => {
                let $kw = KwAes128::new_from_slice($key).map_err(|_| CoseError::KeyWrap)?;
                $body
            }
            24 => {
                let $kw = KwAes192::new_from_slice($key).map_err(|_| CoseError::KeyWrap)?;
                $body
            }
            32 => {
                let $kw = KwAes256::new_from_slice($key).map_err(|_| CoseError::KeyWrap)?;
                $body
            }
            _ => return Err(CoseError::KeyWrap),
        }
    };
}

pub(crate) fn aes_key_wrap(
    key: &Vec<u8>,
    size: usize,
    cek: &Vec<u8>,
) -> CoseResultWithRet<Vec<u8>> {
    let mut wrapped = vec![0u8; size + 8];
    with_kw!(key, |kw| kw
        .wrap_key(cek, &mut wrapped)
        .map_err(|_| CoseError::KeyWrap)?);
    Ok(wrapped)
}

pub(crate) fn aes_key_unwrap(
    key: &Vec<u8>,
    size: usize,
    wrapped: &Vec<u8>,
) -> CoseResultWithRet<Vec<u8>> {
    if wrapped.len() != size + 8 {
        return Err(CoseError::KeyWrap);
    }
    let mut cek = vec![0u8; size];
    with_kw!(key, |kw| kw
        .unwrap_key(wrapped, &mut cek)
        .map_err(|_| CoseError::KeyWrap)?);
    Ok(cek)
}

// --- RSA ---

fn uint(bytes: &[u8], field: CoseField) -> CoseResultWithRet<UintRef<'_>> {
    UintRef::new(bytes).map_err(|_| CoseError::Invalid(field))
}

pub(crate) fn rsa_public_der(n: &[u8], e: &[u8]) -> CoseResultWithRet<Vec<u8>> {
    RsaPublicKey {
        modulus: uint(n, CoseField::N)?,
        public_exponent: uint(e, CoseField::E)?,
    }
    .to_der()
    .map_err(|_| CoseError::Invalid(CoseField::Kty))
}

pub(crate) fn rsa_private_der(
    [n, e, d, p, q, dp, dq, qi]: [&[u8]; 8],
    other: Option<&[Vec<Vec<u8>>]>,
) -> CoseResultWithRet<Vec<u8>> {
    let other_prime_infos = other
        .filter(|primes| !primes.is_empty())
        .map(|primes| {
            primes
                .iter()
                .map(|prime| match prime.as_slice() {
                    [r_i, d_i, t_i] => Ok(OtherPrimeInfo {
                        prime: uint(r_i, CoseField::OtherPrimes)?,
                        exponent: uint(d_i, CoseField::OtherPrimes)?,
                        coefficient: uint(t_i, CoseField::OtherPrimes)?,
                    }),
                    _ => Err(CoseError::Invalid(CoseField::OtherPrimes)),
                })
                .collect::<CoseResultWithRet<Vec<_>>>()
        })
        .transpose()?;
    RsaPrivateKey {
        modulus: uint(n, CoseField::N)?,
        public_exponent: uint(e, CoseField::E)?,
        private_exponent: uint(d, CoseField::RsaD)?,
        prime1: uint(p, CoseField::P)?,
        prime2: uint(q, CoseField::Q)?,
        exponent1: uint(dp, CoseField::DP)?,
        exponent2: uint(dq, CoseField::DQ)?,
        coefficient: uint(qi, CoseField::QInv)?,
        other_prime_infos,
    }
    .to_der()
    .map_err(|_| CoseError::Invalid(CoseField::Kty))
}

pub(crate) fn rsa_oaep_enc(key: &Vec<u8>, cek: &Vec<u8>, alg: i32) -> CoseResultWithRet<Vec<u8>> {
    if !RSA_OAEP.contains(&alg) {
        return Err(CoseError::Invalid(CoseField::Alg));
    }
    Ok(rsaOaepEnc(key, cek, digest(alg)?)?)
}

pub(crate) fn rsa_oaep_dec(
    key: &Vec<u8>,
    size: usize,
    cek: &Vec<u8>,
    alg: i32,
) -> CoseResultWithRet<Vec<u8>> {
    if !RSA_OAEP.contains(&alg) {
        return Err(CoseError::Invalid(CoseField::Alg));
    }
    let out = rsaOaepDec(key, cek, digest(alg)?)?;

    if out.len() != size {
        return Err(CoseError::Invalid(CoseField::Ciphertext));
    }
    Ok(out)
}

// --- ECDH and HKDF ---

pub(crate) fn is_ecdh(alg: i32) -> bool {
    ECDH_H.contains(&alg) || ECDH_A.contains(&alg)
}

pub(crate) fn ecdh_derive_key(
    crv_rec: Option<i32>,
    crv_send: Option<i32>,
    receiver_key: &Vec<u8>,
    sender_key: &Vec<u8>,
) -> CoseResultWithRet<Vec<u8>> {
    if matches!((crv_rec, crv_send), (Some(a), Some(b)) if a != b) {
        return Err(CoseError::Invalid(CoseField::Crv));
    }

    // Some = raw key; None = DER
    let name = |crv: Option<i32>| {
        crv.map(|c| {
            require_crv(
                Some(c),
                &[
                    keys::P_256,
                    keys::P_384,
                    keys::P_521,
                    keys::X448,
                    keys::X25519,
                ],
            )
            .and_then(curve)
        })
        .transpose()
    };
    Ok(ecdhDerive(
        receiver_key,
        name(crv_rec)?,
        sender_key,
        name(crv_send)?,
    )?)
}

pub(crate) fn hkdf(
    length: usize,
    ikm: &Vec<u8>,
    salt: Option<&Vec<u8>>,
    info: &[u8],
    alg: i32,
) -> CoseResultWithRet<Vec<u8>> {
    if matches!(alg, DIRECT_HKDF_AES_128 | DIRECT_HKDF_AES_256) {
        let mac: fn(&[u8], &[u8]) -> CoseResultWithRet<Vec<u8>> = if alg == DIRECT_HKDF_AES_128 {
            tag_with::<CbcMac<Aes128>>
        } else {
            tag_with::<CbcMac<Aes256>>
        };
        let mut t = Vec::new();
        let mut okm = Vec::new();
        let mut i = 0;
        while okm.len() < length {
            i += 1;
            t = mac(ikm, &[&t[..], info, &[i]].concat())?;
            okm.extend_from_slice(&t);
        }
        okm.truncate(length);
        return Ok(okm);
    }
    let salt = salt.map(Vec::as_slice);
    let mut okm = vec![0; length];
    if matches!(
        alg,
        DIRECT_HKDF_SHA_512 | ECDH_ES_HKDF_512 | ECDH_SS_HKDF_512
    ) {
        Hkdf::<Sha512>::new(salt, ikm).expand(info, &mut okm)
    } else {
        Hkdf::<Sha256>::new(salt, ikm).expand(info, &mut okm)
    }
    .map_err(|_| CoseError::Invalid(CoseField::Alg))?;
    Ok(okm)
}

// --- Key RNG ---

pub(crate) fn get_cek_size(alg: i32) -> CoseResultWithRet<usize> {
    Ok(match alg {
        A128GCM | AES_CCM_16_64_128 | AES_CCM_64_64_128 | AES_CCM_16_128_128
        | AES_CCM_64_128_128 | AES_MAC_128_64 | AES_MAC_128_128 | A128KW | ECDH_ES_A128KW
        | ECDH_SS_A128KW => 16,
        A192GCM | A192KW | ECDH_ES_A192KW | ECDH_SS_A192KW => 24,
        A256GCM | CHACHA20 | AES_CCM_16_64_256 | AES_CCM_64_64_256 | AES_CCM_16_128_256
        | AES_CCM_64_128_256 | AES_MAC_256_128 | AES_MAC_256_64 | HMAC_256_64 | HMAC_256_256
        | A256KW | ECDH_ES_A256KW | ECDH_SS_A256KW => 32,
        HMAC_384_384 => 48,

        HMAC_512_512 => 64,
        _ => return Err(CoseError::Invalid(CoseField::Alg)),
    })
}

pub(crate) fn gen_random_key(alg: i32) -> CoseResultWithRet<Vec<u8>> {
    let mut key = vec![0u8; get_cek_size(alg)?];
    fill(&mut key)?;
    Ok(key)
}

// --- X.509 ---

pub(crate) fn thumbprint(cert: &[u8], alg: &i32) -> CoseResultWithRet<Vec<u8>> {
    if *alg != SHA_256 {
        return Err(CoseError::Invalid(CoseField::Alg));
    }
    Ok(Sha256::digest(cert).to_vec())
}

pub(crate) fn verify_thumbprint(cert: &[u8], expected: &[u8], alg: &i32) -> CoseResult {
    if thumbprint(cert, alg)? != expected {
        return Err(CoseError::Invalid(CoseField::X5T));
    }
    Ok(())
}

pub(crate) fn verify_chain(chain: &[Vec<u8>]) -> CoseResult {
    for pair in chain.windows(2) {
        if !verifyChain(&pair[0], &pair[1])? {
            return Err(CoseError::Invalid(CoseField::KeyChain));
        }
    }
    Ok(())
}

// Test if malformed messages return error or false instead of panic
#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    const P256_PUB: &str = "04bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e";

    #[wasm_bindgen_test]
    fn short_ecdsa_signature() {
        let key = hex::decode(P256_PUB).unwrap();
        let result = verify(
            ES256,
            Some(keys::P_256),
            &key,
            &b"content".to_vec(),
            &vec![0; 10],
        );
        assert!(matches!(result, Ok(false)));
    }

    #[wasm_bindgen_test]
    fn ciphertext_shorter_than_tag() {
        for (alg, key, iv) in [(A128GCM, 16, 12), (AES_CCM_16_64_128, 16, 13)] {
            assert!(matches!(
                decrypt(alg, &vec![0; key], &vec![0; iv], &vec![0; 5], &vec![]),
                Err(CoseError::Invalid(CoseField::Ciphertext))
            ));
        }
    }

    #[wasm_bindgen_test]
    fn short_wrapped_key() {
        assert!(matches!(
            aes_key_unwrap(&vec![0; 16], 16, &vec![0; 7]),
            Err(CoseError::KeyWrap)
        ));
    }

    #[wasm_bindgen_test]
    fn partial_iv_longer_than_iv() {
        assert!(matches!(
            gen_iv(&vec![0; 20], &vec![0; 12], &A128GCM),
            Err(CoseError::Invalid(CoseField::PartialIv))
        ));
    }

    #[wasm_bindgen_test]
    fn wrong_iv_length() {
        assert!(matches!(
            decrypt(A256GCM, &vec![0; 32], &vec![0; 13], &vec![0; 32], &vec![]),
            Err(CoseError::Invalid(CoseField::Iv))
        ));
    }
}
