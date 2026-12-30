//! Analyst signing key for the seal.
//!
//! The seal binds the case, the moment, the chain head, the image fingerprint
//! and the report hashes, and the package manifest binds every file hash. A
//! signature with a key that lives outside the database makes recomputation
//! detectable: the signer is whoever holds the private key, and a package
//! whose signature does not verify was not sealed by them.
//!
//! The key is created once, on first seal, and stored in the app data folder
//! (never in a case folder and never in the database). Signing is
//! the default: without a usable key sealing is refused, never quietly done
//! unsigned. The analyst can turn signing off for one seal, and the verifier
//! then reports it as unsigned.
//!
//! On Windows the private seed is encrypted at rest with DPAPI, so a copy of
//! `analyst.key` cannot be read on another account or machine.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

use std::fs;
use std::path::{Path, PathBuf};

const KEY_FILE: &str = "analyst.key";
const PUB_FILE: &str = "analyst.pub";

fn write_private_key(data_dir: &Path, seed: &[u8; 32]) -> Result<(), String> {
    let key_path = data_dir.join(KEY_FILE);
    #[cfg(windows)]
    {
        let enc = crate::dpapi::protect(seed).map_err(|e| format!("تعذر تشفير المفتاح: {e}"))?;
        fs::write(&key_path, &enc).map_err(|e| format!("تعذر حفظ المفتاح الخاص: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        fs::write(&key_path, seed).map_err(|e| format!("تعذر حفظ المفتاح الخاص: {e}"))?;
    }
    Ok(())
}

/// Loads the analyst keypair, creating it on first use. Returns the signing
/// key and its verifying key.
pub fn load_or_create(data_dir: &Path) -> Result<(SigningKey, VerifyingKey), String> {
    let key_path = data_dir.join(KEY_FILE);
    let pub_path = data_dir.join(PUB_FILE);
    if key_path.exists() && pub_path.exists() {
        let raw = fs::read(&key_path).map_err(|e| format!("تعذر قراءة مفتاح Analyst: {e}"))?;
        let seed_bytes: [u8; 32] = if raw.len() == 32 {
            // Legacy plaintext seed: migrate to the encrypted form on Windows.
            let mut s = [0u8; 32];
            s.copy_from_slice(&raw);
            #[cfg(windows)]
            {
                let _ = write_private_key(data_dir, &s);
            }
            s
        } else {
            #[cfg(windows)]
            {
                let dec = crate::dpapi::unprotect(&raw)
                    .map_err(|e| format!("تعذر فك تشفير مفتاح Analyst: {e}"))?;
                if dec.len() != 32 {
                    return Err("مفتاح Analyst تالف (طول خاطئ).".to_string());
                }
                let mut s = [0u8; 32];
                s.copy_from_slice(&dec);
                s
            }
            #[cfg(not(windows))]
            {
                return Err("مفتاح Analyst تالف (طول خاطئ).".to_string());
            }
        };
        let signing = SigningKey::from_bytes(&seed_bytes);
        let verifying = signing.verifying_key();
        // Keep the stored public key in sync (in case it was edited).
        let _ = fs::write(&pub_path, verifying.to_bytes());
        return Ok((signing, verifying));
    }
    fs::create_dir_all(data_dir).map_err(|e| format!("تعذر إنشاء مجلد البيانات: {e}"))?;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("تعذر توليد مفتاح Analyst: {e}"))?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    write_private_key(data_dir, &seed)?;
    fs::write(&pub_path, verifying.to_bytes())
        .map_err(|e| format!("تعذر حفظ المفتاح العام: {e}"))?;
    Ok((signing, verifying))
}

/// Signs `message` with the analyst key, returning (signature bytes, public key bytes).
pub fn sign(data_dir: &Path, message: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (signing, verifying) = load_or_create(data_dir)?;
    let signature = signing.sign(message);
    Ok((signature.to_bytes().to_vec(), verifying.to_bytes().to_vec()))
}

/// Verifies `signature` over `message` with `pubkey`.
pub fn verify(message: &[u8], signature: &[u8], pubkey: &[u8]) -> bool {
    if signature.len() != 64 || pubkey.len() != 32 {
        return false;
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature);
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(pubkey);
    let Ok(verifying) = VerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    verifying.verify(message, &signature).is_ok()
}

/// Short, stable fingerprint of a public key: first 16 hex chars of its SHA-256.
pub fn fingerprint(pubkey: &[u8]) -> String {
    crate::hash::sha256_hex(pubkey)[..16].to_string()
}

/// Path of the private key file (for backup/export by the analyst).
pub fn private_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(KEY_FILE)
}

/// Path of the public key file.
pub fn public_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PUB_FILE)
}
