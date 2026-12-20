//! Signs the bundled engine manifest with the release engine-signing key.
//! The app verifies this signature with a public key compiled into the binary,
//! so a manifest rewritten on disk cannot be trusted without the private key.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

const DOMAIN: &str = "VEXORA-ENGINE-MANIFEST-V1";

fn usage() -> ! {
    eprintln!("usage: sign-engine-manifest sign <manifest.json> <key-file> | pubkey <key-file>");
    std::process::exit(2);
}

fn read_key(path: &Path) -> Result<SigningKey, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read key: {e}"))?;
    let hex = raw.trim();
    let bytes = hex::decode(hex).map_err(|e| format!("key is not hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "key must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 && args.first().map(String::as_str) != Some("pubkey") {
        usage();
    }
    match args.first().map(String::as_str) {
        Some("pubkey") if args.len() == 2 => {
            let key = read_key(Path::new(&args[1])).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            });
            println!("{}", hex::encode(key.verifying_key().to_bytes()));
        }
        Some("sign") if args.len() == 3 => {
            if let Err(e) = sign_manifest(Path::new(&args[1]), Path::new(&args[2])) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        _ => usage(),
    }
}

fn sign_manifest(manifest_path: &Path, key_path: &Path) -> Result<(), String> {
    let key = read_key(key_path)?;
    let text = std::fs::read_to_string(manifest_path).map_err(|e| format!("read manifest: {e}"))?;
    let mut json: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("parse manifest: {e}"))?;
    let files = json
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or("manifest has no files list")?;
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    for item in files {
        let path = item
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or("manifest file entry lacks path")?;
        let hash = item
            .get("sha256")
            .and_then(|v| v.as_str())
            .ok_or("manifest file entry lacks sha256")?
            .to_ascii_lowercase();
        entries.insert(path.to_string(), hash);
    }
    if entries.is_empty() {
        return Err("manifest lists no files".into());
    }
    let lines: Vec<String> = entries
        .iter()
        .map(|(path, hash)| format!("{path}:{hash}"))
        .collect();
    let aggregate = sha256_hex(lines.join("\n").as_bytes());
    let message = format!("{DOMAIN}\n{aggregate}");
    let signature = key.sign(message.as_bytes());
    json["engine_sha256"] = serde_json::Value::String(aggregate.clone());
    json["signature_version"] = serde_json::Value::from(1);
    json["signature"] = serde_json::Value::String(hex::encode(signature.to_bytes()));
    let body =
        serde_json::to_string_pretty(&json).map_err(|e| format!("serialize manifest: {e}"))?;
    std::fs::write(manifest_path, body).map_err(|e| format!("write manifest: {e}"))?;
    println!(
        "signed manifest: aggregate={aggregate} pubkey={}",
        hex::encode(key.verifying_key().to_bytes())
    );
    Ok(())
}
