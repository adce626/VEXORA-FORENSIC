//! Streaming SHA-256. The image is opened read-only and never written.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

const CHUNK: usize = 4 * 1024 * 1024;
/// Report progress at most every 32 MiB so a 4 GiB image emits ~130 events.
const REPORT_EVERY: u64 = 32 * 1024 * 1024;

fn hex(bytes: &[u8]) -> String {
    const T: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(T[(b >> 4) as usize] as char);
        out.push(T[(b & 0x0f) as usize] as char);
    }
    out
}

/// SHA-256 of an in-memory buffer, lowercase hex. Used for audit-chain links
/// and package manifests, where the data is already in memory.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

pub fn sha256_file(path: &Path, mut on_progress: impl FnMut(u64, u64)) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("تعذر فتح الملف للقراءة: {e}"))?;
    let total = file
        .metadata()
        .map_err(|e| format!("تعذر قراءة حجم الملف: {e}"))?
        .len();
    let mut reader = BufReader::with_capacity(CHUNK, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut done: u64 = 0;
    let mut last: u64 = 0;

    on_progress(0, total);
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("خطأ أثناء قراءة الصورة: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        done += n as u64;
        if done - last >= REPORT_EVERY || done == total {
            last = done;
            on_progress(done, total);
        }
    }

    Ok(hex(&hasher.finalize()))
}

/// Like [`sha256_file`], but hashes the file twice and rejects a file whose
/// size or content changed between the two passes. A same-size edit during
/// hashing would otherwise produce a digest that matches neither the old nor
/// the new contents. Progress is reported across both passes (0..=2*size).
pub fn sha256_file_stable(
    path: &Path,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<String, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("تعذر قراءة بيانات الملف: {e}"))?
        .len();
    let total = size.saturating_mul(2);
    let first = sha256_file(path, |done, _| on_progress(done, total))?;
    let mid =
        std::fs::metadata(path).map_err(|e| format!("تعذر التحقق من الملف بعد الحساب: {e}"))?;
    if mid.len() != size {
        return Err("تغيّر حجم الملف أثناء حساب البصمة؛ أعد المحاولة على نسخة ثابتة.".to_string());
    }
    let second = sha256_file(path, |done, _| {
        on_progress(size.saturating_add(done), total)
    })?;
    let after =
        std::fs::metadata(path).map_err(|e| format!("تعذر التحقق من الملف بعد الحساب: {e}"))?;
    if after.len() != size {
        return Err("تغيّر حجم الملف أثناء حساب البصمة؛ أعد المحاولة على نسخة ثابتة.".to_string());
    }
    if first != second {
        return Err("تغيّر محتوى الملف أثناء حساب البصمة؛ أعد المحاولة على نسخة ثابتة.".to_string());
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn matches_known_digest() {
        let dir = std::env::temp_dir().join("fs-hash-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("abc.bin");
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(b"abc").unwrap();
        drop(f);

        let mut seen: Vec<(u64, u64)> = Vec::new();
        let digest = sha256_file(&p, |d, t| seen.push((d, t))).unwrap();
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(seen.last().copied(), Some((3, 3)));
    }

    #[test]
    fn stable_hash_rejects_a_same_size_change_during_hashing() {
        let dir = std::env::temp_dir().join("fs-hash-stable-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("image.bin");
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(&vec![b'a'; 4096]).unwrap();
        drop(f);

        let mut mutated = false;
        let result = sha256_file_stable(&p, |done, _| {
            if !mutated && done > 0 && done <= 4096 {
                mutated = true;
                use std::io::{Seek, SeekFrom};
                let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(b"b").unwrap();
            }
        });
        let err = result.unwrap_err();
        assert!(err.contains("تغيّر محتوى"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
