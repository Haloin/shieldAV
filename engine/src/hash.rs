use anyhow::Result;
use md5::{Digest as Md5Digest, Md5};
use sha2::{Digest as Sha2Digest, Sha256};
use std::io::Read;
use std::path::Path;

const READ_CHUNK: usize = 64 * 1024;

pub fn hash_file(path: &Path) -> Result<(String, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut sha_hasher = Sha256::new();
    let mut md5_hasher = Md5::new();
    let mut buf = vec![0u8; READ_CHUNK];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha_hasher.update(&buf[..n]);
        md5_hasher.update(&buf[..n]);
    }

    let sha256 = hex::encode(sha_hasher.finalize());
    let md5 = hex::encode(md5_hasher.finalize());
    Ok((sha256, md5))
}

pub fn hash_bytes(data: &[u8]) -> (String, String) {
    let sha256 = hex::encode(Sha256::digest(data));
    let md5 = hex::encode(Md5::digest(data));
    (sha256, md5)
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    freq.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_string_sha256() {
        let (sha, md5) = hash_bytes(b"");
        assert_eq!(sha, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(md5, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn known_hash() {
        let (sha, _) = hash_bytes(b"hello");
        assert_eq!(sha, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    }

    #[test]
    fn zero_entropy() {
        let data = vec![0u8; 256];
        assert_eq!(shannon_entropy(&data), 0.0);
    }

    #[test]
    fn max_entropy() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        let e = shannon_entropy(&data);
        assert!((e - 8.0).abs() < 0.01, "expected ~8.0 got {}", e);
    }
}
