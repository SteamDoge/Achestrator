//! Content-addressed artifact storage: `objects/ab/<sha256>` plus a same-volume `staging/`.
//! Bytes are streamed to staging while hashing, checked for length and digest, then renamed
//! into place. A digest that already exists is never overwritten.

use std::path::{Path, PathBuf};

use ache_domain::ErrorCode;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use sha2::Digest;
use tokio::io::AsyncWriteExt;

use super::error::{AppError, AppResult};

#[derive(Debug, Clone)]
pub struct ObjectStore {
    root: PathBuf,
}

#[derive(Debug)]
pub struct Ingested {
    pub digest: String,
    pub size: u64,
}

impl ObjectStore {
    pub fn open(root: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(root.join("objects"))?;
        std::fs::create_dir_all(root.join("staging"))?;
        // Leftovers from an interrupted upload are never referenced; clear them.
        for e in std::fs::read_dir(root.join("staging"))?.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn path_of(&self, digest: &str) -> PathBuf {
        self.root.join("objects").join(&digest[..2]).join(digest)
    }

    /// Streams `body` into the store. `expected_len` must match exactly; `expected_digest`, when
    /// given, must match the computed SHA-256. Nothing is published on any mismatch.
    pub async fn ingest<S, E>(
        &self,
        mut body: S,
        expected_len: u64,
        expected_digest: Option<&str>,
    ) -> AppResult<Ingested>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let tmp = self
            .root
            .join("staging")
            .join(format!("up-{}", ache_client::random_hex(8)));
        let result = async {
            let mut file = tokio::fs::File::create(&tmp).await?;
            let mut hasher = sha2::Sha256::new();
            let mut total: u64 = 0;
            while let Some(chunk) = body.next().await {
                let chunk = chunk.map_err(|e| {
                    AppError::invalid(format!("upload interrupted after {total} bytes: {e}"))
                })?;
                total += chunk.len() as u64;
                if total > expected_len {
                    return Err(AppError::invalid("body longer than Content-Length"));
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            if total != expected_len {
                return Err(AppError::invalid(format!(
                    "upload incomplete: received {total} of {expected_len} bytes"
                )));
            }
            file.sync_all().await?;
            drop(file);
            let digest = hex::encode(hasher.finalize());
            if let Some(exp) = expected_digest {
                if exp != digest {
                    return Err(AppError::new(
                        ErrorCode::DigestMismatch,
                        format!("content SHA-256 is {digest}, not {exp}"),
                    ));
                }
            }
            let dest = self.path_of(&digest);
            if !dest.is_file() {
                tokio::fs::create_dir_all(dest.parent().expect("parent")).await?;
                if let Err(e) = tokio::fs::rename(&tmp, &dest).await {
                    // A concurrent upload of the same content may have won the rename.
                    if !dest.is_file() {
                        return Err(e.into());
                    }
                }
            }
            Ok(Ingested {
                digest,
                size: total,
            })
        }
        .await;
        let _ = tokio::fs::remove_file(&tmp).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(
        parts: Vec<&'static [u8]>,
    ) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Unpin {
        futures_util::stream::iter(parts.into_iter().map(|p| Ok(Bytes::from_static(p))))
    }

    #[tokio::test]
    async fn ingest_verifies_length_and_digest_and_dedups() {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::open(dir.path()).unwrap();
        let digest = ache_client::sha256_hex(b"hello world");
        let r = store
            .ingest(stream(vec![b"hello ", b"world"]), 11, Some(&digest))
            .await
            .unwrap();
        assert_eq!(r.digest, digest);
        assert!(store.path_of(&digest).is_file());
        let again = store
            .ingest(stream(vec![b"hello world"]), 11, None)
            .await
            .unwrap();
        assert_eq!(again.digest, digest);
        // Wrong digest, short and long bodies publish nothing.
        let bad = store
            .ingest(stream(vec![b"other"]), 5, Some(&digest))
            .await
            .unwrap_err();
        assert_eq!(bad.code, ErrorCode::DigestMismatch);
        assert!(store.ingest(stream(vec![b"abc"]), 4, None).await.is_err());
        assert!(store.ingest(stream(vec![b"abcde"]), 4, None).await.is_err());
        assert!(!store.path_of(&ache_client::sha256_hex(b"other")).exists());
        // Empty file is a valid artifact.
        let empty = store.ingest(stream(vec![]), 0, None).await.unwrap();
        assert_eq!(empty.digest, ache_client::sha256_hex(b""));
        assert_eq!(
            std::fs::read_dir(dir.path().join("staging"))
                .unwrap()
                .count(),
            0
        );
    }
}
