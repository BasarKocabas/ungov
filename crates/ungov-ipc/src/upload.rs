//! Staged chunked uploads (`media.upload_begin` / `media.upload_chunk`), shared by `ungov-cli`
//! and `ungov-app` (`docs/MEDIA_DESIGN.md` §8.2). The session belongs to the connection that
//! opened it: commit it (`media.upload_commit`, `group.send`, `dm.send`, `group.avatar_set`) on
//! the same `Client`.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    Client, ClientError, MAX_UPLOAD_CHUNK_BYTES, MediaUploadAbort, MediaUploadAck,
    MediaUploadBegin, MediaUploadChunk, MediaUploadStarted,
};

/// Largest local file accepted before staging (16 MiB, the daemon's per-session cap).
pub const MAX_LOCAL_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Why staging failed.
#[derive(Debug, thiserror::Error)]
pub enum StageError {
    #[error("cannot read the image file: {0}")]
    File(io::Error),
    #[error("the image file is empty")]
    Empty,
    #[error("the image file is larger than 16 MiB")]
    TooLarge,
    #[error("too many upload chunks")]
    TooManyChunks,
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// Stream a local file into a staged upload session and return its `upload_id`.
///
/// `filename` must be a name the user typed on purpose, never the file's own name: names like
/// `IMG_20261201_143022.jpg` leak what metadata stripping removes (DECISIONS 2026-12-03). `None`
/// lets the daemon name the image `image.<ext>`.
pub fn stage(
    c: &mut Client,
    identity: i64,
    path: &Path,
    filename: Option<String>,
) -> Result<String, StageError> {
    let mut f = File::open(path).map_err(StageError::File)?;
    let len = f.metadata().map_err(StageError::File)?.len();
    if len == 0 {
        return Err(StageError::Empty);
    }
    if len > MAX_LOCAL_UPLOAD_BYTES {
        return Err(StageError::TooLarge);
    }
    let started: MediaUploadStarted = c.call(
        "media.upload_begin",
        &MediaUploadBegin { identity, filename },
    )?;
    let upload_id = started.upload_id;
    match send_chunks(c, &upload_id, &mut f) {
        Ok(()) => Ok(upload_id),
        Err(e) => {
            abort(c, &upload_id);
            Err(e)
        }
    }
}

/// Discard a staged session (best effort: the daemon also drops it on disconnect).
pub fn abort(c: &mut Client, upload_id: &str) {
    let _: Result<Value, _> = c.call(
        "media.upload_abort",
        &MediaUploadAbort {
            upload_id: upload_id.to_owned(),
        },
    );
}

fn send_chunks(c: &mut Client, upload_id: &str, f: &mut impl Read) -> Result<(), StageError> {
    let mut buf = Zeroizing::new(vec![0u8; MAX_UPLOAD_CHUNK_BYTES]);
    let mut seq = 0u32;
    let mut total = 0u64;
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StageError::File(e)),
        };
        // The file may grow after the size check.
        total += n as u64;
        if total > MAX_LOCAL_UPLOAD_BYTES {
            return Err(StageError::TooLarge);
        }
        let _: MediaUploadAck = c.call(
            "media.upload_chunk",
            &MediaUploadChunk {
                upload_id: upload_id.to_owned(),
                seq,
                data_b64: B64.encode(&buf[..n]),
            },
        )?;
        seq = seq.checked_add(1).ok_or(StageError::TooManyChunks)?;
    }
}
