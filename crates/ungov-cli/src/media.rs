//! CLI media & settings commands (`ungov-cli media …`, `ungov-cli settings …`) plus staged
//! chunked upload helpers shared with `post`, `community post`, `profile set`, `group send`,
//! `group avatar`, and `dm send` (Phase 8 Task 5, `docs/MEDIA_DESIGN.md` §8.3).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};
use ungov_ipc::{
    BlossomAuthMode, Client, IdentityRef, MAX_READ_CHUNK_BYTES, MAX_UPLOAD_CHUNK_BYTES, MediaChunk,
    MediaDelete, MediaFetch, MediaFetchMode, MediaFetchTarget, MediaImage, MediaImageReq,
    MediaReadChunk, MediaScope, MediaServerAdd, MediaServerRemove, MediaUploadAbort,
    MediaUploadAck, MediaUploadBegin, MediaUploadChunk, MediaUploadCommit, MediaUploadStarted,
    MediaUploaded, NoParams, PicturePublish, Preset, Settings, UploadPurpose, UploadRef,
};
use zeroize::Zeroizing;

/// Max raw upload file size accepted locally before staging (16 MiB, matches daemon cap).
const MAX_LOCAL_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Subcommand)]
pub(crate) enum MediaCmd {
    /// Manage this identity's onion Blossom servers (`kind:10063`).
    #[command(subcommand)]
    Server(MediaServerCmd),
    /// Strip metadata, re-encode, and upload an image to this identity's Blossom server(s).
    Upload {
        identity: i64,
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = PurposeArg::Post)]
        purpose: PurposeArg,
    },
    /// Upload 1..=10 images and publish a NIP-68 (`kind:20`) picture post.
    PostPicture {
        identity: i64,
        title: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long, default_value = "")]
        content: String,
        #[arg(long)]
        content_warning: Option<String>,
        /// Optional alt text per image (matched in order to `files`).
        #[arg(long = "alt")]
        alts: Vec<String>,
    },
    /// Download, verify, decrypt (if private), and cache one local media item over Tor.
    #[command(subcommand)]
    Fetch(MediaFetchCmd),
    /// Export a verified cached media blob from the encrypted cache to a local file (`0600`).
    #[command(subcommand)]
    Save(MediaSaveCmd),
    /// Render a single-call display PNG/JPEG (`<= 600 KiB`) via `media.image`.
    #[command(subcommand)]
    Render(MediaRenderCmd),
    /// Delete a public blob from local cache and every Blossom server it was uploaded to.
    Delete { identity: i64, sha256: String },
    /// Inspect or clear this identity's encrypted local media cache.
    #[command(subcommand)]
    Cache(MediaCacheCmd),
}

#[derive(Subcommand)]
pub(crate) enum MediaServerCmd {
    List {
        identity: i64,
    },
    Add {
        identity: i64,
        /// `http://<56 characters>.onion[:port]`
        url: String,
        #[arg(long, value_enum, default_value_t = AuthModeArg::Ephemeral)]
        auth: AuthModeArg,
    },
    Remove {
        identity: i64,
        url: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum AuthModeArg {
    Ephemeral,
    Identity,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum PurposeArg {
    Post,
    Avatar,
    Banner,
}

#[derive(Subcommand)]
pub(crate) enum MediaFetchCmd {
    /// Fetch a public post/picture/community attachment by event ID and attachment ordinal.
    Event {
        identity: i64,
        event_id: String,
        #[arg(long, default_value_t = 0)]
        ord: u32,
        #[arg(long)]
        auto: bool,
    },
    /// Fetch an author's onion-only `kind:0` profile picture.
    ProfilePicture {
        identity: i64,
        pubkey: String,
        #[arg(long)]
        auto: bool,
    },
    /// Fetch an author's onion-only `kind:0` profile banner.
    ProfileBanner {
        identity: i64,
        pubkey: String,
        #[arg(long)]
        auto: bool,
    },
    /// Fetch and decrypt a Marmot `encrypted-media-v2` group message attachment.
    Group {
        identity: i64,
        group: String,
        message_id: String,
        #[arg(long, default_value_t = 0)]
        ord: u32,
        #[arg(long)]
        auto: bool,
    },
    /// Fetch and decrypt a group's `0x8002` encrypted Blossom avatar.
    GroupAvatar {
        identity: i64,
        group: String,
        #[arg(long)]
        auto: bool,
    },
    /// Fetch and decrypt a NIP-17 `kind:15` DM image attachment.
    Dm {
        identity: i64,
        rumor_id: String,
        #[arg(long)]
        auto: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum MediaSaveCmd {
    Public {
        identity: i64,
        sha256: String,
        out: PathBuf,
    },
    Group {
        identity: i64,
        group: String,
        sha256: String,
        out: PathBuf,
    },
    GroupAvatar {
        identity: i64,
        group: String,
        sha256: String,
        out: PathBuf,
    },
    Dm {
        identity: i64,
        dm_id: String,
        sha256: String,
        out: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum MediaRenderCmd {
    Public {
        identity: i64,
        sha256: String,
        #[arg(long, default_value_t = 512)]
        max_dim: u32,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Group {
        identity: i64,
        group: String,
        sha256: String,
        #[arg(long, default_value_t = 512)]
        max_dim: u32,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    GroupAvatar {
        identity: i64,
        group: String,
        sha256: String,
        #[arg(long, default_value_t = 256)]
        max_dim: u32,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Dm {
        identity: i64,
        dm_id: String,
        sha256: String,
        #[arg(long, default_value_t = 512)]
        max_dim: u32,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum MediaCacheCmd {
    Stats { identity: i64 },
    Clear { identity: i64 },
}

#[derive(Subcommand)]
pub(crate) enum GroupAvatarCmd {
    /// Upload and set the group's encrypted `0x8002` Blossom avatar (admins only).
    Set {
        identity: i64,
        group: String,
        file: PathBuf,
    },
    /// Clear the group's encrypted `0x8002` avatar (admins only).
    Clear { identity: i64, group: String },
}

#[derive(Subcommand)]
pub(crate) enum SettingsCmd {
    /// Print current daemon settings (`config.toml`).
    Get,
    /// Update one or more settings (unspecified fields keep their current values).
    Set {
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,
        /// `30`, `90`, `365`, or `0` to keep everything.
        #[arg(long)]
        retention_days: Option<u32>,
        /// Max declared image size for UI-view auto-fetch (`0` = click-to-load, max `8388608`).
        #[arg(long)]
        media_auto_fetch_max_bytes: Option<u64>,
        /// Allow streaming sizeless Marmot group media up to `media_auto_fetch_max_bytes`.
        #[arg(long)]
        media_auto_fetch_group_stream: Option<bool>,
        /// Per-identity encrypted media cache cap in MiB (`16..=4096`).
        #[arg(long)]
        media_cache_max_mb: Option<u32>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum PresetArg {
    Fast,
    Balanced,
    Paranoid,
}

/// Stream a local file into a connection-scoped staged upload session (`<= 512 KiB` per chunk).
/// Sends no file name: the daemon names the image `image.<ext>`.
pub(crate) fn stage_file(
    c: &mut Client,
    identity: i64,
    path: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut f = File::open(path)?;
    let meta = f.metadata()?;
    if meta.len() == 0 {
        return Err("image file is empty".into());
    }
    if meta.len() > MAX_LOCAL_UPLOAD_BYTES {
        return Err(format!(
            "image file exceeds maximum staged upload size ({MAX_LOCAL_UPLOAD_BYTES} bytes)"
        )
        .into());
    }
    // Never the local file name: it can carry a capture time or a real name that
    // group members would see next to the stripped image (DECISIONS 2026-12-03).
    let started: MediaUploadStarted = c.call(
        "media.upload_begin",
        &MediaUploadBegin {
            identity,
            filename: None,
        },
    )?;
    let upload_id = started.upload_id;
    let mut buf = Zeroizing::new(vec![0u8; MAX_UPLOAD_CHUNK_BYTES]);
    let mut seq = 0u32;
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _: Result<Value, _> = c.call(
                    "media.upload_abort",
                    &MediaUploadAbort {
                        upload_id: upload_id.clone(),
                    },
                );
                return Err(e.into());
            }
        };
        let data_b64 = B64.encode(&buf[..n]);
        let res: Result<MediaUploadAck, _> = c.call(
            "media.upload_chunk",
            &MediaUploadChunk {
                upload_id: upload_id.clone(),
                seq,
                data_b64,
            },
        );
        if let Err(e) = res {
            let _: Result<Value, _> = c.call(
                "media.upload_abort",
                &MediaUploadAbort {
                    upload_id: upload_id.clone(),
                },
            );
            return Err(e.into());
        }
        seq = seq.checked_add(1).ok_or("too many upload chunks")?;
    }
    Ok(upload_id)
}

/// Stage and commit one public image upload, returning the daemon's `MediaUploaded` descriptor.
pub(crate) fn upload_public_file(
    c: &mut Client,
    identity: i64,
    path: &Path,
    purpose: UploadPurpose,
) -> Result<MediaUploaded, Box<dyn std::error::Error>> {
    let upload_id = stage_file(c, identity, path)?;
    let uploaded: MediaUploaded = c.call(
        "media.upload_commit",
        &MediaUploadCommit {
            identity,
            upload_id,
            purpose,
        },
    )?;
    Ok(uploaded)
}

pub(crate) fn run_media(
    c: &mut Client,
    cmd: MediaCmd,
) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(match cmd {
        MediaCmd::Server(MediaServerCmd::List { identity }) => {
            c.call("media.server_list", &IdentityRef { identity })?
        }
        MediaCmd::Server(MediaServerCmd::Add {
            identity,
            url,
            auth,
        }) => c.call(
            "media.server_add",
            &MediaServerAdd {
                identity,
                url,
                auth_mode: match auth {
                    AuthModeArg::Ephemeral => BlossomAuthMode::Ephemeral,
                    AuthModeArg::Identity => BlossomAuthMode::Identity,
                },
            },
        )?,
        MediaCmd::Server(MediaServerCmd::Remove { identity, url }) => {
            c.call("media.server_remove", &MediaServerRemove { identity, url })?
        }
        MediaCmd::Upload {
            identity,
            file,
            purpose,
        } => {
            let purpose = match purpose {
                PurposeArg::Post => UploadPurpose::Post,
                PurposeArg::Avatar => UploadPurpose::Avatar,
                PurposeArg::Banner => UploadPurpose::Banner,
            };
            let uploaded = upload_public_file(c, identity, &file, purpose)?;
            serde_json::to_value(uploaded)?
        }
        MediaCmd::PostPicture {
            identity,
            title,
            files,
            content,
            content_warning,
            alts,
        } => {
            if files.is_empty() || files.len() > 10 {
                return Err("a picture post requires 1 to 10 images".into());
            }
            let mut images = Vec::with_capacity(files.len());
            for (idx, file) in files.iter().enumerate() {
                let uploaded = upload_public_file(c, identity, file, UploadPurpose::Post)?;
                let alt = alts.get(idx).cloned().filter(|s| !s.is_empty());
                images.push(UploadRef {
                    sha256: uploaded.sha256,
                    alt,
                });
            }
            c.call(
                "picture.publish",
                &PicturePublish {
                    identity,
                    title,
                    content,
                    images,
                    content_warning,
                },
            )?
        }
        MediaCmd::Fetch(sub) => {
            let (identity, target, auto) = match sub {
                MediaFetchCmd::Event {
                    identity,
                    event_id,
                    ord,
                    auto,
                } => (
                    identity,
                    MediaFetchTarget::EventAttachment { event_id, ord },
                    auto,
                ),
                MediaFetchCmd::ProfilePicture {
                    identity,
                    pubkey,
                    auto,
                } => (identity, MediaFetchTarget::ProfilePicture { pubkey }, auto),
                MediaFetchCmd::ProfileBanner {
                    identity,
                    pubkey,
                    auto,
                } => (identity, MediaFetchTarget::ProfileBanner { pubkey }, auto),
                MediaFetchCmd::Group {
                    identity,
                    group,
                    message_id,
                    ord,
                    auto,
                } => (
                    identity,
                    MediaFetchTarget::GroupAttachment {
                        group,
                        message_id,
                        ord,
                    },
                    auto,
                ),
                MediaFetchCmd::GroupAvatar {
                    identity,
                    group,
                    auto,
                } => (identity, MediaFetchTarget::GroupAvatar { group }, auto),
                MediaFetchCmd::Dm {
                    identity,
                    rumor_id,
                    auto,
                } => (identity, MediaFetchTarget::DmAttachment { rumor_id }, auto),
            };
            c.call(
                "media.fetch",
                &MediaFetch {
                    identity,
                    target,
                    mode: if auto {
                        MediaFetchMode::Auto
                    } else {
                        MediaFetchMode::Explicit
                    },
                },
            )?
        }
        MediaCmd::Save(sub) => {
            let (identity, scope, out) = match sub {
                MediaSaveCmd::Public {
                    identity,
                    sha256,
                    out,
                } => (identity, MediaScope::Public { sha256 }, out),
                MediaSaveCmd::Group {
                    identity,
                    group,
                    sha256,
                    out,
                } => (identity, MediaScope::Group { group, sha256 }, out),
                MediaSaveCmd::GroupAvatar {
                    identity,
                    group,
                    sha256,
                    out,
                } => (identity, MediaScope::GroupAvatar { group, sha256 }, out),
                MediaSaveCmd::Dm {
                    identity,
                    dm_id,
                    sha256,
                    out,
                } => (identity, MediaScope::Dm { dm_id, sha256 }, out),
            };
            save_cached(c, identity, scope, &out)?
        }
        MediaCmd::Render(sub) => {
            let (identity, scope, max_dim, out) = match sub {
                MediaRenderCmd::Public {
                    identity,
                    sha256,
                    max_dim,
                    out,
                } => (identity, MediaScope::Public { sha256 }, max_dim, out),
                MediaRenderCmd::Group {
                    identity,
                    group,
                    sha256,
                    max_dim,
                    out,
                } => (identity, MediaScope::Group { group, sha256 }, max_dim, out),
                MediaRenderCmd::GroupAvatar {
                    identity,
                    group,
                    sha256,
                    max_dim,
                    out,
                } => (
                    identity,
                    MediaScope::GroupAvatar { group, sha256 },
                    max_dim,
                    out,
                ),
                MediaRenderCmd::Dm {
                    identity,
                    dm_id,
                    sha256,
                    max_dim,
                    out,
                } => (identity, MediaScope::Dm { dm_id, sha256 }, max_dim, out),
            };
            render_cached(c, identity, scope, max_dim, out.as_deref())?
        }
        MediaCmd::Delete { identity, sha256 } => {
            c.call("media.delete", &MediaDelete { identity, sha256 })?
        }
        MediaCmd::Cache(MediaCacheCmd::Stats { identity }) => {
            c.call("media.cache_stats", &IdentityRef { identity })?
        }
        MediaCmd::Cache(MediaCacheCmd::Clear { identity }) => {
            c.call("media.cache_clear", &IdentityRef { identity })?
        }
    })
}

fn save_cached(
    c: &mut Client,
    identity: i64,
    scope: MediaScope,
    out: &Path,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(out)?;
    let mut offset = 0u64;
    let (mime, plaintext_sha256) = loop {
        let chunk: MediaChunk = c.call(
            "media.read_chunk",
            &MediaReadChunk {
                identity,
                scope: scope.clone(),
                offset,
                len: MAX_READ_CHUNK_BYTES as u32,
            },
        )?;
        let bytes = B64
            .decode(chunk.data_b64.as_bytes())
            .map_err(|_| "invalid base64 chunk from daemon")?;
        file.write_all(&bytes)?;
        offset = offset.saturating_add(bytes.len() as u64);
        if chunk.eof || bytes.is_empty() {
            break (chunk.mime, chunk.plaintext_sha256);
        }
    };
    file.flush()?;
    Ok(json!({
        "bytes": offset,
        "mime": mime,
        "plaintext_sha256": plaintext_sha256,
    }))
}

fn render_cached(
    c: &mut Client,
    identity: i64,
    scope: MediaScope,
    max_dim: u32,
    out: Option<&Path>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let img: MediaImage = c.call(
        "media.image",
        &MediaImageReq {
            identity,
            scope,
            max_dim,
        },
    )?;
    let bytes = B64
        .decode(img.data_b64.as_bytes())
        .map_err(|_| "invalid base64 image from daemon")?;
    if let Some(path) = out {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&bytes)?;
        file.flush()?;
    }
    Ok(json!({
        "mime": img.mime,
        "width": img.width,
        "height": img.height,
        "bytes": bytes.len(),
    }))
}

pub(crate) fn run_settings(
    c: &mut Client,
    cmd: SettingsCmd,
) -> Result<Value, Box<dyn std::error::Error>> {
    match cmd {
        SettingsCmd::Get => Ok(c.call("settings.get", &NoParams {})?),
        SettingsCmd::Set {
            preset,
            retention_days,
            media_auto_fetch_max_bytes,
            media_auto_fetch_group_stream,
            media_cache_max_mb,
        } => {
            let mut cur: Settings = c.call("settings.get", &NoParams {})?;
            if let Some(p) = preset {
                cur.preset = match p {
                    PresetArg::Fast => Preset::Fast,
                    PresetArg::Balanced => Preset::Balanced,
                    PresetArg::Paranoid => Preset::Paranoid,
                };
            }
            if let Some(d) = retention_days {
                cur.retention_days = if d == 0 { None } else { Some(d) };
            }
            if let Some(b) = media_auto_fetch_max_bytes {
                cur.media_auto_fetch_max_bytes = b;
            }
            if let Some(s) = media_auto_fetch_group_stream {
                cur.media_auto_fetch_group_stream = s;
            }
            if let Some(mb) = media_cache_max_mb {
                cur.media_cache_max_mb = mb;
            }
            c.call::<_, Value>("settings.set", &cur)?;
            Ok(serde_json::to_value(cur)?)
        }
    }
}
