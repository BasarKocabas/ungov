//! Client image metadata stripping, strict decoding, re-encoding, and bounded display scaling
//! (`docs/MEDIA_DESIGN.md` §5.1, §8.2).
//!
//! Every image uploaded or downloaded passes through strict `image::Limits` (`4096×4096`, `8 MP`,
//! `96 MiB` decode allocation) behind a process-wide 2-job semaphore on `spawn_blocking`.
//! Uploads are decoded to raw pixels (applying EXIF orientation), stripped of all metadata
//! (EXIF/XMP/IPTC/ICC/COM/PNG text & time chunks), and cleanly re-encoded as baseline JPEG or PNG.

use std::fmt;
use std::io::Cursor;
use std::sync::{Arc, LazyLock};

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use image::metadata::Orientation;
use image::{
    DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader, Limits,
};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use ungov_proto::media::{MAX_BLOB_BYTES, MAX_IMAGE_DIM, MAX_IMAGE_PIXELS};

/// Hard cap on raw user-selected input files before decoding (16 MiB).
pub const MAX_UPLOAD_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum decoder memory allocation per image (96 MiB, `docs/MEDIA_DESIGN.md` §5.1).
pub const MAX_DECODE_ALLOC_BYTES: u64 = 96 * 1024 * 1024;
/// Maximum concurrent decode/encode jobs across the process so simultaneous views/uploads
/// cannot multiply peak memory usage.
pub const MAX_CONCURRENT_IMAGE_JOBS: usize = 2;
/// Maximum raw byte size of a display image returned over a single `<1 MiB` IPC line (600 KiB
/// raw ≈ 800 KiB base64).
pub const MAX_DISPLAY_BYTES: usize = 600 * 1024;
/// Minimum/maximum `max_dim` accepted by [`render_display`].
pub const MIN_DISPLAY_DIM: u32 = 64;
pub const MAX_DISPLAY_DIM: u32 = 1024;

const AVATAR_MAX_DIM: (u32, u32) = (512, 512);
const BANNER_MAX_DIM: (u32, u32) = (1500, 500);
const JPEG_PRIMARY_QUALITY: u8 = 85;
const JPEG_FALLBACK_QUALITY: u8 = 75;

static IMAGE_JOBS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_IMAGE_JOBS)));

/// Target role for an image upload; determines optional downscaling bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadPurpose {
    /// Post or inline attachment: keep upright dimensions up to `4096×4096` / `8 MP`.
    Post,
    /// Profile or group avatar: fit within `512×512` (never upscaled).
    Avatar,
    /// Profile banner: fit within `1500×500` (never upscaled).
    Banner,
}

impl UploadPurpose {
    fn max_box(self) -> Option<(u32, u32)> {
        match self {
            Self::Post => None,
            Self::Avatar => Some(AVATAR_MAX_DIM),
            Self::Banner => Some(BANNER_MAX_DIM),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SanitizeError {
    #[error("image is empty")]
    Empty,
    #[error("image exceeds maximum input size ({max} bytes)")]
    InputTooLarge { max: usize },
    #[error("unsupported image format; only static JPEG, PNG, and WebP are allowed")]
    UnsupportedFormat,
    #[error("animated images are not supported")]
    AnimatedNotSupported,
    #[error(
        "image dimensions {width}x{height} exceed limits ({MAX_IMAGE_DIM}px / {MAX_IMAGE_PIXELS} pixels)"
    )]
    DimensionsExceeded { width: u32, height: u32 },
    #[error("failed to decode image: {0}")]
    Decode(String),
    #[error("failed to encode image: {0}")]
    Encode(String),
    #[error("re-encoded image exceeds maximum blob size ({max} bytes)")]
    OutputTooLarge { max: usize },
    #[error("post-encode verification failed")]
    VerifyFailed,
    #[error("image worker aborted")]
    WorkerAborted,
}

/// Metadata-stripped, cleanly re-encoded image ready for upload.
#[derive(Clone, PartialEq, Eq)]
pub struct CleanImage {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
}

impl fmt::Debug for CleanImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CleanImage")
            .field("len", &self.bytes.len())
            .field("sha256", &self.sha256)
            .field("mime", &self.mime)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

/// Verified format and upright dimensions of a downloaded image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedImage {
    pub mime: String,
    pub width: u32,
    pub height: u32,
}

/// Re-encoded, scaled image strictly `<= MAX_DISPLAY_BYTES` for single-call IPC handoff.
#[derive(Clone, PartialEq, Eq)]
pub struct DisplayImage {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub width: u32,
    pub height: u32,
}

impl fmt::Debug for DisplayImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisplayImage")
            .field("len", &self.bytes.len())
            .field("mime", &self.mime)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

fn strict_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);
    limits
}

/// Detect APNG (`acTL` chunk before `IDAT`).
fn is_animated_png(raw: &[u8]) -> bool {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if raw.len() < 8 || &raw[..8] != SIG {
        return false;
    }
    let mut pos = 8usize;
    while pos + 12 <= raw.len() {
        let len = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        let kind = &raw[pos + 4..pos + 8];
        if kind == b"acTL" {
            return true;
        }
        if kind == b"IDAT" || kind == b"IEND" {
            return false;
        }
        let Some(next) = pos.checked_add(12).and_then(|p| p.checked_add(len)) else {
            return false;
        };
        pos = next;
    }
    false
}

/// Detect animated WebP (`VP8X` animation flag `0x02` or `ANIM` chunk).
fn is_animated_webp(raw: &[u8]) -> bool {
    if raw.len() < 12 || &raw[..4] != b"RIFF" || &raw[8..12] != b"WEBP" {
        return false;
    }
    let mut pos = 12usize;
    while pos + 8 <= raw.len() {
        let fourcc = &raw[pos..pos + 4];
        let size =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        let data_start = pos + 8;
        if fourcc == b"ANIM" {
            return true;
        }
        if fourcc == b"VP8X"
            && let Some(&flags) = raw.get(data_start)
            && (flags & 0x02) != 0
        {
            return true;
        }
        let padded = size.saturating_add(size & 1);
        let Some(next) = data_start.checked_add(padded) else {
            return false;
        };
        pos = next;
    }
    false
}

fn format_mime(fmt: ImageFormat) -> Option<&'static str> {
    match fmt {
        ImageFormat::Jpeg => Some("image/jpeg"),
        ImageFormat::Png => Some("image/png"),
        ImageFormat::WebP => Some("image/webp"),
        _ => None,
    }
}

fn decode_strict(
    raw: &[u8],
    max_input_bytes: usize,
) -> Result<(ImageFormat, DynamicImage), SanitizeError> {
    if raw.is_empty() {
        return Err(SanitizeError::Empty);
    }
    if raw.len() > max_input_bytes {
        return Err(SanitizeError::InputTooLarge {
            max: max_input_bytes,
        });
    }
    let mut reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| SanitizeError::UnsupportedFormat)?;
    let fmt = reader.format().ok_or(SanitizeError::UnsupportedFormat)?;
    if format_mime(fmt).is_none() {
        return Err(SanitizeError::UnsupportedFormat);
    }
    if fmt == ImageFormat::Png && is_animated_png(raw) {
        return Err(SanitizeError::AnimatedNotSupported);
    }
    if fmt == ImageFormat::WebP && is_animated_webp(raw) {
        return Err(SanitizeError::AnimatedNotSupported);
    }

    reader.limits(strict_limits());
    let mut decoder = reader
        .into_decoder()
        .map_err(|e| SanitizeError::Decode(e.to_string()))?;
    let (w, h) = decoder.dimensions();
    if w == 0
        || h == 0
        || w > MAX_IMAGE_DIM
        || h > MAX_IMAGE_DIM
        || u64::from(w) * u64::from(h) > MAX_IMAGE_PIXELS
    {
        return Err(SanitizeError::DimensionsExceeded {
            width: w,
            height: h,
        });
    }
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img =
        DynamicImage::from_decoder(decoder).map_err(|e| SanitizeError::Decode(e.to_string()))?;
    img.apply_orientation(orientation);
    Ok((fmt, img))
}

fn has_transparency(img: &DynamicImage) -> bool {
    if !img.color().has_alpha() {
        return false;
    }
    let rgba = img.to_rgba8();
    rgba.pixels().any(|p| p.0[3] < 255)
}

fn encode_jpeg_rgb(img: &DynamicImage, quality: u8) -> Result<Vec<u8>, SanitizeError> {
    let rgb = img.to_rgb8();
    let mut out = Vec::new();
    let mut enc = JpegEncoder::new_with_quality(&mut out, quality);
    enc.encode(
        rgb.as_raw(),
        rgb.width(),
        rgb.height(),
        ExtendedColorType::Rgb8,
    )
    .map_err(|e| SanitizeError::Encode(e.to_string()))?;
    Ok(out)
}

fn encode_png_rgb(img: &DynamicImage) -> Result<Vec<u8>, SanitizeError> {
    let rgb = img.to_rgb8();
    let mut out = Vec::new();
    let enc = PngEncoder::new(&mut out);
    enc.write_image(
        rgb.as_raw(),
        rgb.width(),
        rgb.height(),
        ExtendedColorType::Rgb8,
    )
    .map_err(|e| SanitizeError::Encode(e.to_string()))?;
    Ok(out)
}

fn encode_png_rgba(img: &DynamicImage) -> Result<Vec<u8>, SanitizeError> {
    let rgba = img.to_rgba8();
    let mut out = Vec::new();
    let enc = PngEncoder::new(&mut out);
    enc.write_image(
        rgba.as_raw(),
        rgba.width(),
        rgba.height(),
        ExtendedColorType::Rgba8,
    )
    .map_err(|e| SanitizeError::Encode(e.to_string()))?;
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Synchronously decode, orient, strip all metadata, and cleanly re-encode an image for upload.
pub fn sanitize_upload_sync(
    raw: &[u8],
    purpose: UploadPurpose,
) -> Result<CleanImage, SanitizeError> {
    let (src_fmt, mut img) = decode_strict(raw, MAX_UPLOAD_INPUT_BYTES)?;

    if let Some((max_w, max_h)) = purpose.max_box()
        && (img.width() > max_w || img.height() > max_h)
    {
        img = img.resize(max_w, max_h, FilterType::Lanczos3);
    }

    let (width, height) = (img.width(), img.height());
    if width == 0
        || height == 0
        || width > MAX_IMAGE_DIM
        || height > MAX_IMAGE_DIM
        || u64::from(width) * u64::from(height) > MAX_IMAGE_PIXELS
    {
        return Err(SanitizeError::DimensionsExceeded { width, height });
    }

    let (bytes, mime) = if has_transparency(&img) {
        let png = encode_png_rgba(&img)?;
        if png.len() > MAX_BLOB_BYTES {
            return Err(SanitizeError::OutputTooLarge {
                max: MAX_BLOB_BYTES,
            });
        }
        (png, "image/png")
    } else {
        let jpeg85 = encode_jpeg_rgb(&img, JPEG_PRIMARY_QUALITY)?;
        let png_opt = if src_fmt == ImageFormat::Png {
            let png = encode_png_rgb(&img)?;
            (png.len() <= MAX_BLOB_BYTES && png.len() < jpeg85.len()).then_some(png)
        } else {
            None
        };
        if let Some(png) = png_opt {
            (png, "image/png")
        } else if jpeg85.len() <= MAX_BLOB_BYTES {
            (jpeg85, "image/jpeg")
        } else {
            let jpeg75 = encode_jpeg_rgb(&img, JPEG_FALLBACK_QUALITY)?;
            if jpeg75.len() > MAX_BLOB_BYTES {
                return Err(SanitizeError::OutputTooLarge {
                    max: MAX_BLOB_BYTES,
                });
            }
            (jpeg75, "image/jpeg")
        }
    };

    // Post-encode verification: confirm clean bytes decode back cleanly with matching dimensions.
    let (verified_fmt, verified_img) =
        decode_strict(&bytes, MAX_BLOB_BYTES).map_err(|_| SanitizeError::VerifyFailed)?;
    if format_mime(verified_fmt) != Some(mime)
        || verified_img.width() != width
        || verified_img.height() != height
    {
        return Err(SanitizeError::VerifyFailed);
    }

    let sha256 = sha256_hex(&bytes);
    Ok(CleanImage {
        bytes,
        sha256,
        mime: mime.to_owned(),
        width,
        height,
    })
}

/// Synchronously verify downloaded image bytes under strict `image::Limits` before caching.
pub fn verify_downloaded_image_sync(raw: &[u8]) -> Result<VerifiedImage, SanitizeError> {
    let (fmt, img) = decode_strict(raw, MAX_BLOB_BYTES)?;
    let mime = format_mime(fmt).ok_or(SanitizeError::UnsupportedFormat)?;
    Ok(VerifiedImage {
        mime: mime.to_owned(),
        width: img.width(),
        height: img.height(),
    })
}

/// Synchronously decode, scale to `max_dim`, and progressively re-encode to `<= MAX_DISPLAY_BYTES`
/// (600 KiB) for single-call IPC handoff (`docs/MEDIA_DESIGN.md` §8.2).
pub fn render_display_sync(raw: &[u8], max_dim: u32) -> Result<DisplayImage, SanitizeError> {
    let (src_fmt, mut img) = decode_strict(raw, MAX_BLOB_BYTES)?;
    let target = max_dim.clamp(MIN_DISPLAY_DIM, MAX_DISPLAY_DIM);
    if img.width() > target || img.height() > target {
        img = img.resize(target, target, FilterType::Triangle);
    }

    let transparent = has_transparency(&img);
    for attempt in 0..8u8 {
        if transparent {
            let png = encode_png_rgba(&img)?;
            if png.len() <= MAX_DISPLAY_BYTES {
                return Ok(DisplayImage {
                    bytes: png,
                    mime: "image/png".to_owned(),
                    width: img.width(),
                    height: img.height(),
                });
            }
        } else {
            // Try PNG first on attempt 0 only if source was PNG and PNG fits and is compact.
            if attempt == 0 && src_fmt == ImageFormat::Png {
                let png = encode_png_rgb(&img)?;
                let jpeg85 = encode_jpeg_rgb(&img, 85)?;
                if png.len() <= MAX_DISPLAY_BYTES && png.len() <= jpeg85.len() {
                    return Ok(DisplayImage {
                        bytes: png,
                        mime: "image/png".to_owned(),
                        width: img.width(),
                        height: img.height(),
                    });
                }
                if jpeg85.len() <= MAX_DISPLAY_BYTES {
                    return Ok(DisplayImage {
                        bytes: jpeg85,
                        mime: "image/jpeg".to_owned(),
                        width: img.width(),
                        height: img.height(),
                    });
                }
            } else {
                let jpeg85 = encode_jpeg_rgb(&img, 85)?;
                if jpeg85.len() <= MAX_DISPLAY_BYTES {
                    return Ok(DisplayImage {
                        bytes: jpeg85,
                        mime: "image/jpeg".to_owned(),
                        width: img.width(),
                        height: img.height(),
                    });
                }
            }
            let jpeg70 = encode_jpeg_rgb(&img, 70)?;
            if jpeg70.len() <= MAX_DISPLAY_BYTES {
                return Ok(DisplayImage {
                    bytes: jpeg70,
                    mime: "image/jpeg".to_owned(),
                    width: img.width(),
                    height: img.height(),
                });
            }
        }

        // Downscale by 0.75x and retry.
        let next_w = ((img.width() as f64) * 0.75).floor().max(1.0) as u32;
        let next_h = ((img.height() as f64) * 0.75).floor().max(1.0) as u32;
        if next_w == img.width() && next_h == img.height() {
            break;
        }
        img = img.resize(next_w, next_h, FilterType::Triangle);
    }

    Err(SanitizeError::OutputTooLarge {
        max: MAX_DISPLAY_BYTES,
    })
}

async fn run_bounded<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, SanitizeError> + Send + 'static,
) -> Result<T, SanitizeError> {
    let permit = IMAGE_JOBS
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| SanitizeError::WorkerAborted)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| SanitizeError::WorkerAborted)?
}

/// Off-lock, concurrency-bounded upload sanitization (`MAX_CONCURRENT_IMAGE_JOBS == 2`).
/// Wraps `raw` in `Zeroizing` so pre-strip private image bytes are wiped on completion or abort.
pub async fn sanitize_upload(
    raw: Vec<u8>,
    purpose: UploadPurpose,
) -> Result<CleanImage, SanitizeError> {
    let raw = zeroize::Zeroizing::new(raw);
    run_bounded(move || sanitize_upload_sync(&raw, purpose)).await
}

/// Off-lock, concurrency-bounded verification of downloaded image bytes.
pub async fn verify_downloaded_image(raw: Vec<u8>) -> Result<VerifiedImage, SanitizeError> {
    let raw = zeroize::Zeroizing::new(raw);
    run_bounded(move || verify_downloaded_image_sync(&raw)).await
}

/// Off-lock, concurrency-bounded progressive display render (`<= 600 KiB`).
pub async fn render_display(raw: Vec<u8>, max_dim: u32) -> Result<DisplayImage, SanitizeError> {
    let raw = zeroize::Zeroizing::new(raw);
    run_bounded(move || render_display_sync(&raw, max_dim)).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use image::{ImageBuffer, Rgb, Rgba};

    use super::*;

    /// Build a minimal valid JPEG and inject APP1 EXIF (with orientation + GPS/camera text),
    /// APP1 XMP, APP2 ICC profile, APP13 IPTC, and COM comment segments right after SOI (`FF D8`).
    fn jpeg_with_all_metadata(width: u32, height: u32, orientation: u16) -> Vec<u8> {
        let img = ImageBuffer::from_fn(width, height, |x, y| {
            // Asymmetric gradient so 90-degree rotation is unmistakably observable in pixel values.
            Rgb([
                ((x * 255) / width.max(1)) as u8,
                ((y * 255) / height.max(1)) as u8,
                42u8,
            ])
        });
        let mut base = Vec::new();
        JpegEncoder::new_with_quality(&mut base, 95)
            .encode(img.as_raw(), width, height, ExtendedColorType::Rgb8)
            .unwrap();
        assert_eq!(&base[..2], &[0xFF, 0xD8]);

        // Minimal little-endian TIFF EXIF with Orientation tag (0x0112) and Artist tag (0x013B)
        // containing a secret camera/GPS marker.
        let mut exif = Vec::new();
        exif.extend_from_slice(b"Exif\0\0");
        // TIFF header: "II", 42, IFD0 offset = 8
        exif.extend_from_slice(b"II");
        exif.extend_from_slice(&42u16.to_le_bytes());
        exif.extend_from_slice(&8u32.to_le_bytes());
        // IFD0: 2 entries
        exif.extend_from_slice(&2u16.to_le_bytes());
        // Entry 1: Orientation (0x0112), SHORT (3), count 1, value = orientation
        exif.extend_from_slice(&0x0112u16.to_le_bytes());
        exif.extend_from_slice(&3u16.to_le_bytes());
        exif.extend_from_slice(&1u32.to_le_bytes());
        exif.extend_from_slice(&orientation.to_le_bytes());
        exif.extend_from_slice(&0u16.to_le_bytes());
        // Entry 2: ImageDescription (0x010E), ASCII (2), count 16, offset = 8 + 2 + 24 + 4 = 38
        let secret = b"GPS-41.0N-29.0E\0";
        exif.extend_from_slice(&0x010Eu16.to_le_bytes());
        exif.extend_from_slice(&2u16.to_le_bytes());
        exif.extend_from_slice(&(secret.len() as u32).to_le_bytes());
        exif.extend_from_slice(&38u32.to_le_bytes());
        // Next IFD offset = 0
        exif.extend_from_slice(&0u32.to_le_bytes());
        exif.extend_from_slice(secret);

        let segment = |marker: u8, payload: &[u8]| -> Vec<u8> {
            let mut s = Vec::with_capacity(4 + payload.len());
            s.push(0xFF);
            s.push(marker);
            s.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            s.extend_from_slice(payload);
            s
        };

        let mut out = Vec::new();
        out.extend_from_slice(&base[..2]); // SOI
        out.extend_from_slice(&segment(0xE1, &exif)); // APP1 EXIF
        out.extend_from_slice(&segment(
            0xE1,
            b"http://ns.adobe.com/xap/1.0/\0<xmp>SECRET_XMP_CAMERA</xmp>",
        )); // APP1 XMP
        out.extend_from_slice(&segment(0xE2, b"ICC_PROFILE\0\x01\x01SECRET_ICC")); // APP2 ICC
        out.extend_from_slice(&segment(0xED, b"Photoshop 3.0\0SECRET_IPTC")); // APP13 IPTC
        out.extend_from_slice(&segment(0xFE, b"SECRET_JFIF_COMMENT")); // COM
        out.extend_from_slice(&base[2..]);
        out
    }

    /// Return all JPEG marker bytes seen before SOS (`0xDA`).
    fn jpeg_markers(bytes: &[u8]) -> Vec<u8> {
        assert_eq!(&bytes[..2], &[0xFF, 0xD8], "missing JPEG SOI");
        let mut markers = Vec::new();
        let mut i = 2usize;
        while i + 1 < bytes.len() {
            assert_eq!(bytes[i], 0xFF, "expected marker prefix at {i}");
            let mut m = bytes[i + 1];
            while m == 0xFF {
                i += 1;
                m = bytes[i + 1];
            }
            markers.push(m);
            if m == 0xDA || m == 0xD9 {
                break;
            }
            let len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
            i += 2 + len;
        }
        markers
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(12 + data.len());
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(kind);
        buf.extend_from_slice(data);
        // CRC32 (IEEE 802.3) over kind + data
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in kind.iter().chain(data.iter()) {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        buf.extend_from_slice(&(!crc).to_be_bytes());
        buf
    }

    fn png_chunks(bytes: &[u8]) -> Vec<[u8; 4]> {
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "missing PNG signature");
        let mut out = Vec::new();
        let mut pos = 8usize;
        while pos + 12 <= bytes.len() {
            let len =
                u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            let mut k = [0u8; 4];
            k.copy_from_slice(&bytes[pos + 4..pos + 8]);
            out.push(k);
            pos += 12 + len;
        }
        out
    }

    fn png_with_metadata(width: u32, height: u32, transparent: bool) -> Vec<u8> {
        let mut base = Vec::new();
        if transparent {
            let img = ImageBuffer::from_fn(width, height, |x, y| {
                Rgba([
                    (x * 5) as u8,
                    (y * 5) as u8,
                    200,
                    if x == 0 { 128 } else { 255 },
                ])
            });
            PngEncoder::new(&mut base)
                .write_image(img.as_raw(), width, height, ExtendedColorType::Rgba8)
                .unwrap();
        } else {
            let img = ImageBuffer::from_fn(width, height, |_, _| Rgb([10u8, 20, 30]));
            PngEncoder::new(&mut base)
                .write_image(img.as_raw(), width, height, ExtendedColorType::Rgb8)
                .unwrap();
        }
        // Inject tEXt, iTXt, tIME, pHYs, eXIf right after IHDR (8 + 25 = 33 bytes).
        let ihdr_end = 8 + 12 + 13;
        let mut out = Vec::new();
        out.extend_from_slice(&base[..ihdr_end]);
        out.extend_from_slice(&png_chunk(b"tEXt", b"Author\0SECRET_USER_NAME"));
        out.extend_from_slice(&png_chunk(b"iTXt", b"Comment\0\0\0\0\0SECRET_ITXT"));
        out.extend_from_slice(&png_chunk(b"tIME", &[0x07, 0xEA, 12, 2, 10, 20, 30]));
        out.extend_from_slice(&png_chunk(
            b"pHYs",
            &[0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1],
        ));
        out.extend_from_slice(&png_chunk(b"eXIf", b"II*\0\x08\0\0\0\0\0\0\0\0\0"));
        out.extend_from_slice(&base[ihdr_end..]);
        out
    }

    #[test]
    fn jpeg_strips_all_metadata_and_applies_exif_orientation() {
        // 40x20 with EXIF orientation 6 (Rotate90) -> upright must be 20x40!
        let dirty = jpeg_with_all_metadata(40, 20, 6);
        let clean = sanitize_upload_sync(&dirty, UploadPurpose::Post).unwrap();
        assert_eq!(clean.mime, "image/jpeg");
        assert_eq!((clean.width, clean.height), (20, 40));
        assert_eq!(clean.sha256, sha256_hex(&clean.bytes));

        let markers = jpeg_markers(&clean.bytes);
        for forbidden in [0xE1u8, 0xE2, 0xED, 0xFE] {
            assert!(
                !markers.contains(&forbidden),
                "forbidden JPEG marker 0x{forbidden:02x} survived: {markers:02x?}"
            );
        }
        for needle in [
            b"GPS-41.0N".as_slice(),
            b"SECRET_XMP",
            b"SECRET_ICC",
            b"SECRET_IPTC",
            b"SECRET_JFIF_COMMENT",
        ] {
            assert!(
                !clean.bytes.windows(needle.len()).any(|w| w == needle),
                "secret metadata survived in output"
            );
        }
    }

    #[test]
    fn png_strips_metadata_chunks_and_preserves_alpha() {
        // Transparent PNG stays clean RGBA PNG with strictly IHDR/IDAT/IEND chunks.
        let dirty_alpha = png_with_metadata(32, 32, true);
        let clean = sanitize_upload_sync(&dirty_alpha, UploadPurpose::Post).unwrap();
        assert_eq!(clean.mime, "image/png");
        assert_eq!((clean.width, clean.height), (32, 32));
        for chunk in png_chunks(&clean.bytes) {
            assert!(
                matches!(&chunk, b"IHDR" | b"IDAT" | b"IEND"),
                "unexpected PNG chunk survived: {:?}",
                std::str::from_utf8(&chunk)
            );
        }
        assert!(
            !clean
                .bytes
                .windows(b"SECRET_USER_NAME".len())
                .any(|w| w == b"SECRET_USER_NAME")
        );

        // Solid opaque PNG is smaller as PNG than JPEG, so keeps clean PNG with zero metadata.
        let dirty_opaque = png_with_metadata(128, 128, false);
        let clean_opaque = sanitize_upload_sync(&dirty_opaque, UploadPurpose::Post).unwrap();
        assert_eq!(clean_opaque.mime, "image/png");
        for chunk in png_chunks(&clean_opaque.bytes) {
            assert!(matches!(&chunk, b"IHDR" | b"IDAT" | b"IEND"));
        }
    }

    #[test]
    fn webp_decodes_and_reencodes_cleanly() {
        let img = ImageBuffer::from_fn(24, 16, |x, y| Rgb([(x * 10) as u8, (y * 10) as u8, 120]));
        let mut raw = Vec::new();
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut raw), ImageFormat::WebP)
            .unwrap();
        let clean = sanitize_upload_sync(&raw, UploadPurpose::Post).unwrap();
        assert_eq!(clean.mime, "image/jpeg");
        assert_eq!((clean.width, clean.height), (24, 16));
        let verified = verify_downloaded_image_sync(&raw).unwrap();
        assert_eq!(verified.mime, "image/webp");
        assert_eq!((verified.width, verified.height), (24, 16));
    }

    #[test]
    fn purpose_downscales_avatar_and_banner_without_upscaling() {
        let big = jpeg_with_all_metadata(1024, 512, 1);
        let avatar = sanitize_upload_sync(&big, UploadPurpose::Avatar).unwrap();
        assert_eq!((avatar.width, avatar.height), (512, 256));

        let small = jpeg_with_all_metadata(100, 80, 1);
        let avatar_small = sanitize_upload_sync(&small, UploadPurpose::Avatar).unwrap();
        assert_eq!((avatar_small.width, avatar_small.height), (100, 80));

        let wide = jpeg_with_all_metadata(3000, 1000, 1);
        let banner = sanitize_upload_sync(&wide, UploadPurpose::Banner).unwrap();
        assert_eq!((banner.width, banner.height), (1500, 500));
    }

    #[test]
    fn refuses_oversized_dimensions_pixel_budget_bad_formats_and_animation() {
        // Empty / > 16 MiB input
        assert!(matches!(
            sanitize_upload_sync(&[], UploadPurpose::Post),
            Err(SanitizeError::Empty)
        ));
        let too_big = vec![0u8; MAX_UPLOAD_INPUT_BYTES + 1];
        assert!(matches!(
            sanitize_upload_sync(&too_big, UploadPurpose::Post),
            Err(SanitizeError::InputTooLarge { .. })
        ));

        // SVG / GIF / garbage
        assert!(matches!(
            sanitize_upload_sync(
                b"<svg xmlns='http://www.w3.org/2000/svg'/>",
                UploadPurpose::Post
            ),
            Err(SanitizeError::UnsupportedFormat)
        ));
        assert!(matches!(
            sanitize_upload_sync(b"GIF89a\x01\0\x01\0\0\0\0;", UploadPurpose::Post),
            Err(SanitizeError::UnsupportedFormat)
        ));

        // Craft a PNG header claiming 4097x10 (width > 4096) and 4000x3000 (12 MP > 8 MP)
        let fake_png_dims = |w: u32, h: u32| -> Vec<u8> {
            let mut ihdr = Vec::with_capacity(13);
            ihdr.extend_from_slice(&w.to_be_bytes());
            ihdr.extend_from_slice(&h.to_be_bytes());
            ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
            let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
            out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
            out.extend_from_slice(&png_chunk(b"IDAT", &[0x78, 0x01]));
            out.extend_from_slice(&png_chunk(b"IEND", &[]));
            out
        };
        assert!(matches!(
            sanitize_upload_sync(&fake_png_dims(4097, 10), UploadPurpose::Post),
            Err(SanitizeError::DimensionsExceeded { .. } | SanitizeError::Decode(_))
        ));
        assert!(matches!(
            sanitize_upload_sync(&fake_png_dims(4000, 3000), UploadPurpose::Post),
            Err(SanitizeError::DimensionsExceeded {
                width: 4000,
                height: 3000
            })
        ));
        // Downloaded image path enforces the same limits.
        assert!(verify_downloaded_image_sync(&fake_png_dims(4000, 3000)).is_err());

        // Animated PNG (acTL chunk before IDAT) refused.
        let mut apng = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&4u32.to_be_bytes());
        ihdr.extend_from_slice(&4u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        apng.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        apng.extend_from_slice(&png_chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
        apng.extend_from_slice(&png_chunk(b"IEND", &[]));
        assert!(matches!(
            sanitize_upload_sync(&apng, UploadPurpose::Post),
            Err(SanitizeError::AnimatedNotSupported)
        ));

        // Animated WebP (VP8X animation flag) refused.
        let mut awebp = Vec::new();
        awebp.extend_from_slice(b"RIFF");
        awebp.extend_from_slice(&26u32.to_le_bytes());
        awebp.extend_from_slice(b"WEBP");
        awebp.extend_from_slice(b"VP8X");
        awebp.extend_from_slice(&10u32.to_le_bytes());
        awebp.extend_from_slice(&[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            sanitize_upload_sync(&awebp, UploadPurpose::Post),
            Err(SanitizeError::AnimatedNotSupported)
        ));
    }

    #[test]
    fn render_display_enforces_600kib_cap() {
        // High-entropy noise image that won't compress well at 1024x1024.
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        let img = ImageBuffer::from_fn(1200, 1200, |_, _| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let r = (state >> 32) as u8;
            let g = (state >> 40) as u8;
            let b = (state >> 48) as u8;
            Rgb([r, g, b])
        });
        let mut raw = Vec::new();
        JpegEncoder::new_with_quality(&mut raw, 95)
            .encode(img.as_raw(), 1200, 1200, ExtendedColorType::Rgb8)
            .unwrap();
        let disp = render_display_sync(&raw, 1024).unwrap();
        assert!(disp.bytes.len() <= MAX_DISPLAY_BYTES);
        assert!(disp.width <= 1024 && disp.height <= 1024);
    }

    #[tokio::test]
    async fn concurrency_semaphore_caps_parallel_jobs_at_two() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let active = active.clone();
            let peak = peak.clone();
            handles.push(tokio::spawn(async move {
                run_bounded(move || {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(30));
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert!(
            peak.load(Ordering::SeqCst) <= MAX_CONCURRENT_IMAGE_JOBS,
            "peak concurrent image jobs exceeded cap: {}",
            peak.load(Ordering::SeqCst)
        );
    }
}
