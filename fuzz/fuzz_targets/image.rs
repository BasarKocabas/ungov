//! Image decoding of untrusted bytes (`ungov_core::media::sanitize`): downloaded blobs
//! (other users' media) and files picked for upload. The whole input is the file. Every
//! path must refuse or produce an image within its limits; output is re-encoded, so it must
//! decode again with the same dimensions.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ungov_core::media::sanitize::{
    MAX_DISPLAY_BYTES, UploadPurpose, render_display_sync, sanitize_upload_sync,
    verify_downloaded_image_sync,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = verify_downloaded_image_sync(data) {
        assert!(v.width > 0 && v.height > 0);
    }
    if let Ok(d) = render_display_sync(data, 256) {
        assert!(d.bytes.len() <= MAX_DISPLAY_BYTES);
        assert!(d.width <= 256 && d.height <= 256);
        let again = verify_downloaded_image_sync(&d.bytes).expect("display output decodes");
        assert_eq!((again.width, again.height), (d.width, d.height));
    }
    for purpose in [
        UploadPurpose::Post,
        UploadPurpose::Avatar,
        UploadPurpose::Banner,
    ] {
        if let Ok(c) = sanitize_upload_sync(data, purpose) {
            let again = verify_downloaded_image_sync(&c.bytes).expect("upload output decodes");
            assert_eq!((again.width, again.height), (c.width, c.height));
        }
    }
});
