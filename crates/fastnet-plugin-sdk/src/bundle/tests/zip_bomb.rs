use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use super::super::archive_guard::{
    MAX_ARCHIVE_ENTRIES, MAX_CENTRAL_DIR_BYTES, MAX_TOTAL_ARCHIVE_BYTES,
};
use super::super::{BUNDLE_MANIFEST_FILE, PluginBundleReader};

#[derive(Debug)]
struct OversizedDummyReader {
    len: u64,
    pos: u64,
}

impl Read for OversizedDummyReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl Seek for OversizedDummyReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(offset) => offset,
            SeekFrom::End(delta) => self.len.saturating_add_signed(delta),
            SeekFrom::Current(delta) => self.pos.saturating_add_signed(delta),
        };
        self.pos = next;
        Ok(next)
    }
}

fn crafted_eocd(total_entries: u16, cd_size: u32) -> Vec<u8> {
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&total_entries.to_le_bytes());
    eocd.extend_from_slice(&total_entries.to_le_bytes());
    eocd.extend_from_slice(&cd_size.to_le_bytes());
    eocd.extend_from_slice(&0u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd
}

#[test]
fn open_archive_rejects_oversized_archive_and_eocd_central_directory_bombs() {
    let too_big = OversizedDummyReader {
        len: MAX_TOTAL_ARCHIVE_BYTES + 1,
        pos: 0,
    };
    let size_err = PluginBundleReader::open_archive(too_big)
        .expect_err("archives larger than MAX_TOTAL_ARCHIVE_BYTES must be rejected before parsing");
    assert!(size_err.to_string().contains("size cap"), "{size_err}");

    let many_entries = crafted_eocd((MAX_ARCHIVE_ENTRIES + 1) as u16, 128);
    let entries_err = PluginBundleReader::open_archive(Cursor::new(many_entries))
        .expect_err("EOCD claiming too many entries must be rejected before parsing");
    assert!(
        entries_err.to_string().contains("archive entries"),
        "{entries_err}"
    );

    let zip64_entries = crafted_eocd(u16::MAX, 128);
    let zip64_err = PluginBundleReader::open_archive(Cursor::new(zip64_entries))
        .expect_err("EOCD ZIP64 entry sentinel must be rejected before parsing");
    assert!(
        zip64_err.to_string().contains("archive entries"),
        "{zip64_err}"
    );

    let huge_cd = crafted_eocd(1, (MAX_CENTRAL_DIR_BYTES + 1) as u32);
    let cd_err = PluginBundleReader::open_archive(Cursor::new(huge_cd))
        .expect_err("EOCD claiming oversized central directory must be rejected before parsing");
    assert!(
        cd_err.to_string().contains("central directory exceeds"),
        "{cd_err}"
    );
}

#[test]
fn reader_stops_high_ratio_deflate_zip_bomb_within_entry_limit() {
    let temp = tempfile::tempdir().expect("tempdir");
    let bomb_bundle = temp.path().join("deflate-bomb.fnplugin");
    {
        let mut dst = zip::ZipWriter::new(File::create(&bomb_bundle).expect("create"));
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(9));
        dst.start_file(BUNDLE_MANIFEST_FILE, opts).expect("start");
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..160 {
            dst.write_all(&chunk).expect("write zeroes");
        }
        dst.finish().expect("finish");
    }
    let compressed_len = std::fs::metadata(&bomb_bundle).expect("stat").len();
    assert!(
        compressed_len < 32 * 1024,
        "10 MiB of zeroes should compress to a tiny zip bomb (got {compressed_len} bytes)"
    );

    let err = PluginBundleReader::inspect_bundle_path(&bomb_bundle)
        .expect_err("high-ratio deflate zip bomb must be rejected");
    assert!(
        err.to_string().contains(BUNDLE_MANIFEST_FILE) && err.to_string().contains("exceeds"),
        "{err}"
    );
}
