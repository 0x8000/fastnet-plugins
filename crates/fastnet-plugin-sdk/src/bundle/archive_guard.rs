use std::collections::BTreeSet;
use std::io::{self, Read};

use anyhow::Context;
use zip::ZipArchive;

pub(super) const MAX_ARCHIVE_ENTRIES: usize = 64;
pub(super) const MAX_TOTAL_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
pub(super) const MAX_CENTRAL_DIR_BYTES: u64 = 256 * 1024;

pub(super) struct ZipArchiveGuard;

impl ZipArchiveGuard {
    pub(super) fn open_verified<R: Read + io::Seek>(
        mut reader: R,
    ) -> anyhow::Result<ZipArchive<R>> {
        fn validate_archive_bounds<R: Read + io::Seek>(reader: &mut R) -> anyhow::Result<()> {
            const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
            const EOCD_MIN_LEN: usize = 22;
            const MAX_EOCD_SCAN: u64 = (EOCD_MIN_LEN + u16::MAX as usize) as u64;

            let archive_len = reader
                .seek(io::SeekFrom::End(0))
                .context("seek plugin bundle end")?;
            if archive_len > MAX_TOTAL_ARCHIVE_BYTES {
                anyhow::bail!(
                    "plugin bundle archive exceeds {MAX_TOTAL_ARCHIVE_BYTES}-byte size cap"
                );
            }
            let scan_len = archive_len.min(MAX_EOCD_SCAN) as usize;
            if scan_len >= EOCD_MIN_LEN {
                reader.seek(io::SeekFrom::End(-(scan_len as i64)))?;
                let mut tail = vec![0u8; scan_len];
                reader
                    .read_exact(&mut tail)
                    .context("read plugin bundle tail")?;
                if let Some(pos) = (0..=scan_len - EOCD_MIN_LEN).rev().find(|&idx| {
                    tail[idx..idx + 4] == EOCD_SIG
                        && usize::from(u16::from_le_bytes([tail[idx + 20], tail[idx + 21]]))
                            == scan_len - idx - EOCD_MIN_LEN
                }) {
                    let total_entries = u16::from_le_bytes([tail[pos + 10], tail[pos + 11]]);
                    let cd_size = u32::from_le_bytes([
                        tail[pos + 12],
                        tail[pos + 13],
                        tail[pos + 14],
                        tail[pos + 15],
                    ]);
                    if usize::from(total_entries) > MAX_ARCHIVE_ENTRIES {
                        anyhow::bail!(
                            "plugin bundle contains {total_entries} archive entries (maximum: {MAX_ARCHIVE_ENTRIES})"
                        );
                    }
                    if u64::from(cd_size) > MAX_CENTRAL_DIR_BYTES {
                        anyhow::bail!(
                            "plugin bundle central directory exceeds {MAX_CENTRAL_DIR_BYTES}-byte limit"
                        );
                    }
                }
            }
            reader.seek(io::SeekFrom::Start(0))?;
            Ok(())
        }

        fn reject_duplicate_central_dir_entries<R: Read + io::Seek>(
            reader: &mut R,
            cd_start: u64,
            unique_count: usize,
        ) -> anyhow::Result<()> {
            const CD_HEADER_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
            reader.seek(io::SeekFrom::Start(cd_start))?;
            let mut seen = BTreeSet::new();
            let mut raw_count = 0usize;
            loop {
                let mut sig = [0u8; 4];
                if reader.read_exact(&mut sig).is_err() || sig != CD_HEADER_SIG {
                    break;
                }
                raw_count += 1;
                if raw_count > MAX_ARCHIVE_ENTRIES {
                    anyhow::bail!(
                        "plugin bundle contains more than {MAX_ARCHIVE_ENTRIES} archive entries"
                    );
                }
                let mut rest = [0u8; 42];
                reader
                    .read_exact(&mut rest)
                    .context("read zip central directory header")?;
                let name_len = usize::from(u16::from_le_bytes([rest[24], rest[25]]));
                let extra_len = usize::from(u16::from_le_bytes([rest[26], rest[27]]));
                let comment_len = usize::from(u16::from_le_bytes([rest[28], rest[29]]));
                let mut name_bytes = vec![0u8; name_len];
                reader
                    .read_exact(&mut name_bytes)
                    .context("read zip central directory entry name")?;
                if !seen.insert(name_bytes.clone()) {
                    anyhow::bail!(
                        "plugin bundle contains duplicate entry {:?}",
                        String::from_utf8_lossy(&name_bytes)
                    );
                }
                let skip = (extra_len + comment_len) as i64;
                if skip > 0 {
                    reader
                        .seek(io::SeekFrom::Current(skip))
                        .context("skip zip central directory trailing fields")?;
                }
            }
            if raw_count != unique_count {
                anyhow::bail!(
                    "plugin bundle contains duplicate entry ({raw_count} central directory records, {unique_count} unique names)"
                );
            }
            Ok(())
        }

        validate_archive_bounds(&mut reader)?;
        let archive = ZipArchive::new(reader).context("parse zip archive")?;
        let cd_start = archive.central_directory_start();
        let unique_count = archive.len();
        let mut inner = archive.into_inner();
        reject_duplicate_central_dir_entries(&mut inner, cd_start, unique_count)?;
        inner.seek(io::SeekFrom::Start(0))?;
        ZipArchive::new(inner).context("reopen verified zip archive")
    }
}
