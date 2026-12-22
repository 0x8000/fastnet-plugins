use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;

use zip::write::SimpleFileOptions;

use super::super::archive_guard::MAX_ARCHIVE_ENTRIES;
use super::super::reader::MAX_MANIFEST_BYTES;
use super::{sample_manifest, write_fake_binary};
use crate::bundle::{
    BUNDLE_MANIFEST_FILE, PluginBundlePackInput, PluginBundlePackager, PluginBundleReader,
    PluginSignerKey,
};
use crate::utils::current_platform_key;

#[test]
fn reader_rejects_zip_slip_symlinks_duplicates_and_oversized_entries() {
    let temp = tempfile::tempdir().expect("tempdir");

    for (bad_name, expected_err) in [
        ("../escape.sh", "unsafe path traversal"),
        ("bin/./evil", "unsafe path traversal"),
        ("bin/../evil", "unsafe path traversal"),
        ("bin//evil", "unsafe path traversal"),
        ("/etc/passwd", "invalid archive entry path"),
        ("bin\\evil", "invalid archive entry path"),
    ] {
        let bundle_path = temp.path().join("traversal.fnplugin");
        let mut dst = zip::ZipWriter::new(File::create(&bundle_path).expect("create"));
        dst.start_file(bad_name, SimpleFileOptions::default())
            .expect("start");
        dst.write_all(b"x").expect("write");
        dst.finish().expect("finish");
        let err = PluginBundleReader::inspect_bundle_path(&bundle_path).expect_err(bad_name);
        assert!(
            err.to_string().contains(expected_err),
            "{bad_name}: expected {expected_err:?}, got {err}"
        );
    }

    let sym_bundle = temp.path().join("symlink.fnplugin");
    {
        let mut dst = zip::ZipWriter::new(File::create(&sym_bundle).expect("create"));
        dst.add_symlink("link.sh", "/etc/passwd", SimpleFileOptions::default())
            .expect("symlink");
        dst.finish().expect("finish");
    }
    let sym_err =
        PluginBundleReader::inspect_bundle_path(&sym_bundle).expect_err("symlink must fail");
    assert!(
        sym_err.to_string().contains("forbidden symlink"),
        "{sym_err}"
    );

    let many_bundle = temp.path().join("too-many.fnplugin");
    {
        let mut dst = zip::ZipWriter::new(File::create(&many_bundle).expect("create"));
        for idx in 0..=MAX_ARCHIVE_ENTRIES {
            dst.start_file(format!("file-{idx}.txt"), SimpleFileOptions::default())
                .expect("start");
            dst.write_all(b"x").expect("write");
        }
        dst.finish().expect("finish");
    }
    let many_err = PluginBundleReader::inspect_bundle_path(&many_bundle)
        .expect_err("excess entries must fail");
    assert!(
        many_err.to_string().contains("archive entries"),
        "{many_err}"
    );

    let big_bundle = temp.path().join("big.fnplugin");
    {
        let mut dst = zip::ZipWriter::new(File::create(&big_bundle).expect("create"));
        dst.start_file(BUNDLE_MANIFEST_FILE, SimpleFileOptions::default())
            .expect("start");
        dst.write_all(&vec![b' '; MAX_MANIFEST_BYTES as usize + 1])
            .expect("write");
        dst.finish().expect("finish");
    }
    let big_err =
        PluginBundleReader::inspect_bundle_path(&big_bundle).expect_err("oversized must fail");
    assert!(
        big_err.to_string().contains(BUNDLE_MANIFEST_FILE)
            && big_err.to_string().contains("exceeds"),
        "{big_err}"
    );

    let dup_buf = {
        let mut buf = Vec::new();
        let write_u16 = |out: &mut Vec<u8>, v: u16| out.extend_from_slice(&v.to_le_bytes());
        let write_u32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
        let name = BUNDLE_MANIFEST_FILE.as_bytes();
        let mut offsets = Vec::new();
        for _ in 0..2 {
            offsets.push(buf.len() as u32);
            write_u32(&mut buf, 0x0403_4b50);
            write_u16(&mut buf, 20);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u32(&mut buf, 0);
            write_u32(&mut buf, 0);
            write_u32(&mut buf, 0);
            write_u16(&mut buf, name.len() as u16);
            write_u16(&mut buf, 0);
            buf.extend_from_slice(name);
        }
        let cd_start = buf.len() as u32;
        for rel_offset in offsets {
            write_u32(&mut buf, 0x0201_4b50);
            write_u16(&mut buf, 20);
            write_u16(&mut buf, 20);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u32(&mut buf, 0);
            write_u32(&mut buf, 0);
            write_u32(&mut buf, 0);
            write_u16(&mut buf, name.len() as u16);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u16(&mut buf, 0);
            write_u32(&mut buf, 0);
            write_u32(&mut buf, rel_offset);
            buf.extend_from_slice(name);
        }
        let cd_size = (buf.len() as u32) - cd_start;
        write_u32(&mut buf, 0x0605_4b50);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 2);
        write_u16(&mut buf, 2);
        write_u32(&mut buf, cd_size);
        write_u32(&mut buf, cd_start);
        write_u16(&mut buf, 0);
        buf
    };
    let dup_bundle = temp.path().join("duplicate.fnplugin");
    std::fs::write(&dup_bundle, dup_buf).expect("write duplicate bundle");
    let dup_err = PluginBundleReader::inspect_bundle_path(&dup_bundle)
        .expect_err("duplicate archive entries must fail");
    assert!(dup_err.to_string().contains("duplicate entry"), "{dup_err}");
}

#[test]
fn reader_detects_partial_overlapping_zip_entry_byte_ranges() {
    // Construct a minimal stored-method zip buffer where entry B's local header + data
    // starts INSIDE entry A's [data_start, data_start + compressed_size) byte range
    // (different data_start values so exact-offset equality alone would miss it).
    let mut buf = Vec::new();
    let write_u16 = |out: &mut Vec<u8>, v: u16| out.extend_from_slice(&v.to_le_bytes());
    let write_u32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());

    let name_a = b"a.txt";
    let name_b = b"b.txt";
    // Build local header + payload for B first, then embed it inside A's payload!
    let mut embedded_b = Vec::new();
    write_u32(&mut embedded_b, 0x0403_4b50); // local file header sig
    write_u16(&mut embedded_b, 20);
    write_u16(&mut embedded_b, 0);
    write_u16(&mut embedded_b, 0); // stored
    write_u16(&mut embedded_b, 0);
    write_u16(&mut embedded_b, 0);
    write_u32(&mut embedded_b, 0);
    write_u32(&mut embedded_b, 4); // compressed size
    write_u32(&mut embedded_b, 4); // uncompressed size
    write_u16(&mut embedded_b, name_b.len() as u16);
    write_u16(&mut embedded_b, 0);
    embedded_b.extend_from_slice(name_b);
    embedded_b.extend_from_slice(b"data");

    let mut payload_a = vec![b'X'; 8];
    let offset_b_within_a = payload_a.len();
    payload_a.extend_from_slice(&embedded_b);

    // Local header for A at offset 0.
    write_u32(&mut buf, 0x0403_4b50);
    write_u16(&mut buf, 20);
    write_u16(&mut buf, 0);
    write_u16(&mut buf, 0); // stored
    write_u16(&mut buf, 0);
    write_u16(&mut buf, 0);
    write_u32(&mut buf, 0);
    write_u32(&mut buf, payload_a.len() as u32);
    write_u32(&mut buf, payload_a.len() as u32);
    write_u16(&mut buf, name_a.len() as u16);
    write_u16(&mut buf, 0);
    buf.extend_from_slice(name_a);
    let data_start_a = buf.len();
    buf.extend_from_slice(&payload_a);
    let local_header_b_offset = (data_start_a + offset_b_within_a) as u32;

    let cd_start = buf.len() as u32;
    let entries: [(&[u8], u32, u32); 2] = [
        (name_a, payload_a.len() as u32, 0),
        (name_b, 4, local_header_b_offset),
    ];
    for (name, size, rel_offset) in entries {
        write_u32(&mut buf, 0x0201_4b50); // central dir header
        write_u16(&mut buf, 20);
        write_u16(&mut buf, 20);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0); // stored
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0);
        write_u32(&mut buf, 0);
        write_u32(&mut buf, size);
        write_u32(&mut buf, size);
        write_u16(&mut buf, name.len() as u16);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0);
        write_u32(&mut buf, 0);
        write_u32(&mut buf, rel_offset);
        buf.extend_from_slice(name);
    }
    let cd_size = (buf.len() as u32) - cd_start;

    write_u32(&mut buf, 0x0605_4b50); // EOCD
    write_u16(&mut buf, 0);
    write_u16(&mut buf, 0);
    write_u16(&mut buf, 2);
    write_u16(&mut buf, 2);
    write_u32(&mut buf, cd_size);
    write_u32(&mut buf, cd_start);
    write_u16(&mut buf, 0);

    let temp = tempfile::tempdir().expect("tempdir");
    let overlap_bundle = temp.path().join("overlap.fnplugin");
    std::fs::write(&overlap_bundle, buf).expect("write crafted overlapping bundle");
    let err = PluginBundleReader::inspect_bundle_path(&overlap_bundle)
        .expect_err("overlapping byte range entries must fail");
    assert!(
        err.to_string().contains("overlapping archive entries")
            && err.to_string().contains("a.txt")
            && err.to_string().contains("b.txt"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn reader_packager_and_signer_key_reject_symlinks_and_insecure_key_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let key_path = temp.path().join("signer.key");
    let key = PluginSignerKey::load_or_generate(&key_path).expect("generate key");
    let key_mode = std::fs::symlink_metadata(&key_path)
        .expect("stat generated key")
        .permissions()
        .mode();
    assert_eq!(key_mode & 0o777, 0o600, "generated signer key must be 0600");

    // Symlink to key file must be refused.
    let key_link = temp.path().join("signer-link.key");
    std::os::unix::fs::symlink(&key_path, &key_link).expect("symlink key");
    assert!(
        PluginSignerKey::load_or_generate(&key_link)
            .err()
            .expect("symlink key must fail")
            .to_string()
            .contains("non-regular")
    );

    // Oversized key file must be refused.
    let big_key = temp.path().join("oversized.key");
    std::fs::write(&big_key, vec![b'A'; 8192]).expect("write big key");
    std::fs::set_permissions(&big_key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        PluginSignerKey::load_or_generate(&big_key)
            .err()
            .expect("oversized key must fail")
            .to_string()
            .contains("exceeds")
    );

    // Group/world-readable key file must be refused.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
    assert!(
        PluginSignerKey::load_or_generate(&key_path)
            .err()
            .expect("0644 key must fail")
            .to_string()
            .contains("group/world-accessible")
    );
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");

    // Symlinked .fnplugin bundle must be refused by PluginBundleReader, and symlinked binary
    // inputs must be refused by PluginBundlePackager.
    let real_bin = write_fake_binary(temp.path(), b"#!/bin/sh\nexit 0\n");
    let link_bin = temp.path().join("link-bin");
    std::os::unix::fs::symlink(&real_bin, &link_bin).expect("symlink binary");
    let mut link_bins = BTreeMap::new();
    link_bins.insert(current_platform_key(), link_bin);
    let link_bin_err = format!(
        "{:#}",
        PluginBundlePackager::pack_signed_bundle(
            PluginBundlePackInput {
                manifest: sample_manifest(),
                platform_binaries: link_bins,
                icon_svg: None,
                help_markdown: None,
                publisher: None,
            },
            &key,
            &temp.path().join("from-link.fnplugin"),
        )
        .expect_err("packager must reject symlinked binary input")
    );
    assert!(
        link_bin_err.contains("symlink") && link_bin_err.contains("non-regular"),
        "{link_bin_err}"
    );

    let mut bins = BTreeMap::new();
    bins.insert(current_platform_key(), real_bin);
    let real_bundle = temp.path().join("real.fnplugin");
    PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: bins,
            icon_svg: None,
            help_markdown: None,
            publisher: None,
        },
        &key,
        &real_bundle,
    )
    .expect("pack bundle");
    let link_bundle = temp.path().join("link.fnplugin");
    std::os::unix::fs::symlink(&real_bundle, &link_bundle).expect("symlink bundle");
    let read_link_err = format!(
        "{:#}",
        PluginBundleReader::inspect_bundle_path(&link_bundle)
            .expect_err("reader must reject symlinked bundle")
    );
    assert!(
        read_link_err.contains("symlink") && read_link_err.contains("non-regular"),
        "{read_link_err}"
    );
}
