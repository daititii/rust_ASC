// Auth: MG1937
// Strict 1:1 translation from Python apk/loader.py

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

use flate2::read::DeflateDecoder;
use libdeflater::Decompressor;

use crate::asc_core::utils::structs::{_STRUCT_H, _STRUCT_I};

const _CD_SIG: &[u8] = b"PK\x01\x02";
const _LH_SIG: &[u8] = b"PK\x03\x04";
const _EOCD_SIG: &[u8] = b"PK\x05\x06";
const _DEX_SUFFIX: &[u8] = b".dex";
const _DEFLATE_CHUNK: usize = 1 << 19;

#[derive(Clone, Debug)]
pub(crate) struct DexEntry {
    pub name: String,
    pub uncomp_size: u32,
    pub comp_size: u32,
    pub local_header_off: u32,
    pub comp_method: u16,
}

pub(crate) fn _find_eocd(buf: &[u8]) -> Option<usize> {
    if buf.len() < 22 {
        return None;
    }
    // EOCD can only be followed by a 65535-byte ZIP comment and its 22-byte
    // fixed header, so searching the whole APK is unnecessary.
    let search_start = buf.len().saturating_sub(65536 + 22);
    for pos in (search_start..=buf.len() - 22).rev() {
        if buf[pos..pos + 4] == *_EOCD_SIG {
            let comment_len = _STRUCT_H::unpack_from(buf, pos + 20) as usize;
            if pos + 22 + comment_len == buf.len() {
                return Some(pos);
            }
        }
    }
    None
}

pub(crate) fn _parse_cd_dex_entries_checked(buf: &[u8]) -> Result<Vec<DexEntry>, String> {
    let eocd_off =
        _find_eocd(buf).ok_or_else(|| "cannot parse APK: invalid ZIP archive".to_owned())?;
    let cd_size_raw = _STRUCT_I::unpack_from(buf, eocd_off + 12);
    let cd_off_raw = _STRUCT_I::unpack_from(buf, eocd_off + 16);
    if cd_size_raw == u32::MAX || cd_off_raw == u32::MAX {
        return Err("cannot parse APK: ZIP64 archives are not supported".to_owned());
    }
    let cd_size = cd_size_raw as usize;
    let cd_off = cd_off_raw as usize;
    if cd_off
        .checked_add(cd_size)
        .is_none_or(|end| end > buf.len())
    {
        return Err("cannot parse APK: truncated ZIP central directory".to_owned());
    }
    Ok(_parse_cd_dex_entries(buf))
}

pub(crate) fn _parse_cd_dex_entries(buf: &[u8]) -> Vec<DexEntry> {
    let Some(eocd_off) = _find_eocd(buf) else {
        return Vec::new();
    };

    let cd_size_raw = _STRUCT_I::unpack_from(buf, eocd_off + 12);
    let cd_off_raw = _STRUCT_I::unpack_from(buf, eocd_off + 16);
    if cd_size_raw == u32::MAX || cd_off_raw == u32::MAX {
        return Vec::new();
    }
    let cd_size = cd_size_raw as usize;
    let cd_off = cd_off_raw as usize;
    let Some(cd_end) = cd_off.checked_add(cd_size).filter(|&end| end <= buf.len()) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    let mut seen_names = Vec::new();
    let mut pos = cd_off;

    // APKs normally name DEX files classes*.dex. Searching those bytes avoids
    // walking every resource entry in a large central directory.
    loop {
        let Some(found) = memchr::memmem::find(&buf[pos..cd_end], b"classes") else {
            break;
        };
        let name_start = pos + found;
        pos = name_start + 7;
        let Some(header_off) = name_start.checked_sub(46) else {
            continue;
        };
        if header_off < cd_off
            || header_off.checked_add(46).is_none_or(|end| end > cd_end)
            || buf[header_off..header_off + 4] != *_CD_SIG
        {
            continue;
        }

        let name_len = _STRUCT_H::unpack_from(buf, header_off + 28) as usize;
        let Some(name_end) = name_start
            .checked_add(name_len)
            .filter(|&end| end <= cd_end)
        else {
            continue;
        };

        let name_bytes = &buf[name_start..name_end];
        if !name_bytes.ends_with(_DEX_SUFFIX)
            || name_bytes.contains(&b'/')
            || seen_names
                .iter()
                .any(|name: &Vec<u8>| name.as_slice() == name_bytes)
        {
            continue;
        }

        seen_names.push(name_bytes.to_vec());
        entries.push(DexEntry {
            name: String::from_utf8_lossy(name_bytes).to_string(),
            uncomp_size: _STRUCT_I::unpack_from(buf, header_off + 24),
            comp_size: _STRUCT_I::unpack_from(buf, header_off + 20),
            local_header_off: _STRUCT_I::unpack_from(buf, header_off + 42),
            comp_method: _STRUCT_H::unpack_from(buf, header_off + 10),
        });
    }

    if !entries.is_empty() {
        return entries;
    }

    // Fall back to a complete central-directory walk for valid but unusual ZIP
    // layouts where the name search cannot recover an entry header.
    let mut ptr = cd_off;
    while ptr.checked_add(46).is_some_and(|end| end <= cd_end) {
        if buf[ptr..ptr + 4] != *_CD_SIG {
            break;
        }

        let name_len = _STRUCT_H::unpack_from(buf, ptr + 28) as usize;
        let extra_len = _STRUCT_H::unpack_from(buf, ptr + 30) as usize;
        let comment_len = _STRUCT_H::unpack_from(buf, ptr + 32) as usize;
        let name_start = ptr + 46;
        let Some(name_end) = name_start
            .checked_add(name_len)
            .filter(|&end| end <= cd_end)
        else {
            break;
        };
        let name_bytes = &buf[name_start..name_end];
        if name_bytes.ends_with(_DEX_SUFFIX)
            && !name_bytes.contains(&b'/')
            && !seen_names
                .iter()
                .any(|name: &Vec<u8>| name.as_slice() == name_bytes)
        {
            seen_names.push(name_bytes.to_vec());
            entries.push(DexEntry {
                name: String::from_utf8_lossy(name_bytes).to_string(),
                uncomp_size: _STRUCT_I::unpack_from(buf, ptr + 24),
                comp_size: _STRUCT_I::unpack_from(buf, ptr + 20),
                local_header_off: _STRUCT_I::unpack_from(buf, ptr + 42),
                comp_method: _STRUCT_H::unpack_from(buf, ptr + 10),
            });
        }
        let Some(next_ptr) = name_end
            .checked_add(extra_len)
            .and_then(|off| off.checked_add(comment_len))
        else {
            break;
        };
        ptr = next_ptr;
    }

    entries
}

fn _inflate_deflate_chunks(compressed: &[u8], stop_event: &AtomicBool) -> Option<Vec<u8>> {
    let mut decoder = DeflateDecoder::new(compressed);
    let mut out = Vec::with_capacity(compressed.len().saturating_mul(3).min(64 << 20));
    let mut chunk_buf = vec![0u8; _DEFLATE_CHUNK];

    loop {
        if stop_event.load(Ordering::SeqCst) {
            return None;
        }
        match decoder.read(&mut chunk_buf) {
            Ok(0) => break,
            Ok(size) => out.extend_from_slice(&chunk_buf[..size]),
            Err(_) => return None,
        }
    }

    if stop_event.load(Ordering::SeqCst) {
        return None;
    }
    Some(out)
}

fn _compressed_data<'a>(buf: &'a [u8], entry: &DexEntry) -> Result<&'a [u8], String> {
    let local_header_off = entry.local_header_off as usize;
    if local_header_off
        .checked_add(30)
        .is_none_or(|header_end| header_end > buf.len())
        || buf[local_header_off..local_header_off + 4] != *_LH_SIG
    {
        return Err("bad local header signature".to_owned());
    }

    let name_len = _STRUCT_H::unpack_from(buf, local_header_off + 26) as usize;
    let extra_len = _STRUCT_H::unpack_from(buf, local_header_off + 28) as usize;
    // File data starts after the variable local filename and extra fields, not
    // at the corresponding central-directory record.
    let data_off = local_header_off
        .checked_add(30)
        .and_then(|off| off.checked_add(name_len))
        .and_then(|off| off.checked_add(extra_len))
        .ok_or_else(|| "bad local header range".to_owned())?;
    let data_end = data_off
        .checked_add(entry.comp_size as usize)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| "bad compressed data range".to_owned())?;
    Ok(&buf[data_off..data_end])
}

fn _validate_inflated_size(entry: &DexEntry, data: Vec<u8>) -> Result<Vec<u8>, String> {
    if entry.uncomp_size != 0 && data.len() != entry.uncomp_size as usize {
        return Err(format!(
            "size mismatch: expect {}, got {}",
            entry.uncomp_size,
            data.len()
        ));
    }
    Ok(data)
}

/// Inflate only as much of an entry as `need` asks for.
///
/// `listclass` only reads the DEX id tables plus the class descriptor strings,
/// which live in the first ~20-35% of a D8/R8 DEX; the remaining code/debug
/// sections never need to leave the deflate stream. `need` is re-evaluated on
/// each round and returns the prefix length required by the current data.
pub(crate) fn _inflate_dex_prefix_into<F>(
    buf: &[u8],
    entry: &DexEntry,
    out: &mut Vec<u8>,
    decompressor: &mut Decompressor,
    need: F,
) -> Result<(), String>
where
    F: Fn(&[u8]) -> Result<usize, String>,
{
    let comp_view = _compressed_data(buf, entry)?;
    out.clear();
    match entry.comp_method {
        0 => {
            out.extend_from_slice(comp_view);
            return Ok(());
        }
        8 => {}
        method => return Err(format!("unsupported compression method: {method}")),
    }

    let total = entry.uncomp_size as usize;
    if total == 0 {
        return _inflate_dex_into_with(buf, entry, out, decompressor);
    }
    // Low-level streaming API: `flate2`'s Read adapter copies through an
    // intermediate buffer, while `decompress` writes straight into `out`.
    let mut decoder = flate2::Decompress::new(false);
    let mut produced = 0usize;
    let mut step = 1usize << 20;
    let mut round = 0usize;
    loop {
        let target = need(&out[..produced])?.min(total);
        if produced >= target {
            out.truncate(produced);
            return Ok(());
        }
        // Some APKs keep class descriptors near the end of the DEX, or contain
        // a DEX 041 container. Streaming (flate2) decodes slower than the
        // one-shot libdeflate path, so switch back when the saving would be small.
        if target == total || (round > 0 && target.saturating_mul(5) > total.saturating_mul(3)) {
            return _inflate_dex_into_with(buf, entry, out, decompressor);
        }
        round += 1;

        let want = (target - produced).min(step);
        let consumed = decoder.total_in() as usize;
        out.resize(produced + want, 0);
        decoder
            .decompress(
                &comp_view[consumed..],
                &mut out[produced..produced + want],
                flate2::FlushDecompress::None,
            )
            .map_err(|error| format!("flate2 cannot decompress {}: {error}", entry.name))?;
        produced = decoder.total_out() as usize;
        if produced == 0 || (produced < target && consumed == decoder.total_in() as usize) {
            out.truncate(produced);
            return Err(format!(
                "size mismatch: expect {}, got {}",
                entry.uncomp_size,
                produced
            ));
        }
        step = (step * 2).min(8 << 20);
    }
}

/// Inflate one entry into a caller-owned buffer so a worker can reuse the same
/// pages across entries. Fresh multi-MB allocations must be zero-filled on
/// first touch, which roughly halves libdeflate's throughput; reusing a warm
/// buffer measured ~915 MB/s against ~460 MB/s for a fresh `Vec`.
pub(crate) fn _inflate_dex_into(
    buf: &[u8],
    entry: &DexEntry,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    _inflate_dex_into_with(buf, entry, out, &mut Decompressor::new())
}

/// Same as [`_inflate_dex_into`] with a reusable decompressor: libdeflate
/// builds its decode tables per instance, which measured ~7% of inflate time.
pub(crate) fn _inflate_dex_into_with(
    buf: &[u8],
    entry: &DexEntry,
    out: &mut Vec<u8>,
    decompressor: &mut Decompressor,
) -> Result<(), String> {
    let comp_view = _compressed_data(buf, entry)?;
    out.clear();
    match entry.comp_method {
        0 => out.extend_from_slice(comp_view),
        8 => {
            let size = entry.uncomp_size as usize;
            if size == 0 {
                // Streaming ZIP entries with a data descriptor omit uncomp_size
                // in the central directory; fall back to chunked inflate.
                let mut decoder = DeflateDecoder::new(comp_view);
                decoder
                    .read_to_end(out)
                    .map_err(|error| format!("flate2 cannot decompress {}: {error}", entry.name))?;
            } else {
                const MAX_DEX_BYTES: usize = 512 << 20;
                if size > MAX_DEX_BYTES {
                    return Err(format!(
                        "refusing to allocate {size} bytes for {}",
                        entry.name
                    ));
                }
                // Zero-initialize rather than exposing uninitialized memory as
                // `&mut [u8]` to libdeflater.
                out.resize(size, 0);
                let actual_size = match decompressor.deflate_decompress(comp_view, out) {
                    Ok(actual_size) => actual_size,
                    Err(error) => {
                        out.clear();
                        return Err(format!(
                            "libdeflate cannot decompress {}: {error}",
                            entry.name
                        ));
                    }
                };
                out.truncate(actual_size);
            }
        }
        method => return Err(format!("unsupported compression method: {method}")),
    }
    if entry.uncomp_size != 0 && out.len() != entry.uncomp_size as usize {
        return Err(format!(
            "size mismatch: expect {}, got {}",
            entry.uncomp_size,
            out.len()
        ));
    }
    Ok(())
}

pub(crate) fn _inflate_dex(
    buf: &[u8],
    entry: &DexEntry,
    stop_event: Option<&AtomicBool>,
) -> Result<Option<Vec<u8>>, String> {
    let comp_view = _compressed_data(buf, entry)?;
    let data = match entry.comp_method {
        0 => comp_view.to_vec(),
        8 => match stop_event {
            // A single libdeflate call is faster when cancellation is unnecessary.
            None => {
                let mut data = Vec::new();
                _inflate_dex_into_with(buf, entry, &mut data, &mut Decompressor::new())?;
                data
            }
            Some(stop_event) => match _inflate_deflate_chunks(comp_view, stop_event) {
                Some(data) => data,
                None => return Ok(None),
            },
        },
        method => return Err(format!("unsupported compression method: {method}")),
    };

    _validate_inflated_size(entry, data).map(Some)
}

pub(crate) fn _extract_zip_entry(buf: &[u8], target_name: &str) -> Result<Vec<u8>, String> {
    let eocd_off = _find_eocd(buf).ok_or_else(|| "EOCD not found".to_owned())?;
    let cd_size = _STRUCT_I::unpack_from(buf, eocd_off + 12) as usize;
    let cd_off = _STRUCT_I::unpack_from(buf, eocd_off + 16) as usize;
    let cd_end = cd_off
        .checked_add(cd_size)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| "bad central directory range".to_owned())?;
    let target_bytes = target_name.as_bytes();
    let mut ptr = cd_off;

    while ptr + 46 <= cd_end {
        if buf[ptr..ptr + 4] != *_CD_SIG {
            return Err("bad central directory signature".to_owned());
        }
        let name_len = _STRUCT_H::unpack_from(buf, ptr + 28) as usize;
        let extra_len = _STRUCT_H::unpack_from(buf, ptr + 30) as usize;
        let comment_len = _STRUCT_H::unpack_from(buf, ptr + 32) as usize;
        let name_start = ptr + 46;
        let name_end = name_start
            .checked_add(name_len)
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| "bad central directory entry range".to_owned())?;

        if &buf[name_start..name_end] == target_bytes {
            let entry = DexEntry {
                name: target_name.to_owned(),
                uncomp_size: _STRUCT_I::unpack_from(buf, ptr + 24),
                comp_size: _STRUCT_I::unpack_from(buf, ptr + 20),
                local_header_off: _STRUCT_I::unpack_from(buf, ptr + 42),
                comp_method: _STRUCT_H::unpack_from(buf, ptr + 10),
            };
            return _inflate_dex(buf, &entry, None)?.ok_or_else(|| "inflate stopped".to_owned());
        }

        ptr = name_end
            .checked_add(extra_len)
            .and_then(|off| off.checked_add(comment_len))
            .ok_or_else(|| "bad central directory entry range".to_owned())?;
    }

    Err(format!("{target_name} not found in APK"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdeflater::{CompressionLvl, Compressor};

    #[test]
    fn parse_cd_dex_entries_handles_classes_before_offset_46() {
        let mut buf = b"classes.dex".to_vec();
        buf.extend_from_slice(&[0u8; 40]);
        let mut eocd = vec![0u8; 22];
        eocd[..4].copy_from_slice(_EOCD_SIG);
        eocd[12..16].copy_from_slice(&(buf.len() as u32).to_le_bytes()); // cd_size
        eocd[16..20].copy_from_slice(&0u32.to_le_bytes()); // cd_off = 0
        buf.extend_from_slice(&eocd);

        let entries = _parse_cd_dex_entries(&buf);
        assert!(entries.is_empty());
    }

    #[test]
    fn find_eocd_ignores_fake_signature_inside_comment() {
        let mut buf = vec![0u8; 22];
        buf[..4].copy_from_slice(_EOCD_SIG);
        let comment = b"fakePK\x05\x06tail";
        buf[20..22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        buf.extend_from_slice(comment);

        assert_eq!(_find_eocd(&buf), Some(0));
    }

    #[test]
    fn inflate_handles_zero_uncomp_size_and_clears_buffer_on_error() {
        let payload = b"dex\n035\0hello world";
        let mut compressor = Compressor::new(CompressionLvl::new(6).unwrap());
        let mut compressed = vec![0u8; compressor.deflate_compress_bound(payload.len())];
        let comp_len = compressor.deflate_compress(payload, &mut compressed).unwrap();
        compressed.truncate(comp_len);

        let mut zip = Vec::new();
        zip.extend_from_slice(_LH_SIG);
        zip.extend_from_slice(&[0u8; 26]); // local header fixed fields (name_len=0, extra_len=0)
        zip.extend_from_slice(&compressed);

        let entry = DexEntry {
            name: "classes.dex".to_owned(),
            uncomp_size: 0,
            comp_size: compressed.len() as u32,
            local_header_off: 0,
            comp_method: 8,
        };
        let mut out = Vec::new();
        let mut decompressor = Decompressor::new();
        _inflate_dex_into_with(&zip, &entry, &mut out, &mut decompressor).unwrap();
        assert_eq!(out, payload);

        // Corrupt deflate data with non-zero uncomp_size must leave `out` empty.
        let mut bad_zip = Vec::new();
        bad_zip.extend_from_slice(_LH_SIG);
        bad_zip.extend_from_slice(&[0u8; 26]);
        bad_zip.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        let bad_entry = DexEntry {
            name: "bad.dex".to_owned(),
            uncomp_size: 128,
            comp_size: 4,
            local_header_off: 0,
            comp_method: 8,
        };
        assert!(_inflate_dex_into_with(&bad_zip, &bad_entry, &mut out, &mut decompressor).is_err());
        assert!(out.is_empty());
    }
}
