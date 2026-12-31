//! Minimal, bounds-checked parser for Android `resources.arsc` resource names.

use std::collections::HashMap;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

const UTF8_FLAG: u32 = 1 << 8;
const TYPE_FLAG_SPARSE: u8 = 0x01;
const TYPE_FLAG_OFFSET16: u8 = 0x02;
const ENTRY_FLAG_COMPACT: u16 = 0x0008;

fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn decode_utf8_len(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let b0 = *buf.get(*pos)?;
    *pos += 1;
    if b0 & 0x80 != 0 {
        let b1 = *buf.get(*pos)?;
        *pos += 1;
        Some((((b0 & 0x7f) as usize) << 8) | (b1 as usize))
    } else {
        Some(b0 as usize)
    }
}

fn decode_utf16_len(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let w0 = u16_at(buf, *pos)?;
    *pos += 2;
    if w0 & 0x8000 != 0 {
        let w1 = u16_at(buf, *pos)?;
        *pos += 2;
        Some((((w0 & 0x7fff) as usize) << 16) | (w1 as usize))
    } else {
        Some(w0 as usize)
    }
}

pub(crate) fn parse_string_pool(chunk: &[u8]) -> Option<Vec<String>> {
    if chunk.len() < 28 || u16_at(chunk, 0)? != RES_STRING_POOL_TYPE {
        return None;
    }
    let header_size = u16_at(chunk, 2)? as usize;
    let chunk_size = u32_at(chunk, 4)? as usize;
    if header_size < 28 || chunk_size < header_size || chunk_size > chunk.len() {
        return None;
    }
    let chunk = &chunk[..chunk_size];
    let string_count = u32_at(chunk, 8)? as usize;
    let flags = u32_at(chunk, 16)?;
    let strings_start = u32_at(chunk, 20)? as usize;
    let is_utf8 = flags & UTF8_FLAG != 0;

    let offsets_end = string_count.checked_mul(4)?.checked_add(header_size)?;
    if offsets_end > chunk.len() || strings_start > chunk.len() {
        return None;
    }

    let mut out = Vec::with_capacity(string_count);
    for i in 0..string_count {
        let rel = u32_at(chunk, header_size + i * 4)? as usize;
        let mut pos = strings_start.checked_add(rel)?;
        let value = if is_utf8 {
            let _utf16_len = decode_utf8_len(chunk, &mut pos)?;
            let byte_len = decode_utf8_len(chunk, &mut pos)?;
            let bytes = chunk.get(pos..pos.checked_add(byte_len)?)?;
            String::from_utf8_lossy(bytes).into_owned()
        } else {
            let utf16_len = decode_utf16_len(chunk, &mut pos)?;
            let byte_len = utf16_len.checked_mul(2)?;
            let bytes = chunk.get(pos..pos.checked_add(byte_len)?)?;
            let units = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]));
            char::decode_utf16(units)
                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        };
        out.push(value);
    }
    Some(out)
}

#[derive(Default)]
pub struct ResourceTable {
    names: HashMap<u32, String>,
}

impl ResourceTable {
    pub fn parse(arsc: &[u8]) -> Self {
        let mut names = HashMap::new();
        let Some(root_type) = u16_at(arsc, 0) else {
            return Self { names };
        };
        if root_type != RES_TABLE_TYPE {
            return Self { names };
        }
        let Some(root_hdr) = u16_at(arsc, 2).map(|v| v as usize) else {
            return Self { names };
        };
        let Some(root_size) = u32_at(arsc, 4).map(|v| (v as usize).min(arsc.len())) else {
            return Self { names };
        };
        let mut off = root_hdr;
        while let Some(end) = off.checked_add(8).filter(|&e| e <= root_size) {
            let chunk_type = u16_at(arsc, off).unwrap_or(0);
            let chunk_size = u32_at(arsc, off + 4).unwrap_or(0) as usize;
            if chunk_size < 8 {
                break;
            }
            let Some(chunk_end) = off.checked_add(chunk_size).filter(|&e| e <= root_size) else {
                break;
            };
            if chunk_type == RES_TABLE_PACKAGE_TYPE {
                parse_package(&arsc[off..chunk_end], &mut names);
            }
            off = chunk_end;
            let _ = end;
        }
        Self { names }
    }

    pub fn get(&self, id: u32) -> Option<&str> {
        self.names.get(&id).map(String::as_str)
    }

    pub fn resolve_in_xml(&self, xml: &str) -> String {
        if self.names.is_empty() {
            return xml.to_owned();
        }
        let bytes = xml.as_bytes();
        let mut out = String::with_capacity(xml.len());
        let mut i = 0;
        while i < bytes.len() {
            // Match "@[0x]HHHHHHHH", "?[0x]HHHHHHHH" (apk-info-axml emits
            // "@7f0a59e0" and "?7f040123" without "0x"), or bare "0xHHHHHHHH".
            let prefix = match bytes[i] {
                b'@' => Some('@'),
                b'?' => Some('?'),
                _ => None,
            };
            let after_prefix = if prefix.is_some() { i + 1 } else { i };
            let has_0x = after_prefix + 2 <= bytes.len()
                && bytes[after_prefix] == b'0'
                && (bytes[after_prefix + 1] == b'x' || bytes[after_prefix + 1] == b'X');
            let hex_start = if has_0x {
                after_prefix + 2
            } else {
                after_prefix
            };
            let valid_form = prefix.is_some() || has_0x;
            if valid_form
                && hex_start + 8 <= bytes.len()
                && bytes[hex_start..hex_start + 8]
                    .iter()
                    .all(|b| b.is_ascii_hexdigit())
            {
                let after = hex_start + 8;
                let boundary_ok =
                    after == bytes.len() || !bytes[after].is_ascii_alphanumeric();
                let before_ok = prefix.is_some()
                    || i == 0
                    || !bytes[i - 1].is_ascii_alphanumeric();
                if boundary_ok && before_ok {
                    let hex_str = &xml[hex_start..after];
                    if let Ok(id) = u32::from_str_radix(hex_str, 16)
                        && let Some(name) = self.get(id)
                    {
                        if prefix == Some('?') {
                            out.push('?');
                            out.push_str(name.strip_prefix('@').unwrap_or(name));
                        } else {
                            out.push_str(name);
                        }
                        i = after;
                        continue;
                    }
                }
            }
            let ch = xml[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }
}

fn parse_package(pkg: &[u8], out: &mut HashMap<u32, String>) {
    if pkg.len() < 284 {
        return;
    }
    let Some(hdr_size) = u16_at(pkg, 2).map(|v| v as usize) else {
        return;
    };
    let Some(pkg_id) = u32_at(pkg, 8) else {
        return;
    };
    let Some(type_strings_off) = u32_at(pkg, 268).map(|v| v as usize) else {
        return;
    };
    let Some(key_strings_off) = u32_at(pkg, 276).map(|v| v as usize) else {
        return;
    };
    let type_id_offset = if hdr_size >= 288 {
        u32_at(pkg, 284).unwrap_or(0)
    } else {
        0
    };
    let slice_chunk = |off: usize| -> Option<&[u8]> {
        let size = u32_at(pkg, off.checked_add(4)?)? as usize;
        if size < 28 {
            return None;
        }
        pkg.get(off..off.checked_add(size)?)
    };
    let Some(type_strings) = slice_chunk(type_strings_off).and_then(parse_string_pool) else {
        return;
    };
    let Some(key_strings) = slice_chunk(key_strings_off).and_then(parse_string_pool) else {
        return;
    };

    let mut off = hdr_size;
    while off.checked_add(8).is_some_and(|e| e <= pkg.len()) {
        let chunk_type = u16_at(pkg, off).unwrap_or(0);
        let chunk_size = u32_at(pkg, off + 4).unwrap_or(0) as usize;
        if chunk_size < 8 {
            break;
        }
        let Some(chunk_end) = off.checked_add(chunk_size).filter(|&e| e <= pkg.len()) else {
            break;
        };
        if chunk_type == RES_TABLE_TYPE_TYPE {
            parse_type_chunk(
                &pkg[off..chunk_end],
                pkg_id,
                type_id_offset,
                &type_strings,
                &key_strings,
                out,
            );
        }
        off = chunk_end;
    }
}

fn parse_type_chunk(
    chunk: &[u8],
    pkg_id: u32,
    type_id_offset: u32,
    type_strings: &[String],
    key_strings: &[String],
    out: &mut HashMap<u32, String>,
) {
    if chunk.len() < 20 {
        return;
    }
    let Some(hdr_size) = u16_at(chunk, 2).map(|v| v as usize) else {
        return;
    };
    let type_id = chunk[8] as u32;
    if type_id == 0 {
        return;
    }
    let Some(type_name_idx) = type_id
        .checked_sub(1)
        .and_then(|idx| idx.checked_add(type_id_offset))
    else {
        return;
    };
    let Some(type_name) = type_strings.get(type_name_idx as usize) else {
        return;
    };
    let flags = chunk[9];
    let Some(entry_count) = u32_at(chunk, 12).map(|v| v as usize) else {
        return;
    };
    let Some(entries_start) = u32_at(chunk, 16).map(|v| v as usize) else {
        return;
    };
    if entries_start > chunk.len() || hdr_size > chunk.len() {
        return;
    }

    let mut insert_entry = |entry_idx: usize, entry_off: usize| {
        if entry_idx > 0xffff {
            return;
        }
        let id = ((pkg_id & 0xff) << 24) | ((type_id & 0xff) << 16) | (entry_idx as u32);
        if out.contains_key(&id) {
            return;
        }
        let Some(w0) = u16_at(chunk, entry_off) else {
            return;
        };
        let Some(entry_flags) = u16_at(chunk, entry_off + 2) else {
            return;
        };
        let key_idx = if entry_flags & ENTRY_FLAG_COMPACT != 0 {
            w0 as usize
        } else {
            let Some(k) = u32_at(chunk, entry_off + 4) else {
                return;
            };
            k as usize
        };
        if let Some(key_name) = key_strings.get(key_idx) {
            out.insert(id, format!("@{type_name}/{key_name}"));
        }
    };

    if flags & TYPE_FLAG_SPARSE != 0 {
        for i in 0..entry_count {
            let Some(pos) = i.checked_mul(4).and_then(|d| hdr_size.checked_add(d)) else {
                break;
            };
            let Some(entry_idx) = u16_at(chunk, pos).map(|v| v as usize) else {
                break;
            };
            let Some(off16) = u16_at(chunk, pos + 2).map(|v| v as usize) else {
                break;
            };
            if let Some(entry_off) = entries_start.checked_add(off16 * 4) {
                insert_entry(entry_idx, entry_off);
            }
        }
    } else if flags & TYPE_FLAG_OFFSET16 != 0 {
        for i in 0..entry_count {
            let Some(pos) = i.checked_mul(2).and_then(|d| hdr_size.checked_add(d)) else {
                break;
            };
            let Some(off16) = u16_at(chunk, pos) else {
                break;
            };
            if off16 == u16::MAX {
                continue;
            }
            if let Some(entry_off) = entries_start.checked_add((off16 as usize) * 4) {
                insert_entry(i, entry_off);
            }
        }
    } else {
        for i in 0..entry_count {
            let Some(pos) = i.checked_mul(4).and_then(|d| hdr_size.checked_add(d)) else {
                break;
            };
            let Some(rel) = u32_at(chunk, pos) else {
                break;
            };
            if rel == u32::MAX {
                continue;
            }
            if let Some(entry_off) = entries_start.checked_add(rel as usize) {
                insert_entry(i, entry_off);
            }
        }
    }
}
