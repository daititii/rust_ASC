//! Typed Android Binary XML (AXML) decoder for `getxml`.
//!
//! Decodes each attribute strictly according to `Res_value.dataType` so that
//! `TYPE_DIMENSION`, `TYPE_REFERENCE`, and signed `TYPE_INT_DEC` enums (such as
//! `layout_height="-2"` -> `wrap_content`) are never misformatted as unsigned
//! decimal integers.

use std::collections::HashMap;

use apk_info_axml::structs::system_types;
use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};

use crate::asc_client::arsc::{ResourceTable, parse_string_pool};

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_STRING: u8 = 0x03;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;
const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_FIRST_COLOR_INT: u8 = 0x1c;
const TYPE_LAST_COLOR_INT: u8 = 0x1f;

const NO_INDEX: u32 = u32::MAX;
const RADIX_MULTS: [f64; 4] = [
    1.0 / 256.0,
    1.0 / 32768.0,
    1.0 / 8_388_608.0,
    1.0 / 2_147_483_648.0,
];
const DIMENSION_UNITS: [&str; 6] = ["px", "dip", "sp", "pt", "in", "mm"];
const FRACTION_UNITS: [&str; 2] = ["%", "%p"];

fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn complex_to_float(data: u32) -> f64 {
    let mantissa = (data & 0xffff_ff00) as i32 as f64;
    let radix = ((data >> 4) & 0x03) as usize;
    mantissa * RADIX_MULTS[radix]
}

fn format_clean_float(val: f64) -> String {
    if !val.is_finite() {
        return val.to_string();
    }
    let rounded = (val * 10000.0).round() / 10000.0;
    if (rounded - rounded.round()).abs() < 1e-6 {
        let int_val = rounded.round() as i64;
        int_val.to_string()
    } else {
        let s = format!("{rounded:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

fn format_flags(data: u32, table: &[(u32, &str)]) -> String {
    if data == 0 {
        return "none".to_owned();
    }
    let mut rem = data;
    let mut parts = Vec::new();
    for &(mask, name) in table {
        if mask != 0 && (rem & mask) == mask {
            parts.push(name);
            rem &= !mask;
        }
    }
    if parts.is_empty() || rem != 0 {
        format!("0x{data:08x}")
    } else {
        parts.join("|")
    }
}

fn format_android_enum(name: &str, data: u32, is_hex: bool) -> Option<String> {
    match name {
        "layout_width" | "layout_height" => match data as i32 {
            -1 => Some("match_parent".to_owned()),
            -2 => Some("wrap_content".to_owned()),
            _ => None,
        },
        "visibility" => match data {
            0 => Some("visible".to_owned()),
            1 => Some("invisible".to_owned()),
            2 => Some("gone".to_owned()),
            _ => None,
        },
        "orientation" => match data {
            0 => Some("horizontal".to_owned()),
            1 => Some("vertical".to_owned()),
            _ => None,
        },
        "scrollbars" => {
            if data == 0 {
                Some("none".to_owned())
            } else {
                Some(format_flags(
                    data,
                    &[(0x0000_0200, "vertical"), (0x0000_0100, "horizontal")],
                ))
            }
        }
        "overScrollMode" => match data {
            0 => Some("always".to_owned()),
            1 => Some("ifContentScrolls".to_owned()),
            2 => Some("never".to_owned()),
            _ => None,
        },
        "ellipsize" => match data {
            0 => Some("none".to_owned()),
            1 => Some("start".to_owned()),
            2 => Some("middle".to_owned()),
            3 => Some("end".to_owned()),
            4 => Some("marquee".to_owned()),
            _ => None,
        },
        "scaleType" => match data {
            0 => Some("matrix".to_owned()),
            1 => Some("fitXY".to_owned()),
            2 => Some("fitStart".to_owned()),
            3 => Some("fitCenter".to_owned()),
            4 => Some("fitEnd".to_owned()),
            5 => Some("center".to_owned()),
            6 => Some("centerCrop".to_owned()),
            7 => Some("centerInside".to_owned()),
            _ => None,
        },
        "textAlignment" => match data {
            0 => Some("inherit".to_owned()),
            1 => Some("gravity".to_owned()),
            2 => Some("textStart".to_owned()),
            3 => Some("textEnd".to_owned()),
            4 => Some("center".to_owned()),
            5 => Some("viewStart".to_owned()),
            6 => Some("viewEnd".to_owned()),
            _ => None,
        },
        "importantForAccessibility" => match data {
            0 => Some("auto".to_owned()),
            1 => Some("yes".to_owned()),
            2 => Some("no".to_owned()),
            4 => Some("noHideDescendants".to_owned()),
            _ => None,
        },
        "layerType" => match data {
            0 => Some("none".to_owned()),
            1 => Some("software".to_owned()),
            2 => Some("hardware".to_owned()),
            _ => None,
        },
        "gravity" | "layout_gravity" if is_hex || data != 0 => Some(format_flags(
            data,
            &[
                (0x0080_0005, "end"),
                (0x0080_0003, "start"),
                (0x0000_0077, "fill"),
                (0x0000_0070, "fill_vertical"),
                (0x0000_0007, "fill_horizontal"),
                (0x0000_0011, "center"),
                (0x0000_0010, "center_vertical"),
                (0x0000_0001, "center_horizontal"),
                (0x0000_0030, "top"),
                (0x0000_0050, "bottom"),
                (0x0000_0003, "left"),
                (0x0000_0005, "right"),
                (0x0000_0080, "clip_vertical"),
                (0x0000_0008, "clip_horizontal"),
            ],
        )),
        "textStyle" => {
            if data == 0 {
                Some("normal".to_owned())
            } else {
                Some(format_flags(data, &[(0x01, "bold"), (0x02, "italic")]))
            }
        }
        "requiresFadingEdge" | "fadingEdge" => Some(format_flags(
            data,
            &[(0x0000_2000, "vertical"), (0x0000_1000, "horizontal")],
        )),
        "focusable" if data == 16 => Some("auto".to_owned()),
        _ => None,
    }
}

fn strip_android_attr_prefix(sys: &str) -> &str {
    sys.strip_prefix("android:attr/")
        .or_else(|| sys.strip_prefix("attr/"))
        .or_else(|| sys.strip_prefix("android:"))
        .unwrap_or(sys)
}

fn format_manifest_enum(name: &str, data: u32) -> Option<String> {
    let val = apk_info_axml::structs::attrs_manifest::get_attr_value(name, &data)?;
    // `attrs_manifest::get_attr_value` falls back to unsigned `data.to_string()`
    // when an enum value is unmatched; ignore that so we preserve signed i32 or hex.
    if val.as_ref() == data.to_string() {
        None
    } else {
        Some(val.into_owned())
    }
}

fn format_value(
    attr_name: &str,
    raw_value: u32,
    data_type: u8,
    data: u32,
    strings: &[String],
    arsc: Option<&ResourceTable>,
) -> String {
    match data_type {
        TYPE_NULL => {
            if data == 0 {
                "@null".to_owned()
            } else {
                String::new()
            }
        }
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => {
            if data == 0 {
                "@null".to_owned()
            } else if let Some(table) = arsc
                && let Some(name) = table.get(data)
            {
                name.to_owned()
            } else if let Some(sys) = system_types::get_type_name(&data) {
                if sys.starts_with('@') {
                    sys.to_owned()
                } else if sys.starts_with("android:") {
                    format!("@{sys}")
                } else {
                    format!("@android:{sys}")
                }
            } else {
                format!("@0x{data:08x}")
            }
        }
        TYPE_ATTRIBUTE | TYPE_DYNAMIC_ATTRIBUTE => {
            if let Some(table) = arsc
                && let Some(name) = table.get(data)
            {
                format!("?{}", name.strip_prefix('@').unwrap_or(name))
            } else if let Some(sys) = system_types::get_type_name(&data) {
                format!("?android:{}", strip_android_attr_prefix(sys))
            } else {
                format!("?0x{data:08x}")
            }
        }
        TYPE_STRING => {
            if let Some(s) = strings.get(data as usize) {
                s.clone()
            } else if let Some(s) = strings.get(raw_value as usize) {
                s.clone()
            } else {
                String::new()
            }
        }
        TYPE_FLOAT => format_clean_float(f32::from_bits(data) as f64),
        TYPE_DIMENSION => {
            let unit_idx = (data & 0x0f) as usize;
            let unit = DIMENSION_UNITS.get(unit_idx).copied().unwrap_or("");
            format!("{}{unit}", format_clean_float(complex_to_float(data)))
        }
        TYPE_FRACTION => {
            let unit_idx = (data & 0x0f) as usize;
            let unit = FRACTION_UNITS.get(unit_idx).copied().unwrap_or("");
            format!(
                "{}{unit}",
                format_clean_float(complex_to_float(data) * 100.0)
            )
        }
        TYPE_INT_DEC => format_android_enum(attr_name, data, false)
            .or_else(|| format_manifest_enum(attr_name, data))
            .unwrap_or_else(|| (data as i32).to_string()),
        TYPE_INT_HEX => format_android_enum(attr_name, data, true)
            .or_else(|| format_manifest_enum(attr_name, data))
            .unwrap_or_else(|| format!("0x{data:08x}")),
        TYPE_INT_BOOLEAN => {
            if data != 0 {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        t if (TYPE_FIRST_COLOR_INT..=TYPE_LAST_COLOR_INT).contains(&t) => {
            format!("#{data:08x}")
        }
        _ => {
            if raw_value != NO_INDEX
                && let Some(s) = strings.get(raw_value as usize)
            {
                s.clone()
            } else {
                format!("0x{data:08x}")
            }
        }
    }
}

fn qualify_name(
    ns_idx: u32,
    name_idx: u32,
    is_attr: bool,
    strings: &[String],
    res_map: &[u32],
    ns_prefixes: &HashMap<String, String>,
) -> Option<String> {
    let res_id = if is_attr {
        res_map.get(name_idx as usize).copied()
    } else {
        None
    };
    let local = strings
        .get(name_idx as usize)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned())
        .or_else(|| {
            res_id.map(|id| {
                if let Some(sys) = system_types::get_type_name(&id) {
                    strip_android_attr_prefix(sys).to_owned()
                } else {
                    format!("attr_0x{id:08x}")
                }
            })
        })?;
    if !is_attr || ns_idx == NO_INDEX {
        if is_attr && res_id.is_some_and(|id| (id >> 24) == 0x01) {
            return Some(format!("android:{local}"));
        }
        return Some(local);
    }
    if let Some(uri) = strings.get(ns_idx as usize) {
        if let Some(prefix) = ns_prefixes.get(uri)
            && !prefix.is_empty()
        {
            return Some(format!("{prefix}:{local}"));
        }
        if uri == ANDROID_NS || (uri.is_empty() && res_id.is_some_and(|id| (id >> 24) == 0x01)) {
            return Some(format!("android:{local}"));
        }
    } else if res_id.is_some_and(|id| (id >> 24) == 0x01) {
        return Some(format!("android:{local}"));
    }
    Some(local)
}

/// Decode an Android binary XML buffer using exact `Res_value.dataType` typing
/// and optional `ResourceTable` resolution.
pub fn decode_axml(
    buf: &[u8],
    entry_name: &str,
    pretty: bool,
    arsc: Option<&ResourceTable>,
) -> Result<String, String> {
    if buf.len() < 8 || u16_at(buf, 0) != Some(RES_XML_TYPE) {
        return Err(format!("{entry_name} is not a valid binary XML"));
    }
    let header_size = u16_at(buf, 2).unwrap_or(0) as usize;
    let total_size = u32_at(buf, 4).unwrap_or(0) as usize;
    let limit = total_size.min(buf.len());
    if header_size < 8 || header_size > limit {
        return Err(format!("{entry_name} has invalid AXML header"));
    }

    let mut strings: Vec<String> = Vec::new();
    let mut res_map: Vec<u32> = Vec::new();
    let mut ns_prefixes: HashMap<String, String> = HashMap::new();
    let mut pending_ns: Vec<(String, String)> = Vec::new();

    let mut writer = if pretty {
        Writer::new_with_indent(Vec::new(), b' ', 2)
    } else {
        Writer::new(Vec::new())
    };
    writer
        .write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), None)))
        .map_err(|e| format!("cannot format {entry_name}: {e}"))?;

    let mut emitted_root = false;
    let mut off = header_size;
    while off.checked_add(8).is_some_and(|end| end <= limit) {
        let chunk_type = u16_at(buf, off).unwrap_or(0);
        let chunk_hdr = u16_at(buf, off + 2).unwrap_or(0) as usize;
        let chunk_size = u32_at(buf, off + 4).unwrap_or(0) as usize;
        if chunk_size < 8 || chunk_hdr < 8 {
            break;
        }
        let Some(chunk_end) = off.checked_add(chunk_size).filter(|&end| end <= limit) else {
            break;
        };
        let chunk = &buf[off..chunk_end];

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                if let Some(pool) = parse_string_pool(chunk) {
                    strings = pool;
                }
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                if chunk_hdr <= chunk.len() {
                    let body = &chunk[chunk_hdr..];
                    res_map = body
                        .chunks_exact(4)
                        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                        .collect();
                }
            }
            RES_XML_START_NAMESPACE_TYPE => {
                if let (Some(prefix_idx), Some(uri_idx)) = (u32_at(chunk, 16), u32_at(chunk, 20))
                    && let (Some(prefix), Some(uri)) = (
                        strings.get(prefix_idx as usize),
                        strings.get(uri_idx as usize),
                    )
                    && !uri.is_empty()
                {
                    if !prefix.is_empty() {
                        ns_prefixes.insert(uri.clone(), prefix.clone());
                    }
                    pending_ns.push((prefix.clone(), uri.clone()));
                }
            }
            RES_XML_END_NAMESPACE_TYPE => {
                if let Some(uri_idx) = u32_at(chunk, 20)
                    && let Some(uri) = strings.get(uri_idx as usize)
                {
                    ns_prefixes.remove(uri);
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                let (Some(ns_idx), Some(name_idx), Some(attr_start), Some(attr_size), Some(attr_count)) = (
                    u32_at(chunk, 16),
                    u32_at(chunk, 20),
                    u16_at(chunk, 24).map(|v| v as usize),
                    u16_at(chunk, 26).map(|v| v as usize),
                    u16_at(chunk, 28).map(|v| v as usize),
                ) else {
                    break;
                };
                let Some(tag_name) =
                    qualify_name(ns_idx, name_idx, false, &strings, &res_map, &ns_prefixes)
                else {
                    off = chunk_end;
                    continue;
                };
                let mut elem = BytesStart::new(tag_name);
                let mut has_android_ns = false;
                for (prefix, uri) in pending_ns.drain(..) {
                    if uri == ANDROID_NS {
                        has_android_ns = true;
                    }
                    if prefix.is_empty() {
                        elem.push_attribute(("xmlns", uri.as_str()));
                    } else {
                        elem.push_attribute((format!("xmlns:{prefix}").as_str(), uri.as_str()));
                    }
                }
                if !emitted_root && !has_android_ns {
                    elem.push_attribute(("xmlns:android", ANDROID_NS));
                }
                emitted_root = true;
                let attrs_base = 16usize.saturating_add(attr_start);
                if attr_size >= 20 {
                    for i in 0..attr_count {
                        let Some(aoff) = i.checked_mul(attr_size).and_then(|d| attrs_base.checked_add(d))
                        else {
                            break;
                        };
                        if aoff.checked_add(20).is_none_or(|e| e > chunk.len()) {
                            break;
                        }
                        let a_ns = u32_at(chunk, aoff).unwrap_or(NO_INDEX);
                        let a_name = u32_at(chunk, aoff + 4).unwrap_or(NO_INDEX);
                        let a_raw = u32_at(chunk, aoff + 8).unwrap_or(NO_INDEX);
                        let data_type = chunk[aoff + 15];
                        let data = u32_at(chunk, aoff + 16).unwrap_or(0);
                        let Some(qname) =
                            qualify_name(a_ns, a_name, true, &strings, &res_map, &ns_prefixes)
                        else {
                            continue;
                        };
                        let simple_name = qname.rsplit_once(':').map(|(_, n)| n).unwrap_or(&qname);
                        let value = format_value(simple_name, a_raw, data_type, data, &strings, arsc);
                        elem.push_attribute((qname.as_str(), value.as_str()));
                    }
                }
                writer
                    .write_event(Event::Start(elem))
                    .map_err(|e| format!("cannot format {entry_name}: {e}"))?;
            }
            RES_XML_END_ELEMENT_TYPE => {
                if let (Some(ns_idx), Some(name_idx)) = (u32_at(chunk, 16), u32_at(chunk, 20))
                    && let Some(tag_name) =
                        qualify_name(ns_idx, name_idx, false, &strings, &res_map, &ns_prefixes)
                {
                    writer
                        .write_event(Event::End(BytesEnd::new(tag_name)))
                        .map_err(|e| format!("cannot format {entry_name}: {e}"))?;
                }
            }
            RES_XML_CDATA_TYPE => {
                if let Some(data_idx) = u32_at(chunk, 16)
                    && let Some(text) = strings.get(data_idx as usize)
                {
                    writer
                        .write_event(Event::Text(BytesText::new(text)))
                        .map_err(|e| format!("cannot format {entry_name}: {e}"))?;
                }
            }
            _ => {}
        }
        off = chunk_end;
    }

    String::from_utf8(writer.into_inner())
        .map_err(|e| format!("cannot format {entry_name} as UTF-8: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_signed_enums_dimensions_scrollbars_and_clean_floats() {
        assert_eq!(
            format_value("layout_height", NO_INDEX, TYPE_INT_DEC, (-2i32) as u32, &[], None),
            "wrap_content"
        );
        assert_eq!(
            format_value("layout_width", NO_INDEX, TYPE_INT_DEC, (-1i32) as u32, &[], None),
            "match_parent"
        );
        assert_eq!(
            format_value("layout_height", NO_INDEX, TYPE_DIMENSION, 0x9001, &[], None),
            "144dip"
        );
        assert_eq!(
            format_value("layout_height", NO_INDEX, TYPE_DIMENSION, 0x2301, &[], None),
            "35dip"
        );
        assert_eq!(
            format_value("layout_height", NO_INDEX, TYPE_DIMENSION, 14081, &[], None),
            "55dip"
        );
        assert_eq!(
            format_value("layout_height", NO_INDEX, TYPE_DIMENSION, 9217, &[], None),
            "36dip"
        );
        assert_eq!(
            format_value("scrollbars", NO_INDEX, TYPE_INT_HEX, 0, &[], None),
            "none"
        );
        assert_eq!(
            format_value("scrollbars", NO_INDEX, TYPE_INT_DEC, 0, &[], None),
            "none"
        );
        assert_eq!(
            format_value("layout_height", NO_INDEX, TYPE_REFERENCE, 0x7f07_016e, &[], None),
            "@0x7f07016e"
        );
        assert_eq!(
            format_value("visibility", NO_INDEX, TYPE_INT_DEC, 0, &[], None),
            "visible"
        );
        assert_eq!(
            format_value("visibility", NO_INDEX, TYPE_INT_DEC, 1, &[], None),
            "invisible"
        );
        assert_eq!(
            format_value("visibility", NO_INDEX, TYPE_INT_DEC, 2, &[], None),
            "gone"
        );
        assert_eq!(
            format_value("textStyle", NO_INDEX, TYPE_INT_HEX, 0, &[], None),
            "normal"
        );
        assert_eq!(
            format_value("textStyle", NO_INDEX, TYPE_INT_HEX, 3, &[], None),
            "bold|italic"
        );
        assert_eq!(
            format_value("layout_gravity", NO_INDEX, TYPE_INT_HEX, 0x0080_0015, &[], None),
            "end|center_vertical"
        );
    }

    #[test]
    fn strips_system_type_prefixes_without_duplication() {
        let strings = vec![String::new()];
        let res_map = vec![0x0101_00f4u32]; // android:attr/layout_width
        let ns_prefixes = HashMap::new();
        let qname = qualify_name(NO_INDEX, 0, true, &strings, &res_map, &ns_prefixes);
        assert_eq!(qname.as_deref(), Some("android:layout_width"));

        // android:color/darker_gray = 0x01060000
        let ref_val = format_value("textColor", NO_INDEX, TYPE_REFERENCE, 0x0106_0000, &[], None);
        assert_eq!(ref_val, "@android:color/darker_gray");

        // android:attr/maxWidth = 16843039 = 0x0101011f
        let attr_val = format_value("maxWidth", NO_INDEX, TYPE_ATTRIBUTE, 16843039, &[], None);
        assert_eq!(attr_val, "?android:maxWidth");
    }
}
