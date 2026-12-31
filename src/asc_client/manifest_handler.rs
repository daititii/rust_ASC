// Auth: MG1937
// Strict 1:1 translation from Python manifest_handler.py

use std::fs::File;

use apk_info_axml::AXML;
use memmap2::MmapOptions;
use quick_xml::events::Event;
use quick_xml::{Reader, Writer};

use crate::asc_client::apk::loader::_extract_zip_entry;
use crate::asc_client::arsc::ResourceTable;
use crate::asc_client::axml::decode_axml;

fn _quiet_loguru() {
    // No-op in Rust: there is no loguru/androguard to silence.
}

fn _format_xml(xml: &str, pretty: bool) -> Result<String, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = if pretty {
        Writer::new_with_indent(Vec::new(), b' ', 2)
    } else {
        Writer::new(Vec::new())
    };
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Text(text)) if text.iter().all(|byte| byte.is_ascii_whitespace()) => {}
            Ok(event) => writer
                .write_event(event)
                .map_err(|e| format!("cannot format AndroidManifest.xml: {}", e))?,
            Err(e) => {
                return Err(format!("cannot format AndroidManifest.xml: {}", e));
            }
        }
        buf.clear();
    }

    String::from_utf8(writer.into_inner())
        .map_err(|e| format!("cannot format AndroidManifest.xml as UTF-8: {}", e))
}

fn decode_binary_xml(data: &[u8], entry_name: &str, pretty: bool) -> Result<String, String> {
    _quiet_loguru();
    let mut input = data;
    let axml = AXML::new(&mut input, None)
        .map_err(|e| format!("{entry_name} is not a valid binary XML: {}", e))?;
    _format_xml(&axml.get_xml_string(), pretty)
}

fn mmap_apk(apk_path: &str) -> Result<memmap2::Mmap, String> {
    let fp = File::open(apk_path).map_err(|e| format!("cannot open APK: {}", e))?;
    let len = fp
        .metadata()
        .map_err(|e| format!("cannot open APK: {}", e))?
        .len();
    if len == 0 {
        return Err("EOCD not found".to_owned());
    }
    unsafe {
        MmapOptions::new()
            .map(&fp)
            .map_err(|e| format!("cannot memory-map APK: {}", e))
    }
}

/// Get text representation of AndroidManifest.xml from APK
pub fn get_manifest_xml(apk_path: &str, pretty: bool) -> Result<String, String> {
    let apk = mmap_apk(apk_path)?;
    let manifest_data = _extract_zip_entry(&apk, "AndroidManifest.xml")?;
    decode_binary_xml(&manifest_data, "AndroidManifest.xml", pretty)
}

/// Decode any binary XML entry (e.g. `res/layout/main.xml`) from an APK and
/// optionally resolve `0x7fXXXXXX` resource IDs using `resources.arsc`.
pub fn get_xml(
    apk_path: &str,
    entry_path: &str,
    pretty: bool,
    resolve_resources: bool,
) -> Result<String, String> {
    let apk = mmap_apk(apk_path)?;
    let xml_data = _extract_zip_entry(&apk, entry_path)?;
    let table = if resolve_resources {
        _extract_zip_entry(&apk, "resources.arsc")
            .ok()
            .map(|arsc_data| ResourceTable::parse(&arsc_data))
    } else {
        None
    };
    decode_axml(&xml_data, entry_path, pretty, table.as_ref())
}
