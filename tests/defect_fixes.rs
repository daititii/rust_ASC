mod dex_fixture;
mod zip_fixture;

use std::collections::{HashMap, HashSet};
use std::process::Command;

use dex_fixture::{get_u32, make_class_only_dex, make_dex, make_strings_dex, put_u32};
use rust_ASC::asc_client::apk_handler::ApkHandler;
use rust_ASC::asc_core::core::dex::dex_manager::DexManager;
use rust_ASC::asc_core::core::dvm_handlers::IndexHandler;
use rust_ASC::asc_core::core::dvm_interpreter::DvmInterpreter;
use rust_ASC::asc_core::findrefs::findrefs_manager::FindRefInput;
use rust_ASC::asc_core::findrefs::locator::insn_locator::{insn_verify, InsnLocator};
use rust_ASC::asc_core::findrefs::locator::string_locator::StringLocator;
use rust_ASC::asc_core::findrefs::locator::type_locator::TypeLocator;
use rust_ASC::asc_core::findrefs::scan::code_item_scan::CodeItemScanner;
use rust_ASC::asc_core::utils::dex_parser::{
    DebugInfo, DebugOpcode, IndexMapper, parse_annotation_item, parse_debug_info,
    parse_encoded_annotation, parse_encoded_array, parse_encoded_value, rebuild_debug_info,
};
use rust_ASC::asc_core::utils::leb128::{read_sleb128, read_uleb128_fast, write_sleb128};
use rust_ASC::asc_core::utils::tinydex::{DEX, DEXHeader};
use tempfile::tempdir;
use zip_fixture::{CompressionMethod, write_apk};

fn make_large_dex041_container() -> Vec<u8> {
    let mut first = make_class_only_dex(&["Lalpha/First;"], 0, b"041");
    // Pad logical DEX #1 past 1 MiB with incompressible bytes so prefix
    // decompression cannot reach logical DEX #2.
    let old_len = first.len();
    first.resize(old_len + 1_200_000, 0);
    let mut state = 0x9e37_79b9_u32;
    for byte in &mut first[old_len..] {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = state as u8;
    }
    let first_size = first.len() as u32;
    put_u32(&mut first, 0x20, first_size);

    let second = make_class_only_dex(&["Lbeta/Second;"], first.len(), b"041");
    let mut container = first;
    container.extend_from_slice(&second);
    let total = container.len() as u32;
    put_u32(&mut container, 0x70, total);
    put_u32(&mut container, first_size as usize + 0x70, total);
    container
}

#[test]
fn dex041_large_container_listclass_and_getclass_find_second_logical_dex() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("dex041_large.apk");
    let container = make_large_dex041_container();
    write_apk(&apk, &[("classes.dex", &container)], CompressionMethod::Deflated);

    let list = Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
        .args(["listclass", "--thread", "1"])
        .arg(&apk)
        .output()
        .unwrap();
    assert!(list.status.success(), "{}", String::from_utf8_lossy(&list.stderr));
    let listed = String::from_utf8(list.stdout).unwrap();
    assert_eq!(listed, "Lalpha/First;\nLbeta/Second;\n");

    let single = Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
        .args(["getclass", "--thread", "1"])
        .arg(&apk)
        .arg("beta.Second")
        .output()
        .unwrap();
    assert!(
        single.status.success(),
        "{}",
        String::from_utf8_lossy(&single.stderr)
    );
    assert!(String::from_utf8(single.stdout).unwrap().contains("class Second"));

    let batch = Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
        .args(["getclass", "--thread", "1"])
        .arg(&apk)
        .args(["alpha.First", "beta.Second"])
        .output()
        .unwrap();
    assert!(
        batch.status.success(),
        "{}",
        String::from_utf8_lossy(&batch.stderr)
    );
    let batch_out = String::from_utf8(batch.stdout).unwrap();
    assert!(batch_out.contains("class First"));
    assert!(batch_out.contains("class Second"));
}

#[test]
fn string_locator_ignores_uleb128_prefix_and_matches_non_bmp_emoji() {
    let len_97 = "b".repeat(97); // UTF-16 length 97 = 0x61 = 'a'
    let emoji = "hi😀there";
    let mut buf = make_strings_dex(&[]);
    let values: &[&str] = &[len_97.as_str(), emoji, "plain_a"];
    // Build a minimal strings DEX containing CESU-8 MUTF-8 bytes for emoji.
    buf.clear();
    buf.resize(0x70, 0);
    let string_ids = buf.len();
    buf.resize(buf.len() + values.len() * 4, 0);
    let data_off = buf.len();
    for (idx, val) in values.iter().enumerate() {
        let off = buf.len() as u32;
        put_u32(&mut buf, string_ids + idx * 4, off);
        let units = val.encode_utf16().count();
        buf.push(units as u8);
        buf.extend_from_slice(&cesu8::to_java_cesu8(val));
        buf.push(0);
    }
    let file_size = buf.len();
    buf[..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut buf, 0x20, file_size as u32);
    put_u32(&mut buf, 0x24, 0x70);
    put_u32(&mut buf, 0x38, values.len() as u32);
    put_u32(&mut buf, 0x3c, string_ids as u32);
    put_u32(&mut buf, 0x68, (file_size - data_off) as u32);
    put_u32(&mut buf, 0x6c, data_off as u32);

    let dex = DEX::parse(&buf, "prefix.dex");
    let mut locator = StringLocator::new(&dex);
    locator._build_map();

    assert_eq!(locator.locate("a"), HashSet::from([2]));
    assert_eq!(locator.locate("😀"), HashSet::from([1]));
    assert!(locator.locate("").is_empty());
}

#[test]
fn read_sleb128_sign_extends_5_byte_negatives() {
    for value in [-200_000_000_i64, -268_435_456, -2_147_483_648] {
        let encoded = write_sleb128(value);
        assert_eq!(encoded.len(), 5, "expected 5-byte sleb128 for {value}");
        let (decoded, len) = read_sleb128(&encoded, 0);
        assert_eq!(len, 5);
        assert_eq!(decoded, value, "failed for {value}");
    }
}

#[test]
fn code_item_scanner_handles_code_item_near_eof_and_zero_insns() {
    let mut data = make_dex();
    let class_off = get_u32(&data, 0x64) as usize;
    let class_data = get_u32(&data, class_off + 24) as usize;
    // Walk to first method code_off to find where code_items end.
    let mut p = class_data;
    for _ in 0..4 {
        let (_, c) = read_uleb128_fast(&data, p);
        p += c;
    }
    let (_, c) = read_uleb128_fast(&data, p);
    p += c;
    let (_, c) = read_uleb128_fast(&data, p);
    p += c;
    let (code_off, _) = read_uleb128_fast(&data, p);
    let insns_size = get_u32(&data, code_off as usize + 12) as usize;
    let code_end = code_off as usize + 16 + insns_size * 2;
    // Truncate right after the code item so (max_bucket + 1) << 4 > buf.len().
    data.truncate(code_end);
    put_u32(&mut data, 0x34, 0); // drop map_off
    put_u32(&mut data, 0x20, code_end as u32);

    // Test CodeItemScanner clamping when code_item_end exceeds buf.len().
    let dex = DEX::parse(&data, "eof.dex");
    let mut locator = InsnLocator::new(&dex);
    locator.code_item_start = 0;
    locator.code_item_end = (data.len() + 12) as u32;
    let scanner = CodeItemScanner::new(&locator);
    assert_eq!(scanner.off_end as usize, data.len());

    // Also test truncated class_data_off does not panic during parse.
    let mut trunc_locator = InsnLocator::new(&dex);
    trunc_locator.parse();

    // Verify insn_size == 0 at a 16-byte-aligned insn_off does not panic.
    let mut zero = make_dex();
    put_u32(&mut zero, code_off as usize + 12, 0);
    let dex_zero = DEX::parse(&zero, "zero.dex");
    let mut locator_zero = InsnLocator::new(&dex_zero);
    locator_zero.parse();
}

#[test]
fn insn_verify_rejects_payload_headers_with_zero_low_byte() {
    assert!(!insn_verify(&[0x00, 0x01, 0x00, 0x00], 0, 4));
    assert!(!insn_verify(&[0x00, 0x02, 0x00, 0x00], 0, 4));
    assert!(!insn_verify(&[0x00, 0x03, 0x00, 0x00], 0, 4));
    assert!(insn_verify(&[0x00, 0x00, 0x0e, 0x00], 0, 4));
}

#[test]
fn type_locator_falls_back_for_utf16_sort_order() {
    let names = ["Ll/\u{10000};", "Ll/\u{e000};"];
    let mut buf = vec![0; 0x70];
    let string_ids = buf.len();
    buf.resize(buf.len() + 4 * names.len(), 0);
    let type_ids = buf.len();
    buf.resize(buf.len() + 4 * names.len(), 0);
    let data_off = buf.len();
    for (idx, name) in names.iter().enumerate() {
        let off = buf.len() as u32;
        put_u32(&mut buf, string_ids + idx * 4, off);
        put_u32(&mut buf, type_ids + idx * 4, idx as u32);
        buf.push(name.encode_utf16().count() as u8);
        buf.extend_from_slice(&cesu8::to_java_cesu8(name));
        buf.push(0);
    }
    let file_size = buf.len();
    buf[..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut buf, 0x20, file_size as u32);
    put_u32(&mut buf, 0x24, 0x70);
    put_u32(&mut buf, 0x38, names.len() as u32);
    put_u32(&mut buf, 0x3c, string_ids as u32);
    put_u32(&mut buf, 0x40, names.len() as u32);
    put_u32(&mut buf, 0x44, type_ids as u32);
    put_u32(&mut buf, 0x68, (file_size - data_off) as u32);
    put_u32(&mut buf, 0x6c, data_off as u32);

    let dex = DEX::parse(&buf, "utf16.dex");
    let locator = TypeLocator::new(&dex);
    assert_eq!(locator._find_type_idx_precisely(names[0]), 0);
    assert_eq!(locator._find_type_idx_precisely(names[1]), 1);
}

#[test]
fn listmethod_normalizes_missing_semicolon_without_double_l() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("methods.apk");
    let dex = make_dex();
    write_apk(&apk, &[("classes.dex", &dex)], CompressionMethod::Stored);

    let handler = ApkHandler::new(apk.to_str().unwrap(), false, 1);
    let rows = handler.list_methods(Some("Lexample/Test"), None).unwrap();
    assert_eq!(
        rows,
        vec!["Lexample/Test;->first()V", "Lexample/Test;->second()V"]
    );
}

#[test]
fn index_handler_remaps_past_0xffff_and_handles_negative_switch_offset() {
    let mut bc = vec![0x00u8; 0x10010];
    // packed-switch v0, -16 (relative offset 0xfffffff0) at pc 0
    bc[0..6].copy_from_slice(&[0x2b, 0x00, 0xf0, 0xff, 0xff, 0xff]);
    // const-string v0, string@0x0007 at pc 0x10000
    bc[0x10000..0x10004].copy_from_slice(&[0x1a, 0x00, 0x07, 0x00]);
    bc[0x10004..0x10006].copy_from_slice(&[0x0e, 0x00]);

    let mut interp = DvmInterpreter::new();
    let mut handler = IndexHandler::new();
    handler.setBytecode(bc.clone());
    interp.addHandler(Box::new(handler));
    interp.interpret(&mut bc);

    let handler = interp.getHandler_mut::<IndexHandler>().unwrap();
    assert_eq!(handler.reverse_mapper["STRING"].get(&7), Some(&0));
    assert_eq!(
        u16::from_le_bytes([handler.bytecode[0x10002], handler.bytecode[0x10003]]),
        0
    );
}

#[test]
fn dex_header_handles_short_buffer_without_panicking() {
    let hdr = DEXHeader::new(b"abc");
    assert_eq!(hdr.strings, (0, 0));
    assert_eq!(hdr.classes, (0, 0));
}

#[test]
fn apk_handler_rejects_zero_workers_for_getclass_and_findrefs() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("workers.apk");
    write_apk(&apk, &[("classes.dex", &make_dex())], CompressionMethod::Stored);
    let handler = ApkHandler::new(apk.to_str().unwrap(), false, 0);
    assert_eq!(
        handler.try_get_class_dex("Lexample/Test;").unwrap_err(),
        "Worker count must be greater than zero"
    );
    let find = FindRefInput::new(Some("token".to_owned()), None, None, None);
    assert_eq!(
        handler
            .try_for_each_findrefs_records("string", &find, Default::default())
            .unwrap_err(),
        "Worker count must be greater than zero"
    );
}

#[test]
fn rebuilt_debug_info_maps_missing_indices_to_no_index() {
    let im = IndexMapper {
        str_restruct_idx: HashMap::new(),
        type_restruct_idx: HashMap::new(),
        field_restruct_idx: HashMap::new(),
        method_restruct_idx: HashMap::new(),
        origin_strings: vec!["missing".to_owned()],
    };
    let info = DebugInfo {
        line_start: 1,
        parameter_names: vec![1], // orig string 0, absent from str_restruct_idx
        opcodes: vec![
            DebugOpcode::SetFile(1),
            DebugOpcode::StartLocal(0, 1, 1),
            DebugOpcode::EndSequence,
        ],
    };
    let rebuilt = rebuild_debug_info(&info, &im);
    // line_start=1, params_size=1, param0=0 (NO_INDEX),
    // SetFile(0), StartLocal(0, 0, 0), EndSequence
    assert_eq!(rebuilt, vec![1, 1, 0, 0x09, 0, 0x03, 0, 0, 0, 0x00]);
}

#[test]
fn rebuilt_dex_deduplicates_type_ids() {
    let mut manager = DexManager::from_bytes(make_dex(), false);
    let data = manager.extract_and_rebuild("Lexample/Test;");
    let dex = DEX::parse(&data, "rebuilt.dex");
    let mut seen = HashSet::new();
    for type_idx in 0..dex.header.types.1 {
        let desc = dex.get_type(type_idx).descriptor;
        assert!(seen.insert(desc.clone()), "duplicate type_id for {desc}");
    }
}

#[test]
fn export_distinguishes_prefix_exclusion_from_missing_class() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("export.apk");
    let classes_file = dir.path().join("classes.txt");
    let out_dir = dir.path().join("out");
    write_apk(&apk, &[("classes.dex", &make_dex())], CompressionMethod::Stored);
    std::fs::write(&classes_file, "Lexample/Test;\n").unwrap();

    let res = Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
        .args([
            "export",
            "--prefix",
            "com.other",
            "--classes-file",
            classes_file.to_str().unwrap(),
            apk.to_str().unwrap(),
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        stderr.contains("excluded by --prefix filter"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn truncated_encoded_values_annotations_and_debug_info_do_not_panic() {
    let mut s = HashSet::new();
    let mut t = HashSet::new();
    let mut f = HashSet::new();
    let mut m = HashSet::new();

    // ARRAY header (0x1C) with no size operand
    let _ = parse_encoded_value(&[0x1C], 0, &mut s, &mut t, &mut f, &mut m);
    // ANNOTATION header (0x1D) truncated
    let _ = parse_encoded_value(&[0x1D, 0x80], 0, &mut s, &mut t, &mut f, &mut m);
    // Encoded array / annotation / item truncated
    let _ = parse_encoded_array(&[0x80], 0, &mut s, &mut t, &mut f, &mut m);
    let _ = parse_encoded_annotation(&[0x80], 0, &mut s, &mut t, &mut f, &mut m);
    let _ = parse_annotation_item(&[], 0, &mut s, &mut t, &mut f, &mut m);
    // Debug info with AdvancePC opcode (0x01) at EOF and no ULEB operand
    let _ = parse_debug_info(&[0x00, 0x00, 0x01], 0, &mut s, &mut t);
    let _ = parse_debug_info(&[0x00, 0x00, 0x02, 0x80], 0, &mut s, &mut t);
    let _ = parse_debug_info(&[0x00, 0x00, 0x03, 0x01], 0, &mut s, &mut t);
    let _ = parse_debug_info(&[], 0, &mut s, &mut t);
}

#[test]
fn batch_getclass_rejects_zero_workers() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("batch_zero.apk");
    write_apk(&apk, &[("classes.dex", &make_dex())], CompressionMethod::Stored);
    let handler = ApkHandler::new(apk.to_str().unwrap(), false, 0);
    let classes = vec!["Lexample/Test;".to_owned(), "Lexample/Other;".to_owned()];
    assert_eq!(
        handler.try_get_classes_batch(&classes, false).unwrap_err(),
        "Worker count must be greater than zero"
    );
}

#[test]
fn type_locator_rejects_out_of_range_desc_idx_without_panicking() {
    let mut data = make_dex();
    let type_ids_off = get_u32(&data, 0x44) as usize;
    put_u32(&mut data, type_ids_off, u32::MAX);
    let dex = DEX::parse(&data, "bad_desc.dex");
    let locator = TypeLocator::new(&dex);
    assert_eq!(locator._find_type_idx_precisely("Lexample/Test;"), -1);
}

#[test]
fn get_manifest_empty_file_returns_eocd_error() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("empty.apk");
    std::fs::write(&apk, &[]).unwrap();
    let err = rust_ASC::asc_client::manifest_handler::get_manifest_xml(
        apk.to_str().unwrap(),
        true,
    )
    .unwrap_err();
    assert_eq!(err, "EOCD not found");
}
