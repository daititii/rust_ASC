mod dex_fixture;
mod zip_fixture;

use std::process::{Command, Output};

use dex_fixture::{make_class_only_dex, make_dex, make_invoke_dex, put_u32};
use rust_ASC::asc_client::arsc::ResourceTable;
use tempfile::tempdir;
use zip_fixture::{CompressionMethod, write_apk};

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn make_int_const_dex(target_id: u32) -> Vec<u8> {
    let mut dex = make_dex();
    // Replace first method's bytecode (const-string v0, #5; return-void = 6 bytes)
    // with `const v0, #target_id` (6 bytes = 0x14 0x00 <u32 le>).
    let needle = [0x1a, 0x00, 0x05, 0x00, 0x0e, 0x00];
    let pos = dex
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("find const-string body in fixture");
    dex[pos] = 0x14;
    dex[pos + 1] = 0x00;
    dex[pos + 2..pos + 6].copy_from_slice(&target_id.to_le_bytes());
    dex
}

fn make_string_pool_utf8(strings: &[&str]) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        data.push(s.encode_utf16().count() as u8);
        data.push(s.len() as u8);
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let header_size = 28u32;
    let strings_start = header_size + (strings.len() as u32) * 4;
    let total = strings_start + data.len() as u32;
    let mut chunk = Vec::with_capacity(total as usize);
    chunk.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    chunk.extend_from_slice(&(header_size as u16).to_le_bytes());
    chunk.extend_from_slice(&total.to_le_bytes());
    chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // string_count
    chunk.extend_from_slice(&0u32.to_le_bytes()); // style_count
    chunk.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8_FLAG
    chunk.extend_from_slice(&strings_start.to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in offsets {
        chunk.extend_from_slice(&off.to_le_bytes());
    }
    chunk.extend_from_slice(&data);
    chunk
}

fn make_minimal_arsc(type_name: &str, key_name: &str, type_id: u8, entry_idx: u32, compact: bool) -> Vec<u8> {
    let mut type_names = vec!["dummy"; type_id as usize];
    type_names[(type_id - 1) as usize] = type_name;
    let type_strings = make_string_pool_utf8(&type_names);
    let key_strings = make_string_pool_utf8(&[key_name]);

    // ResTable_type chunk
    let type_hdr = 84u32;
    let entry_count = entry_idx + 1;
    let entries_start = type_hdr + entry_count * 4;
    let mut type_chunk = vec![0u8; entries_start as usize];
    type_chunk[0..2].copy_from_slice(&0x0201u16.to_le_bytes()); // RES_TABLE_TYPE_TYPE
    type_chunk[2..4].copy_from_slice(&(type_hdr as u16).to_le_bytes());
    type_chunk[8] = type_id;
    put_u32(&mut type_chunk, 12, entry_count);
    put_u32(&mut type_chunk, 16, entries_start);
    for i in 0..entry_idx {
        put_u32(&mut type_chunk, (type_hdr + i * 4) as usize, u32::MAX);
    }
    put_u32(&mut type_chunk, (type_hdr + entry_idx * 4) as usize, 0);
    if compact {
        // FLAG_COMPACT (0x0008): key_idx in u16 at +0, flags at +2, value at +4
        type_chunk.extend_from_slice(&0u16.to_le_bytes()); // key_idx = 0
        type_chunk.extend_from_slice(&0x0008u16.to_le_bytes());
        type_chunk.extend_from_slice(&0u32.to_le_bytes());
    } else {
        type_chunk.extend_from_slice(&8u16.to_le_bytes()); // size = 8
        type_chunk.extend_from_slice(&0u16.to_le_bytes()); // flags = 0
        type_chunk.extend_from_slice(&0u32.to_le_bytes()); // key_idx = 0
    }
    let type_size = type_chunk.len() as u32;
    put_u32(&mut type_chunk, 4, type_size);

    // ResTable_package chunk
    let pkg_hdr = 288u32;
    let type_strings_off = pkg_hdr;
    let key_strings_off = type_strings_off + type_strings.len() as u32;
    let mut pkg = vec![0u8; pkg_hdr as usize];
    pkg[0..2].copy_from_slice(&0x0200u16.to_le_bytes()); // RES_TABLE_PACKAGE_TYPE
    pkg[2..4].copy_from_slice(&(pkg_hdr as u16).to_le_bytes());
    put_u32(&mut pkg, 8, 0x7f); // package id
    put_u32(&mut pkg, 268, type_strings_off);
    put_u32(&mut pkg, 276, key_strings_off);
    pkg.extend_from_slice(&type_strings);
    pkg.extend_from_slice(&key_strings);
    pkg.extend_from_slice(&type_chunk);
    let pkg_size = pkg.len() as u32;
    put_u32(&mut pkg, 4, pkg_size);

    // ResTable_header
    let mut arsc = vec![0u8; 12];
    arsc[0..2].copy_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
    arsc[2..4].copy_from_slice(&12u16.to_le_bytes());
    put_u32(&mut arsc, 8, 1); // package_count
    arsc.extend_from_slice(&pkg);
    let total = arsc.len() as u32;
    put_u32(&mut arsc, 4, total);
    arsc
}

#[test]
fn getclass_supports_skeleton_and_method_filter() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("sample.apk");
    let dex = include_bytes!("../radguard/tests/fixtures/sample.dex");
    write_apk(&apk, &[("classes.dex", dex)], CompressionMethod::Stored);
    let apk_path = apk.to_str().unwrap();

    let skel = stdout(run_cli(&[
        "getclass",
        "--skeleton",
        apk_path,
        "kotlinx.coroutines.flow.AbstractFlow$collect$1",
    ]));
    assert!(skel.contains("class AbstractFlow$collect$1"), "{skel}");
    assert!(skel.contains("invokeSuspend("), "{skel}");
    assert!(!skel.contains("return "), "{skel}");

    let method_only = stdout(run_cli(&[
        "getclass",
        "--method",
        "invokeSuspend",
        "--no-fields",
        apk_path,
        "kotlinx.coroutines.flow.AbstractFlow$collect$1",
    ]));
    assert!(method_only.contains("invokeSuspend("), "{method_only}");
    assert!(!method_only.contains("public AbstractFlow$collect$1("), "{method_only}");
    assert!(!method_only.contains("label;"), "{method_only}");
    assert!(!method_only.contains("result;"), "{method_only}");

    let no_fields_only = stdout(run_cli(&[
        "getclass",
        "--no-fields",
        apk_path,
        "kotlinx.coroutines.flow.AbstractFlow$collect$1",
    ]));
    assert!(no_fields_only.contains("invokeSuspend("), "{no_fields_only}");
    assert!(!no_fields_only.contains("result;"), "{no_fields_only}");

    let conflict = run_cli(&[
        "getclass",
        "--skeleton",
        "--method",
        "invokeSuspend",
        apk_path,
        "kotlinx.coroutines.flow.AbstractFlow$collect$1",
    ]);
    assert!(!conflict.status.success());
    assert!(
        String::from_utf8_lossy(&conflict.stderr).contains("cannot be combined")
    );
}

#[test]
fn findrefs_supports_batch_values_int_constants_and_global_display_flags() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("refs.apk");
    let dex_int = make_int_const_dex(0x7f0a_e576);
    let dex_str = make_dex();
    let dex_inv = make_invoke_dex();
    write_apk(
        &apk,
        &[
            ("classes.dex", &dex_int),
            ("classes2.dex", &dex_str),
            ("classes3.dex", &dex_inv),
        ],
        CompressionMethod::Deflated,
    );
    let apk_path = apk.to_str().unwrap();

    // Multi-value string query in one invocation
    let multi = stdout(run_cli(&["findrefs", apk_path, "string", "token", "nonexistent"]));
    assert!(multi.contains("matched=(token)"), "{multi}");

    // Integer constant (resource ID) in hex and decimal
    let by_hex = stdout(run_cli(&["findrefs", apk_path, "int", "0x7f0ae576"]));
    assert!(by_hex.contains("0x7f0ae576"), "{by_hex}");
    let by_dec = stdout(run_cli(&[
        "findrefs",
        apk_path,
        "int",
        &0x7f0a_e576u32.to_string(),
    ]));
    assert!(by_dec.contains("0x7f0ae576"), "{by_dec}");

    // --no-match and --max-match now work on type/method/int as well
    let no_match = stdout(run_cli(&[
        "findrefs",
        apk_path,
        "method",
        "--no-match",
        "callToMethod",
    ]));
    assert!(no_match.contains("->run"), "{no_match}");
    assert!(!no_match.contains("matched="), "{no_match}");

    let max_match = stdout(run_cli(&[
        "findrefs",
        apk_path,
        "method",
        "--max-match",
        "8",
        "callToMethod",
    ]));
    assert!(max_match.contains("..."), "{max_match}");

    // Negative decimal int constant without `--` must be accepted by clap.
    let neg_dex = make_int_const_dex(u32::MAX);
    let neg_apk = dir.path().join("neg.apk");
    write_apk(&neg_apk, &[("classes.dex", &neg_dex)], CompressionMethod::Stored);
    let neg_out = stdout(run_cli(&["findrefs", neg_apk.to_str().unwrap(), "int", "-1"]));
    assert!(neg_out.contains("0xffffffff"), "{neg_out}");
    let neg_batch = stdout(run_cli(&[
        "findrefs-batch",
        "--apk",
        neg_apk.to_str().unwrap(),
        "int",
        "-1",
        "0x7f0ae576",
    ]));
    assert!(neg_batch.contains("0xffffffff"), "{neg_batch}");

    // Multi-APK findrefs-batch (plain + JSON)
    let apk2 = dir.path().join("refs2.apk");
    write_apk(&apk2, &[("classes.dex", &dex_int)], CompressionMethod::Stored);
    let batch = stdout(run_cli(&[
        "findrefs-batch",
        "--apk",
        apk_path,
        "--apk",
        apk2.to_str().unwrap(),
        "int",
        "0x7f0ae576",
    ]));
    assert!(batch.contains(&format!("[{apk_path}]")), "{batch}");
    assert!(batch.contains(&format!("[{}]", apk2.to_str().unwrap())), "{batch}");

    let batch_json = stdout(run_cli(&[
        "findrefs-batch",
        "--json",
        "--apk",
        apk_path,
        "--apk",
        apk2.to_str().unwrap(),
        "int",
        "0x7f0ae576",
    ]));
    let arr: serde_json::Value = serde_json::from_str(&batch_json).unwrap();
    // Each APK uses make_dex() where both methods share the same code body.
    assert_eq!(arr.as_array().unwrap().len(), 4);
}

#[test]
fn arsc_table_resolves_standard_and_compact_resource_ids_in_xml() {
    for compact in [false, true] {
        let arsc = make_minimal_arsc("id", "btn_ok", 0x0a, 0x0123, compact);
        let table = ResourceTable::parse(&arsc);
        assert_eq!(table.get(0x7f0a_0123), Some("@id/btn_ok"));
        // Handle apk-info-axml's actual output ("@7f..." / "?7f...") as well as
        // "0x"-prefixed forms, while preserving "?" vs "@".
        let resolved = table.resolve_in_xml(
            r#"<View android:id="@7f0a0123" android:style="?7f0a0123" a="@0x7f0a0123" b="?0x7f0a0123" c="0x7f0a0123" d="@7f0a01234" other="0x12345678" />"#,
        );
        assert_eq!(
            resolved,
            r#"<View android:id="@id/btn_ok" android:style="?id/btn_ok" a="@id/btn_ok" b="?id/btn_ok" c="@id/btn_ok" d="@7f0a01234" other="0x12345678" />"#
        );
    }

    // Truncated string pool chunk header must be rejected safely.
    let mut bad = make_minimal_arsc("id", "btn_ok", 0x0a, 0x0123, false);
    bad.truncate(300);
    assert!(ResourceTable::parse(&bad).get(0x7f0a_0123).is_none());
}

#[test]
fn listclass_filter_no_lambda_and_diffclass() {
    let dir = tempdir().unwrap();
    let old_apk = dir.path().join("old.apk");
    let new_apk = dir.path().join("new.apk");
    let old_dex = make_class_only_dex(
        &[
            "Lcom/example/OldOnly;",
            "Lcom/example/MultiBanner;",
            "Lcom/example/Old$$ExternalSyntheticLambda0;",
        ],
        0,
        b"035",
    );
    let new_dex = make_class_only_dex(
        &[
            "Lcom/example/MultiBanner;",
            "Lcom/example/NewBanner;",
            "Lcom/example/New$$ExternalSyntheticLambda1;",
        ],
        0,
        b"035",
    );
    write_apk(&old_apk, &[("classes.dex", &old_dex)], CompressionMethod::Stored);
    write_apk(&new_apk, &[("classes.dex", &new_dex)], CompressionMethod::Stored);

    let filtered = stdout(run_cli(&[
        "listclass",
        "--filter",
        "multibanner",
        new_apk.to_str().unwrap(),
    ]));
    assert_eq!(filtered, "Lcom/example/MultiBanner;\n");

    let no_lambda = stdout(run_cli(&[
        "listclass",
        "--no-lambda",
        new_apk.to_str().unwrap(),
    ]));
    assert!(!no_lambda.contains("ExternalSyntheticLambda"), "{no_lambda}");
    assert!(no_lambda.contains("Lcom/example/NewBanner;\n"), "{no_lambda}");

    let diff = stdout(run_cli(&[
        "diffclass",
        "--no-lambda",
        old_apk.to_str().unwrap(),
        new_apk.to_str().unwrap(),
    ]));
    assert_eq!(
        diff,
        "+ Lcom/example/NewBanner;\n- Lcom/example/OldOnly;\n"
    );

    let diff_json = stdout(run_cli(&[
        "diffclass",
        "--json",
        "--no-lambda",
        old_apk.to_str().unwrap(),
        new_apk.to_str().unwrap(),
    ]));
    let parsed: serde_json::Value = serde_json::from_str(&diff_json).unwrap();
    assert_eq!(parsed["added"], serde_json::json!(["Lcom/example/NewBanner;"]));
    assert_eq!(parsed["removed"], serde_json::json!(["Lcom/example/OldOnly;"]));
}
