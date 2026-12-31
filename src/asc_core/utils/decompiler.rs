// Auth: MG1937

pub use radguard::writer::{MemberKind, MemberReference};

#[derive(Clone, Debug, Default)]
pub struct DecompileOptions {
    pub skeleton: bool,
    pub methods: Vec<String>,
    pub no_fields: bool,
}

impl DecompileOptions {
    pub fn is_full(&self) -> bool {
        !self.skeleton && self.methods.is_empty() && !self.no_fields
    }
}

pub fn decompile_with_options<'a>(
    decompiler: &radguard::Decompiler<'a>,
    dalvik_class_fmt: &str,
    options: &DecompileOptions,
) -> radguard::Result<Option<radguard::writer::SourceOutput>> {
    let include_fields = !options.no_fields;
    if options.skeleton {
        decompiler.decompile_class_skeleton_with_options(dalvik_class_fmt, include_fields)
    } else if !options.methods.is_empty() {
        let names: Vec<&str> = options.methods.iter().map(String::as_str).collect();
        decompiler.decompile_class_methods_with_options(dalvik_class_fmt, &names, include_fields)
    } else if options.no_fields {
        decompiler.decompile_class_with_options(dalvik_class_fmt, false)
    } else {
        decompiler.decompile_class(dalvik_class_fmt)
    }
}

/// Decompile a target class from an in-memory DEX using RadGuard.
pub fn decompile_dex_bytes(dex_bytes: &[u8], dalvik_class_fmt: &str) -> String {
    decompile_dex_bytes_with_options(dex_bytes, dalvik_class_fmt, &DecompileOptions::default()).0
}

pub fn decompile_dex_bytes_with_metadata(
    dex_bytes: &[u8],
    dalvik_class_fmt: &str,
) -> (String, Vec<MemberReference>) {
    decompile_dex_bytes_with_options(dex_bytes, dalvik_class_fmt, &DecompileOptions::default())
}

pub fn decompile_dex_bytes_with_options(
    dex_bytes: &[u8],
    dalvik_class_fmt: &str,
    options: &DecompileOptions,
) -> (String, Vec<MemberReference>) {
    let result = radguard::Decompiler::parse(dex_bytes).and_then(|decompiler| {
        Ok(match decompile_with_options(&decompiler, dalvik_class_fmt, options)? {
            Some(output) => output,
            None => radguard::writer::SourceOutput {
                source: format!(
                    "Error: Class {dalvik_class_fmt} not found in the reconstructed DEX."
                ),
                member_references: Vec::new(),
            },
        })
    });
    result
        .map(|output| (output.source, output.member_references))
        .unwrap_or_else(|error| {
            (
                format!("/* RadGuard decompiler error: {error} */\n"),
                Vec::new(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::{decompile_dex_bytes, decompile_dex_bytes_with_metadata};

    #[test]
    fn decompiles_with_radguard() {
        let dex = include_bytes!("../../../radguard/tests/fixtures/sample.dex");
        let source = decompile_dex_bytes(dex, "Lkotlinx/coroutines/flow/AbstractFlow$collect$1;");
        assert!(source.contains("class AbstractFlow$collect$1"));
    }

    #[test]
    fn reports_invalid_dex_without_panicking() {
        let source = decompile_dex_bytes(b"not a dex", "Lexample/Test;");
        assert!(source.starts_with("/* RadGuard decompiler error:"));
    }

    #[test]
    fn metadata_errors_do_not_panic() {
        let (source, references) =
            decompile_dex_bytes_with_metadata(b"not a dex", "Lexample/Test;");
        assert!(source.starts_with("/* RadGuard decompiler error:"));
        assert!(references.is_empty());
    }
}
