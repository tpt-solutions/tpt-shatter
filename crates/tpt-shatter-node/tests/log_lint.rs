// SPDX-License-Identifier: MIT OR Apache-2.0
//! Static lint over the workspace's tracing calls.
//
// Static lint: no tracing event may name a sensitive value.
//
// The redaction types print `Debug` without their values, but a log call can still pass a
// sensitive variable by name (`token = token`, `%shard_key`). This test reads every
// `src/**/*.rs` file in the workspace, finds each `trace!`/`debug!`/`info!`/`warn!`/`error!`
// invocation, and fails if an argument names a sensitive identifier. It is a text scan, not a
// type check, so it errs toward flagging: a false positive is fixed by renaming the field or
// by adding the file and line to `ALLOWED`, with a reason.

use std::fs;
use std::path::{Path, PathBuf};

/// Identifiers that hold sensitive values somewhere in this workspace. Matched as whole words
/// in the argument list of a tracing macro, after string literals are removed.
const FORBIDDEN: &[&str] = &[
    "token",
    "tokens",
    "shard",
    "shard_key",
    "shardkey",
    "fragment",
    "fragments",
    "fragment_id",
    "fragment_ids",
    "fragmentid",
    "payload",
    "plaintext",
    "record",
    "records",
    "secret",
    "secrets",
    "password",
    "signer",
    "derivation",
    "key",
    "keys",
    "kek",
    "card",
    "ssn",
    "bytes",
    "body",
];

/// `(relative path, line of the macro call, reason)`. Empty unless a call is verified safe.
const ALLOWED: &[(&str, usize, &str)] = &[];

const MACROS: &[&str] = &["trace", "debug", "info", "warn", "error"];

#[test]
fn no_tracing_event_names_a_sensitive_value() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_sources(&root.join("crates"), &mut files);
    assert!(
        !files.is_empty(),
        "no sources found under {}",
        root.display()
    );

    let mut violations = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("source is readable");
        let rel = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        for call in tracing_calls(&text) {
            if ALLOWED
                .iter()
                .any(|(path, line, _)| *path == rel && *line == call.line)
            {
                continue;
            }
            for word in identifiers(&call.args) {
                if FORBIDDEN.contains(&word.as_str()) {
                    violations.push(format!(
                        "{rel}:{} names `{word}` in a tracing event",
                        call.line
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "sensitive identifiers in log calls:\n{}",
        violations.join("\n")
    );
}

#[test]
fn the_scanner_sees_a_sensitive_name_when_one_is_added() {
    let sample = "fn f(token: &str) {\n    tracing::info!(\n        caller = caller,\n        token = token,\n        \"request\"\n    );\n}\n";
    let hits: Vec<String> = tracing_calls(sample)
        .iter()
        .flat_map(|call| identifiers(&call.args))
        .filter(|word| FORBIDDEN.contains(&word.as_str()))
        .collect();
    // Both the field name and its value are identifiers, so the word appears twice.
    assert!(hits.iter().any(|word| word == "token"), "{hits:?}");
}

#[test]
fn the_scanner_ignores_string_literals_and_other_macros() {
    let sample = "fn f() {\n    tracing::warn!(status = 401, \"bad token supplied\");\n    println!(\"{}\", token);\n}\n";
    let hits: Vec<String> = tracing_calls(sample)
        .iter()
        .flat_map(|call| identifiers(&call.args))
        .filter(|word| FORBIDDEN.contains(&word.as_str()))
        .collect();
    assert!(hits.is_empty(), "{hits:?}");
}

struct Call {
    line: usize,
    args: String,
}

/// Finds `<level>!(` invocations and returns their argument text, balanced to the closing paren.
fn tracing_calls(text: &str) -> Vec<Call> {
    let stripped = strip_comments(text);
    let bytes = stripped.as_bytes();
    let mut calls = Vec::new();
    for level in MACROS {
        let pattern = format!("{level}!(");
        let mut from = 0;
        while let Some(pos) = stripped[from..].find(&pattern) {
            let start = from + pos;
            from = start + pattern.len();
            let boundary_ok = start == 0 || !is_ident(bytes[start - 1]);
            if !boundary_ok {
                continue;
            }
            let open = start + pattern.len();
            if let Some(close) = matching_paren(&stripped, open) {
                let line = stripped[..start].matches('\n').count() + 1;
                calls.push(Call {
                    line,
                    args: strip_strings(&stripped[open..close]),
                });
            }
        }
    }
    calls
}

fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut in_string = false;
    let bytes = text.as_bytes();
    let mut i = open;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn strip_strings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    for c in text.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
                out.push(' ');
            }
        } else if c == '"' {
            in_string = true;
        } else {
            out.push(c);
        }
    }
    out
}

fn strip_comments(text: &str) -> String {
    text.lines()
        .map(|line| match line.find("//") {
            Some(i) if !line[..i].contains('"') => &line[..i],
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn identifiers(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate lives under crates/")
        .to_path_buf()
}

fn collect_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && path.components().any(|c| c.as_os_str() == "src")
        {
            out.push(path);
        }
    }
}
