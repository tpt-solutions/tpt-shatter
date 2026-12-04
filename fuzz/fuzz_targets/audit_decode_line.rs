// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 TPT Solutions

//! Feeds arbitrary text to the audit-line decoder. Decoding untrusted lines must return an
//! error or a record; it must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tpt_shatter_common::AuditRecord;

fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data) {
        let _ = AuditRecord::decode_line(line);
    }
});
