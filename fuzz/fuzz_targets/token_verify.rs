// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 TPT Solutions

//! Feeds arbitrary bytes to the token verifier. Any input must return an error or a token
//! that verifies under the key; it must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tpt_shatter_token::Signer;

const KEY: [u8; 32] = [0x2a; 32];

fuzz_target!(|data: &[u8]| {
    let signer = Signer::new(1, KEY);
    if let Ok(text) = std::str::from_utf8(data) {
        // A fixed clock inside and outside the token lifetimes the corpus will reach.
        let _ = signer.verify(text, 0);
        let _ = signer.verify(text, u64::MAX);
    }
});
