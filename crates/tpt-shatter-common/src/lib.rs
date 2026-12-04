// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 TPT Solutions

//! Shared types, traits, and error definitions for tpt-shatter.
//!
//! This crate contains no business logic. Sensitive types here never implement
//! `Clone` or a revealing `Debug`, and their `Debug` output is redacted.

mod alarm;
mod alert;
mod audit;
mod audit_store;
mod digest;
mod error;
mod fragment_id;
mod key_file;
mod payload;
mod record;
mod retention;
mod schema;
mod shard_key;
mod token;
mod vault;
mod zero;

pub use alarm::{Alarm, Responder};
pub use alert::AlertLog;
pub use audit::{
    AUDIT_DIGEST_LEN, AuditAction, AuditChain, AuditEvent, AuditRecord, AuditReport, report,
    verify_chain,
};
pub use audit_store::AuditStore;
pub use digest::keyed_digest;
pub use error::ShatterError;
pub use fragment_id::{FRAGMENT_ID_LEN, FragmentId};
pub use key_file::read_key_file;
pub use payload::FragmentPayload;
pub use record::Record;
pub use retention::RetentionPolicy;
pub use schema::ShatterSchema;
pub use shard_key::{SHARD_KEY_LEN, ShardKey};
pub use token::{CALLER_TAG_LEN, CapabilityToken, DEFAULT_TOKEN_TTL_SECS, Scope, Scopes};
pub use vault::VaultId;
pub use zero::SecureZero;
