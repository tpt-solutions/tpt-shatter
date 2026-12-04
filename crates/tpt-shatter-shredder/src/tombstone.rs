// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 TPT Solutions

//! Tombstones for erased subjects.
//!
//! Erasure writes one line per erased shard before it deletes anything:
//! `{"at":<secs>,"ids":["<64 hex>","<64 hex>","<64 hex>"]}`, with the FragmentIds in
//! [`VaultId::ALL`] order. A FragmentId is a keyed, opaque value, so the log reveals
//! nothing about the shard without the derivation key. No field values are written.
//!
//! A backup taken before an erasure still holds the erased fragments. After a restore,
//! [`TombstoneLog::replay`] deletes them again from every vault. Replay needs no shard
//! key, only the log.
//!
//! The log fails closed: a line that does not parse stops the replay with an error, and
//! earlier lines stay applied. Deletion is idempotent, so the replay can be run again.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Value, json};
use tpt_shatter_common::{FragmentId, ShatterError, VaultId};
use tpt_shatter_vault_client::Router;

/// Outcome of a [`TombstoneLog::replay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayReport {
    /// Tombstone lines applied.
    pub entries: usize,
    /// Fragments removed by this replay. Zero when the restore holds none of them.
    pub rows_removed: usize,
    /// True when a read-back after deletion found no tombstoned fragment in any vault.
    pub verified: bool,
}

/// The tombstone log at a fixed path.
pub struct TombstoneLog {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl TombstoneLog {
    /// Opens the log at `path`, creating an empty file if none exists.
    pub fn open(path: &Path) -> Result<Self, ShatterError> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| ShatterError::Internal)?;
        Ok(Self {
            path: path.to_path_buf(),
            write_lock: Mutex::new(()),
        })
    }

    /// Appends a tombstone for the three FragmentIds of one shard and syncs it to disk.
    /// Erasure calls this before it deletes, so a crash cannot leave data that a restore
    /// could bring back with no record to remove it.
    pub fn record(&self, ids: &[FragmentId; 3], at: u64) -> Result<(), ShatterError> {
        let hex: Vec<String> = ids.iter().map(FragmentId::to_hex).collect();
        let line = json!({ "at": at, "ids": hex }).to_string();
        let _guard = self.write_lock.lock().map_err(|_| ShatterError::Internal)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| ShatterError::Internal)?;
        writeln!(file, "{line}").map_err(|_| ShatterError::Internal)?;
        file.sync_all().map_err(|_| ShatterError::Internal)
    }

    /// Deletes every tombstoned fragment from every vault, then reads back to verify.
    /// Run it after restoring a backup, before the node serves reads.
    pub fn replay(&self, router: &Router) -> Result<ReplayReport, ShatterError> {
        let file = File::open(&self.path).map_err(|_| ShatterError::Internal)?;
        let mut report = ReplayReport {
            verified: true,
            ..ReplayReport::default()
        };
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|_| ShatterError::Internal)?;
            let ids = parse_line(&line)?;
            report.entries += 1;
            for (vault, id) in VaultId::ALL.iter().zip(ids.iter()) {
                if router.delete_maintenance(*vault, id)? {
                    report.rows_removed += 1;
                }
            }
            for (vault, id) in VaultId::ALL.iter().zip(ids.iter()) {
                if router.contains_maintenance(*vault, id)? {
                    report.verified = false;
                }
            }
        }
        Ok(report)
    }
}

fn parse_line(line: &str) -> Result<[FragmentId; 3], ShatterError> {
    let value: Value = serde_json::from_str(line).map_err(|_| ShatterError::Internal)?;
    let items = value
        .get("ids")
        .and_then(Value::as_array)
        .ok_or(ShatterError::Internal)?;
    if items.len() != VaultId::ALL.len() {
        return Err(ShatterError::Internal);
    }
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        let hex = item.as_str().ok_or(ShatterError::Internal)?;
        ids.push(FragmentId::from_hex(hex).map_err(|_| ShatterError::Internal)?);
    }
    ids.try_into().map_err(|_| ShatterError::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tpt_shatter_common::FRAGMENT_ID_LEN;
    use tpt_shatter_vault_client::{BreakerConfig, Guarded, MemoryVault, system_clock};

    fn memory_vaults() -> Vec<Arc<MemoryVault>> {
        VaultId::ALL
            .iter()
            .map(|v| Arc::new(MemoryVault::new(*v)))
            .collect()
    }

    fn id(byte: u8) -> FragmentId {
        FragmentId::from_bytes([byte; FRAGMENT_ID_LEN])
    }

    fn temp_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("tpt-shatter-tombstone-{name}-{nanos}.jsonl"))
    }

    fn router_with(vaults: &[Arc<MemoryVault>]) -> Router {
        let guards = vaults
            .iter()
            .map(|v| {
                Guarded::new(
                    Box::new(Arc::clone(v)),
                    BreakerConfig::default(),
                    system_clock(),
                )
            })
            .collect();
        Router::new(guards).expect("router")
    }

    #[test]
    fn replay_removes_restored_fragments_and_is_repeatable() {
        let path = temp_path("replay");
        let _ = std::fs::remove_file(&path);
        let log = TombstoneLog::open(&path).expect("open");
        let vaults = memory_vaults();
        let router = router_with(&vaults);

        // The restored backup holds the erased shard's fragments again.
        let ids = [id(1), id(2), id(3)];
        for (vault, fragment) in VaultId::ALL.iter().zip(ids.iter()) {
            router.put(*vault, fragment, b"ciphertext").expect("put");
        }
        log.record(&ids, 100).expect("record");

        let first = log.replay(&router).expect("replay");
        assert_eq!(first.entries, 1);
        assert_eq!(first.rows_removed, 3);
        assert!(first.verified);

        let second = log.replay(&router).expect("second replay");
        assert_eq!(second.rows_removed, 0);
        assert!(second.verified);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_log_holds_hex_ids_only() {
        let path = temp_path("content");
        let _ = std::fs::remove_file(&path);
        let log = TombstoneLog::open(&path).expect("open");
        log.record(&[id(0xAB), id(0xCD), id(0xEF)], 5)
            .expect("record");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains(&"ab".repeat(FRAGMENT_ID_LEN)));
        assert!(text.contains("\"at\":5"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_line_stops_the_replay_with_an_error() {
        let path = temp_path("malformed");
        std::fs::write(&path, "{\"at\":1,\"ids\":[\"zz\"]}\n").expect("write");
        let log = TombstoneLog::open(&path).expect("open");
        let vaults = memory_vaults();
        assert_eq!(
            log.replay(&router_with(&vaults)),
            Err(ShatterError::Internal)
        );
        let _ = std::fs::remove_file(&path);
    }
}
