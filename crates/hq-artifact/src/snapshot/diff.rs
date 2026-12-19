use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::audit::has_unexpected_encrypted_source;
use super::{Snapshot, SnapshotEntry};

/// Algebraic classification of a file change between two snapshots.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    /// File exists only in the new snapshot.
    Added,
    /// File existed in the old snapshot and was deleted.
    Removed,
    /// Possible reordering suggested by close harmonics and a rotation of at least one degree.
    BlockReordered,
    /// Possible inversion suggested by similar energies and different harmonics.
    XorObfuscated,
    /// File gained a new security alert (LSB, EOF trailer, or embedded anomaly) or higher alert coverage.
    NewSecurityAlert,
    /// Standard content modification.
    Modified,
    /// At least one side was skipped (exceeded size limit), so content equality could not be verified.
    Unanalyzed,
}

/// Single entry inside [`SnapshotDiff`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffEntry {
    /// Relative path inside the snapshot.
    pub rel_path: String,
    /// Algebraic / security change classification.
    pub kind: DiffKind,
    /// Old byte size (`None` if added).
    pub old_size: Option<u64>,
    /// New byte size (`None` if removed).
    pub new_size: Option<u64>,
    /// Full harmonic distance (`d_full`), if both fingerprints exist.
    pub d_full: Option<f32>,
    /// Harmonic band-energy distance (`d_inv`), if both fingerprints exist.
    pub d_inv: Option<f32>,
    /// Quaternion angular divergence in degrees (`delta_theta`), if both fingerprints exist.
    pub delta_theta_deg: Option<f32>,
    /// Short human-readable summary of what changed.
    pub detail: String,
}

/// Structured comparison between two `.hqsnap` snapshots.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotDiff {
    /// Baseline snapshot label.
    pub old_label: String,
    /// Target snapshot label.
    pub new_label: String,
    /// Comparison basis: sha256, structural_hqs1 (both v1), or mixed_hqs1.
    #[serde(default)]
    pub integrity_mode: String,
    /// Verified unchanged (v2), legacy structural matches (v1), or zero (mixed).
    pub unchanged_count: usize,
    /// Structural matches, including those with unequal hashes.
    #[serde(default)]
    pub structural_match_count: usize,
    /// Matches confirmed by equal SHA-256 digests as well as structure and metadata.
    #[serde(default)]
    pub byte_verified_unchanged_count: usize,
    /// Number of entries where content could not be compared because at least one snapshot skipped analysis.
    #[serde(default)]
    pub unanalyzed_count: usize,
    /// Number of added files.
    pub added_count: usize,
    /// Number of removed files.
    pub removed_count: usize,
    /// Number of modified/reordered/obfuscated/alerted files.
    pub changed_count: usize,
    /// Number of newly introduced security alerts (including added files with alerts and new alert kinds on already-alerted files).
    pub new_security_alerts: usize,
    /// Detailed diff entries.
    pub changes: Vec<DiffEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntryAlertProfile {
    lsb: bool,
    eof_trailer: bool,
    embedded_anomaly: bool,
    encrypted_source: bool,
}

impl EntryAlertProfile {
    fn from_entry(e: &SnapshotEntry) -> Self {
        if e.skipped_large() {
            return Self {
                lsb: false,
                eof_trailer: false,
                embedded_anomaly: false,
                encrypted_source: false,
            };
        }
        Self {
            lsb: e.lsb_suspicious(),
            eof_trailer: e.trailing_bytes >= 16,
            embedded_anomaly: e.media_format == 0 && e.anomaly_count > 0,
            encrypted_source: has_unexpected_encrypted_source(e),
        }
    }

    fn has_high(self) -> bool {
        self.lsb || self.eof_trailer || self.embedded_anomaly
    }

    /// True if `new` introduces a High-severity alert kind that was absent in `old`,
    /// or adds additional embedded anomalies inside a non-media blob.
    fn introduced_high_alert(
        old: Self,
        new: Self,
        old_e: &SnapshotEntry,
        new_e: &SnapshotEntry,
    ) -> bool {
        (new.lsb && !old.lsb)
            || (new.eof_trailer && !old.eof_trailer)
            || (new.embedded_anomaly && !old.embedded_anomaly)
            || (new.embedded_anomaly
                && old.embedded_anomaly
                && new_e.anomaly_count > old_e.anomaly_count)
    }

    fn labels(self) -> String {
        let mut parts = Vec::new();
        if self.lsb {
            parts.push("HQ001:LSB");
        }
        if self.eof_trailer {
            parts.push("HQ002:EOF");
        }
        if self.embedded_anomaly {
            parts.push("HQ003:EMBEDDED");
        }
        if self.encrypted_source {
            parts.push("HQ004:ENCRYPTED_SRC");
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(",")
        }
    }
}

/// Computes an algebraic structural & security diff between `old` and `new` snapshots.
///
/// Because `HQSNAP01` stores 56-byte structural `HQS1` fingerprints rather than cryptographic
/// digests, matching analyzed entries are reported as structural matches
/// (`integrity_mode = "structural_hqs1"`, `byte_verified_unchanged_count = 0`). Entries skipped
/// due to the size limit (`FLAG_SKIPPED_LARGE`) are never reported as unchanged.
pub fn diff_snapshots(old: &Snapshot, new: &Snapshot) -> SnapshotDiff {
    let old_map: BTreeMap<&str, &SnapshotEntry> = old
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();
    let new_map: BTreeMap<&str, &SnapshotEntry> = new
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();

    let mode = match (old.version, new.version) {
        (1, 1) => "structural_hqs1",
        (super::HQSNAP_VERSION, super::HQSNAP_VERSION) => "sha256",
        _ => "mixed_hqs1",
    };
    let mut structural_match_count = 0;
    let mut byte_verified_unchanged_count = 0;
    let mut unanalyzed_count = 0usize;
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut changed_count = 0usize;
    let mut new_security_alerts = 0usize;
    let mut changes = Vec::new();

    for (path, old_e) in &old_map {
        if !new_map.contains_key(path) {
            removed_count += 1;
            changes.push(DiffEntry {
                rel_path: (*path).to_string(),
                kind: DiffKind::Removed,
                old_size: Some(old_e.size_bytes),
                new_size: None,
                d_full: None,
                d_inv: None,
                delta_theta_deg: None,
                detail: format!("removed ({} B)", old_e.size_bytes),
            });
        }
    }

    for (path, new_e) in &new_map {
        match old_map.get(path) {
            None => {
                added_count += 1;
                if new_e.skipped_large() {
                    unanalyzed_count += 1;
                    changes.push(DiffEntry {
                        rel_path: (*path).to_string(),
                        kind: DiffKind::Added,
                        old_size: None,
                        new_size: Some(new_e.size_bytes),
                        d_full: None,
                        d_inv: None,
                        delta_theta_deg: None,
                        detail: format!(
                            "added ({} B, unanalyzed: exceeded analysis size limit)",
                            new_e.size_bytes
                        ),
                    });
                    continue;
                }
                let new_alerts = EntryAlertProfile::from_entry(new_e);
                let has_alert = new_alerts.has_high();
                if has_alert {
                    new_security_alerts += 1;
                }
                let detail = if has_alert {
                    format!(
                        "added ({} B) WITH SECURITY ALERT [{}] (anomalies={}, trailing={} B, lsb={})",
                        new_e.size_bytes,
                        new_alerts.labels(),
                        new_e.anomaly_count,
                        new_e.trailing_bytes,
                        new_e.lsb_suspicious()
                    )
                } else {
                    format!("added ({} B)", new_e.size_bytes)
                };
                changes.push(DiffEntry {
                    rel_path: (*path).to_string(),
                    kind: if has_alert {
                        DiffKind::NewSecurityAlert
                    } else {
                        DiffKind::Added
                    },
                    old_size: None,
                    new_size: Some(new_e.size_bytes),
                    d_full: None,
                    d_inv: None,
                    delta_theta_deg: None,
                    detail,
                });
            }
            Some(old_e) => {
                if old_e.skipped_large() || new_e.skipped_large() {
                    unanalyzed_count += 1;
                    let new_alerts = EntryAlertProfile::from_entry(new_e);
                    let newly_detected_alert = !new_e.skipped_large() && new_alerts.has_high();
                    if newly_detected_alert {
                        new_security_alerts += 1;
                    }
                    let (kind, detail) = if newly_detected_alert {
                        (
                            DiffKind::NewSecurityAlert,
                            format!(
                                "NEW SECURITY ALERT [{}] after analysis coverage change (baseline skipped > limit; {} B -> {} B)",
                                new_alerts.labels(),
                                old_e.size_bytes,
                                new_e.size_bytes
                            ),
                        )
                    } else if old_e.skipped_large() && new_e.skipped_large() {
                        if old_e.size_bytes == new_e.size_bytes {
                            (
                                DiffKind::Unanalyzed,
                                format!(
                                    "unanalyzed in both snapshots (exceeded size limit; {} B, content not verified)",
                                    new_e.size_bytes
                                ),
                            )
                        } else {
                            (
                                DiffKind::Unanalyzed,
                                format!(
                                    "unanalyzed in both snapshots (exceeded size limit; size changed {} B -> {} B)",
                                    old_e.size_bytes, new_e.size_bytes
                                ),
                            )
                        }
                    } else if old_e.skipped_large() {
                        (
                            DiffKind::Unanalyzed,
                            format!(
                                "baseline skipped (> size limit), target analyzed ({} B -> {} B; cannot confirm unchanged)",
                                old_e.size_bytes, new_e.size_bytes
                            ),
                        )
                    } else {
                        (
                            DiffKind::Unanalyzed,
                            format!(
                                "baseline analyzed, target skipped (> size limit; {} B -> {} B; content not verified)",
                                old_e.size_bytes, new_e.size_bytes
                            ),
                        )
                    };
                    changes.push(DiffEntry {
                        rel_path: (*path).to_string(),
                        kind,
                        old_size: Some(old_e.size_bytes),
                        new_size: Some(new_e.size_bytes),
                        d_full: None,
                        d_inv: None,
                        delta_theta_deg: None,
                        detail,
                    });
                    continue;
                }

                let old_alerts = EntryAlertProfile::from_entry(old_e);
                let new_alerts = EntryAlertProfile::from_entry(new_e);
                let fp_same = old_e.fingerprint == new_e.fingerprint;
                let meta_same = old_e.size_bytes == new_e.size_bytes
                    && old_e.media_format == new_e.media_format
                    && old_e.media_flags == new_e.media_flags
                    && old_e.anomaly_count == new_e.anomaly_count
                    && old_e.trailing_bytes == new_e.trailing_bytes
                    && old_alerts == new_alerts;

                if fp_same && meta_same {
                    structural_match_count += 1;
                    if mode != "sha256" {
                        continue;
                    }
                    if old_e.content_sha256.is_some()
                        && old_e.content_sha256 == new_e.content_sha256
                    {
                        byte_verified_unchanged_count += 1;
                        continue;
                    }
                }

                changed_count += 1;
                let (d_full, d_inv, delta_theta) =
                    match (old_e.decoded_fingerprint(), new_e.decoded_fingerprint()) {
                        (Some(a), Some(b)) => (
                            Some(a.d_full(&b)),
                            Some(a.d_inv(&b)),
                            Some(a.delta_theta(&b)),
                        ),
                        _ => (None, None, None),
                    };

                let df = d_full.unwrap_or(0.0);
                let di = d_inv.unwrap_or(0.0);
                let dt = delta_theta.unwrap_or(0.0);

                let new_alert =
                    EntryAlertProfile::introduced_high_alert(old_alerts, new_alerts, old_e, new_e);
                if new_alert {
                    new_security_alerts += 1;
                }

                let (kind, detail) = if new_alert {
                    (
                        DiffKind::NewSecurityAlert,
                        format!(
                            "NEW SECURITY ALERT [{} -> {}]: anomalies={} trailing={}B lsb={} (d_full={df:.4}, d_inv={di:.4}, d_theta={dt:.2} deg)",
                            old_alerts.labels(),
                            new_alerts.labels(),
                            new_e.anomaly_count,
                            new_e.trailing_bytes,
                            new_e.lsb_suspicious()
                        ),
                    )
                } else if fp_same && meta_same {
                    (
                        DiffKind::Modified,
                        "structural match without matching SHA-256 digests".to_owned(),
                    )
                } else if di < 1e-3 && df >= 0.05 {
                    (
                        DiffKind::XorObfuscated,
                        format!(
                            "XOR / bitwise inversion signature: invariant energies match (d_inv={di:.6}) while full harmonics shifted (d_full={df:.4})"
                        ),
                    )
                } else if di < 1e-3 && df < 1e-3 && dt >= 1.0 {
                    (
                        DiffKind::BlockReordered,
                        format!(
                            "block reordering / swap detected: identical harmonic distribution (d_full={df:.6}) with quaternion rotation {dt:.2} deg"
                        ),
                    )
                } else if old_alerts != new_alerts {
                    (
                        DiffKind::Modified,
                        format!(
                            "modified ({} B -> {} B, alerts {} -> {}, d_full={df:.4}, d_inv={di:.4}, d_theta={dt:.2} deg)",
                            old_e.size_bytes,
                            new_e.size_bytes,
                            old_alerts.labels(),
                            new_alerts.labels()
                        ),
                    )
                } else {
                    (
                        DiffKind::Modified,
                        format!(
                            "modified ({} B -> {} B, d_full={df:.4}, d_inv={di:.4}, d_theta={dt:.2} deg)",
                            old_e.size_bytes, new_e.size_bytes
                        ),
                    )
                };

                changes.push(DiffEntry {
                    rel_path: (*path).to_string(),
                    kind,
                    old_size: Some(old_e.size_bytes),
                    new_size: Some(new_e.size_bytes),
                    d_full,
                    d_inv,
                    delta_theta_deg: delta_theta,
                    detail,
                });
            }
        }
    }

    changes.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    SnapshotDiff {
        old_label: old.root_label.clone(),
        new_label: new.root_label.clone(),
        integrity_mode: mode.to_owned(),
        unchanged_count: if mode == "structural_hqs1" {
            structural_match_count
        } else {
            byte_verified_unchanged_count
        },
        structural_match_count,
        byte_verified_unchanged_count,
        unanalyzed_count,
        added_count,
        removed_count,
        changed_count,
        new_security_alerts,
        changes,
    }
}
