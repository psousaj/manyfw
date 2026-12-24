//! The order of confirmations (#68). "Latest confirmed" decides what is
//! restored at boot, so it never rests on a clock or a file time: `confirm`
//! stamps each record, under the transaction lock, with the next sequence
//! number. The stamp is a `progress` entry bound by a digest to the record's
//! identity, checkpoint, and post-Apply fingerprint.
//!
//! Records confirmed by earlier builds have no stamp. A stamp names the
//! unstamped confirmed records that existed when it was made: those are
//! older. Anything that cannot be ordered this way is refused.

use super::*;

const PREFIX: &str = "confirmation-v1:";

#[derive(Serialize, Deserialize)]
struct Stamp {
    sequence: u64,
    /// The confirmed records without a stamp that this one is newer than.
    supersedes: Vec<String>,
    digest: String,
}

fn digest(record: &TransactionRecord, sequence: u64, supersedes: &[String]) -> Result<String> {
    let bound = serde_json::to_string(&(
        sequence,
        supersedes,
        record.checkpoint.as_ref().map(|c| c.integrity.as_str()),
        record.post_apply_fingerprint.as_deref(),
    ))
    .map_err(|error| TransactionError::Store(error.to_string()))?;
    Ok(token_hash(&record.plan.transaction_id, &bound))
}

/// The stamp as written, not yet verified.
fn claimed(record: &TransactionRecord) -> Vec<Option<Stamp>> {
    record
        .progress
        .iter()
        .filter_map(|entry| entry.strip_prefix(PREFIX))
        .map(|json| serde_json::from_str(json).ok())
        .collect()
}

fn stamp(record: &TransactionRecord) -> std::result::Result<Option<Stamp>, String> {
    let invalid = || {
        format!(
            "the confirmation order of transaction {} does not match its record",
            record.plan.transaction_id
        )
    };
    let mut entries = claimed(record);
    if entries.len() > 1 {
        return Err(invalid());
    }
    let Some(entry) = entries.pop() else {
        return Ok(None);
    };
    let stamp = entry.ok_or_else(invalid)?;
    match digest(record, stamp.sequence, &stamp.supersedes) {
        Ok(expected) if expected == stamp.digest => Ok(Some(stamp)),
        _ => Err(invalid()),
    }
}

/// The verified sequence number of a confirmed record, `None` for one
/// confirmed by a build without them.
pub fn confirmation_sequence(
    record: &TransactionRecord,
) -> std::result::Result<Option<u64>, String> {
    Ok(stamp(record)?.map(|stamp| stamp.sequence))
}

/// The highest sequence number any record claims, 0 when none does.
pub fn newest_confirmation_sequence(records: &[TransactionRecord]) -> u64 {
    records
        .iter()
        .flat_map(claimed)
        .flatten()
        .map(|stamp| stamp.sequence)
        .max()
        .unwrap_or(0)
}

/// The transaction confirmed last, `None` when none is confirmed; the reason
/// when that cannot be told.
pub fn latest_confirmed(
    records: &[TransactionRecord],
) -> std::result::Result<Option<&TransactionRecord>, String> {
    let mut stamped = Vec::new();
    let mut unstamped = Vec::new();
    for record in records
        .iter()
        .filter(|record| record.state == TransactionState::Confirmed)
    {
        match stamp(record)? {
            Some(stamp) => stamped.push((stamp, record)),
            None => unstamped.push(record),
        }
    }
    stamped.sort_by_key(|(stamp, _)| stamp.sequence);
    let Some((latest, record)) = stamped.pop() else {
        return match unstamped.as_slice() {
            [] => Ok(None),
            [only] => Ok(Some(only)),
            _ => Err("cannot determine the latest confirmed transaction: several were confirmed by a build that did not record their order; apply and confirm the policy again".into()),
        };
    };
    if stamped
        .last()
        .is_some_and(|(other, _)| other.sequence == latest.sequence)
    {
        return Err(format!(
            "cannot determine the latest confirmed transaction: two have confirmation sequence {}",
            latest.sequence
        ));
    }
    if let Some(newer) = unstamped
        .iter()
        .find(|other| !latest.supersedes.contains(&other.plan.transaction_id))
    {
        return Err(format!(
            "cannot determine the latest confirmed transaction: {} was confirmed without an order, so it may be newer than {}; apply and confirm the policy again",
            newer.plan.transaction_id, record.plan.transaction_id
        ));
    }
    Ok(Some(record))
}

/// Saves `record`, awaiting confirmation until now, as confirmed, stamped
/// with the next sequence number. The caller holds the transaction lock.
/// This is `confirm`'s write; public so that tests of its readers build
/// records exactly as it does.
pub fn save_confirmed<S: TransactionStore + ?Sized>(
    store: &S,
    record: &mut TransactionRecord,
) -> Result<()> {
    let records = store.list()?;
    let sequence = newest_confirmation_sequence(&records).saturating_add(1);
    let supersedes = records
        .iter()
        .filter(|other| {
            other.state == TransactionState::Confirmed
                && other.plan.transaction_id != record.plan.transaction_id
                && claimed(other).is_empty()
        })
        .map(|other| other.plan.transaction_id.clone())
        .collect::<Vec<_>>();
    let digest = digest(record, sequence, &supersedes)?;
    let stamp = serde_json::to_string(&Stamp {
        sequence,
        supersedes,
        digest,
    })
    .map_err(|error| TransactionError::Store(error.to_string()))?;
    record.progress.push(format!("{PREFIX}{stamp}"));
    store.save_if_state(record, TransactionState::Confirmation)
}
