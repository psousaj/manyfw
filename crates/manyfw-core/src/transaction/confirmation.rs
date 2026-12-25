//! The order of confirmations (#68). "Latest confirmed" decides what is
//! restored at boot, so it never rests on a clock or a file time: `confirm`
//! stamps each record, under the transaction lock, with the next sequence
//! number. The stamp is a `progress` entry bound by a digest to the record's
//! identity, checkpoint, and post-Apply fingerprint.
//!
//! Records confirmed by earlier builds have no stamp, and a damaged stamp
//! (altered, unreadable, or doubled) says nothing. A stamp names the confirmed
//! records of both kinds that existed when it was made: they were confirmed
//! before it, so they are older. Anything that cannot be ordered this way is
//! refused; a new confirmation then names it.

use super::*;

const PREFIX: &str = "confirmation-v1:";

#[derive(Serialize, Deserialize)]
struct Stamp {
    sequence: u64,
    /// The confirmed records without a valid stamp when this one was made,
    /// which it is therefore newer than.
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

/// A record with a confirmation stamp that is not `Confirmed`.
fn stamped_elsewhere(record: &TransactionRecord) -> bool {
    record.state != TransactionState::Confirmed && !claimed(record).is_empty()
}

/// The transaction confirmed last, `None` when none is confirmed; the reason
/// when that cannot be told. Only a valid stamp selects: a record without one
/// is used when it is the only confirmed one and undamaged, or is passed over
/// when the selected stamp names it.
pub fn latest_confirmed(
    records: &[TransactionRecord],
) -> std::result::Result<Option<&TransactionRecord>, String> {
    const REMEDY: &str = "apply and confirm the policy again";
    let mut stamped = Vec::new();
    // With the reason, for a record whose stamp is damaged.
    let mut unordered = Vec::new();
    for record in records
        .iter()
        .filter(|record| record.state == TransactionState::Confirmed)
    {
        match stamp(record) {
            Ok(Some(stamp)) => stamped.push((stamp, record)),
            Ok(None) => unordered.push((record, None)),
            Err(damage) => unordered.push((record, Some(damage))),
        }
    }
    stamped.sort_by_key(|(stamp, _)| stamp.sequence);
    // Only `confirm` stamps, as it makes a record `Confirmed`, and nothing
    // moves it on: another state is an altered record, which may be the newest.
    if let Some(altered) = records
        .iter()
        .filter(|record| stamped_elsewhere(record))
        .find(|altered| {
            stamped
                .last()
                .is_none_or(|(latest, _)| !latest.supersedes.contains(&altered.plan.transaction_id))
        })
    {
        return Err(format!(
            "cannot determine the latest confirmed transaction: {} carries a confirmation order but is recorded as {:?}; {REMEDY}",
            altered.plan.transaction_id, altered.state
        ));
    }
    let Some((latest, record)) = stamped.pop() else {
        if let Some(damage) = unordered.iter().find_map(|(_, damage)| damage.as_ref()) {
            return Err(format!(
                "cannot determine the latest confirmed transaction: {damage}; {REMEDY}"
            ));
        }
        return match unordered.as_slice() {
            [] => Ok(None),
            [(only, _)] => Ok(Some(only)),
            _ => Err(format!(
                "cannot determine the latest confirmed transaction: several were confirmed by a build that did not record their order; {REMEDY}"
            )),
        };
    };
    if stamped
        .last()
        .is_some_and(|(other, _)| other.sequence == latest.sequence)
    {
        return Err(format!(
            "cannot determine the latest confirmed transaction: two have confirmation sequence {}; {REMEDY}",
            latest.sequence
        ));
    }
    let selected = &record.plan.transaction_id;
    // Possible only when a damaged record was restored to its valid form: the
    // confirmation that saw it damaged is the newer one, whatever the numbers.
    if let Some((_, newer)) = stamped
        .iter()
        .find(|(other, _)| other.supersedes.contains(selected))
    {
        return Err(format!(
            "cannot determine the latest confirmed transaction: {} was confirmed after {selected}, which has the higher sequence; {REMEDY}",
            newer.plan.transaction_id
        ));
    }
    if let Some((other, damage)) = unordered
        .iter()
        .find(|(other, _)| !latest.supersedes.contains(&other.plan.transaction_id))
    {
        let other = damage.clone().unwrap_or_else(|| {
            format!(
                "{} was confirmed without an order",
                other.plan.transaction_id
            )
        });
        return Err(format!(
            "cannot determine the latest confirmed transaction: {other}, so it may be newer than {selected}; {REMEDY}"
        ));
    }
    Ok(Some(record))
}

/// The confirmed records with a damaged stamp that [`latest_confirmed`] passes
/// over because a later confirmation names them, for reporting.
pub fn superseded_damaged_confirmations(records: &[TransactionRecord]) -> Vec<String> {
    if !matches!(latest_confirmed(records), Ok(Some(_))) {
        return Vec::new();
    }
    records
        .iter()
        .filter(|record| {
            stamped_elsewhere(record)
                || (record.state == TransactionState::Confirmed && stamp(record).is_err())
        })
        .map(|record| record.plan.transaction_id.clone())
        .collect()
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
    // Above every number claimed, valid or not, so that a damaged record
    // restored later does not tie with or outrank this one.
    let newest = newest_confirmation_sequence(&records);
    let sequence = newest.checked_add(1).ok_or_else(|| {
        let holder = records
            .iter()
            .find(|other| newest_confirmation_sequence(std::slice::from_ref(*other)) == newest)
            .map_or("unknown", |other| other.plan.transaction_id.as_str());
        TransactionError::Store(format!(
            "no confirmation sequence is left: transaction {holder} claims {newest}; move its record out of the recovery storage"
        ))
    })?;
    let supersedes = records
        .iter()
        .filter(|other| {
            other.plan.transaction_id != record.plan.transaction_id
                && (stamped_elsewhere(other)
                    || (other.state == TransactionState::Confirmed
                        && !matches!(stamp(other), Ok(Some(_)))))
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
    // The boot of the Apply (confirmation is refused in any other): in a
    // later one, the link indexes the plan bound prove nothing.
    super::correlation::bind_apply_boot(record)?;
    record.progress.push(format!("{PREFIX}{stamp}"));
    store.save_if_state(record, TransactionState::Confirmation)
}
