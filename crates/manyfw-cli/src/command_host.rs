//! What `apply` and `confirm` take from the host, so that their wiring (the
//! lockout checks of ADR-0007 section 2 among it) runs in tests as it ships.

use crate::lockout::Surroundings;
use crate::nft_apply::NftBackend;
use crate::observe::{LiveSources, ObserveSources};
use manyfw_core::backend::ObservedFirewallRule;
use manyfw_core::transaction::{FileStore, Result as TxResult, TransactionBackend};
use std::sync::Arc;

pub(crate) trait CommandHost {
    type Backend: TransactionBackend;
    fn require_apply_ready(&self) -> TxResult<()>;
    fn observe_sources(&self) -> Box<dyn ObserveSources + '_>;
    fn backend(&self) -> Self::Backend;
    fn live_foreign_rules(&self) -> TxResult<Vec<ObservedFirewallRule>>;
    fn transaction_fingerprint(&self) -> TxResult<String>;
    fn surroundings(&self) -> Arc<dyn Surroundings + Send + Sync>;
    fn prepare_recovery_storage(&self) -> TxResult<()>;
    fn store(&self) -> FileStore;
}

pub(crate) struct Live;

impl CommandHost for Live {
    type Backend = NftBackend;

    fn require_apply_ready(&self) -> TxResult<()> {
        NftBackend::require_apply_ready()
    }

    fn observe_sources(&self) -> Box<dyn ObserveSources + '_> {
        Box::new(LiveSources::new())
    }

    fn backend(&self) -> NftBackend {
        NftBackend
    }

    fn live_foreign_rules(&self) -> TxResult<Vec<ObservedFirewallRule>> {
        NftBackend.live_foreign_rules()
    }

    fn transaction_fingerprint(&self) -> TxResult<String> {
        NftBackend.transaction_fingerprint()
    }

    fn surroundings(&self) -> Arc<dyn Surroundings + Send + Sync> {
        Arc::new(crate::lockout::Host)
    }

    fn prepare_recovery_storage(&self) -> TxResult<()> {
        NftBackend::prepare_recovery_storage()
    }

    fn store(&self) -> FileStore {
        FileStore::new("/var/lib/manyfw/transactions")
    }
}
