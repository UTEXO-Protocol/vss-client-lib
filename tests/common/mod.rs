use futures_executor::block_on;
use vss_client_lib::backup::*;
use vss_client_lib::*;

pub const FP: &str = "73c5da0a";

pub fn backup<'a>(
    store: &'a dyn KvStore,
    encryption_key: &'a [u8; 32],
    network: &str,
) -> Backup<'a> {
    Backup {
        store,
        key: backup_key(FP, network),
        fingerprint: FP,
        encryption_key,
    }
}

/// One upload as a platform runs it: prepare, save, commit, save.
pub fn upload(b: &Backup, payload: &[u8], state: &mut TargetState) -> Result<i64, Error> {
    let up = block_on(b.prepare(payload, state.clone()))?;
    *state = up.state().clone();
    let version = block_on(up.commit())?;
    state.version = Some(version);
    state.attempts.clear();
    Ok(version)
}
