use futures_executor::block_on;
use vss_client_lib::backup::*;
use vss_client_lib::*;

/// One upload as a platform runs it: prepare, save, commit, save.
pub fn upload(b: &Backup, payload: &[u8], state: &mut TargetState) -> Result<i64, Error> {
    let up = block_on(b.prepare(payload, state.clone()))?;
    *state = up.state().clone();
    let version = block_on(up.commit())?;
    *state = TargetState {
        version: Some(version),
        attempts: vec![],
    };
    Ok(version)
}
