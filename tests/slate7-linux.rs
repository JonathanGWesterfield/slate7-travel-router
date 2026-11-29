//! Run portable process cases with Cargo. Run the isolated network cases with
//! scripts/slate7-linux-fixtures.sh from a disposable Linux VM.

#[path = "fixtures/slate7_process.rs"]
mod process;
#[path = "fixtures/slate7_router.rs"]
mod router;
