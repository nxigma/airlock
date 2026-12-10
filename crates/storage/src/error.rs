use domain::EmptyActor;
use thiserror::Error;

/// Errors produced by the storage layer.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("corrupt {0} column in stored row")]
    CorruptRow(&'static str),
    #[error("event not found: {0}")]
    NotFound(String),
    #[error(transparent)]
    InvalidActor(#[from] EmptyActor),
}
