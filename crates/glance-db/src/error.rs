use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("database internal error: {0}")]
    Internal(String),
}

impl From<sqlx::Error> for DbError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => DbError::NotFound("row not found".to_string()),
            sqlx::Error::Database(db_err) => {
                let code = db_err.code().unwrap_or_default();
                let msg = db_err.message().to_string();
                if code == "23000" || code == "1062" || msg.contains("Duplicate entry") {
                    DbError::Conflict(msg)
                } else {
                    DbError::Internal(msg)
                }
            }
            other => DbError::Internal(other.to_string()),
        }
    }
}
