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

/// Maps a MySQL driver error number and SQLSTATE code into a [`DbError`].
///
/// - `1062` (duplicate key) and `1451` (cannot delete/update parent row, FK referenced) -> `Conflict`
/// - `1452` (cannot add/update child row, missing FK target) and `1048` (column cannot be null) -> `Invalid`
pub fn classify_mysql_error(number: u16, sqlstate: &str, msg: String) -> DbError {
    match number {
        1062 | 1451 => DbError::Conflict(msg),
        1452 | 1048 => DbError::Invalid(msg),
        _ if sqlstate == "23000" => DbError::Invalid(msg),
        _ => DbError::Internal(msg),
    }
}

impl From<sqlx::Error> for DbError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => DbError::NotFound("row not found".to_string()),
            sqlx::Error::Database(db_err) => {
                let code = db_err.code().unwrap_or_default().to_string();
                let msg = db_err.message().to_string();
                if let Some(mysql_err) = db_err.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                {
                    classify_mysql_error(mysql_err.number(), &code, msg)
                } else if code == "1062" || msg.contains("Duplicate entry") {
                    DbError::Conflict(msg)
                } else if code == "23000" {
                    DbError::Invalid(msg)
                } else {
                    DbError::Internal(msg)
                }
            }
            other => DbError::Internal(other.to_string()),
        }
    }
}
