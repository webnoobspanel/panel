// One error type for the whole panel. `Http` and `Validation` messages are
// written for the user and shown to them; `Internal` is logged and never shown.

#[derive(Debug)]
pub enum Error {
    Http { status: u16, message: String, code: Option<&'static str> },
    Validation(String),
    Internal(String),
}

pub type Res<T> = Result<T, Error>;

impl Error {
    pub fn new(status: u16, message: impl Into<String>) -> Error {
        Error::Http { status, message: message.into(), code: None }
    }

    /// Status for the web UI. The API reports validation errors as 422 instead.
    pub fn status(&self) -> u16 {
        match self {
            Error::Http { status, .. } => *status,
            Error::Validation(_) => 400,
            Error::Internal(_) => 500,
        }
    }

    /// The message, if it is safe to show.
    pub fn exposed(&self) -> Option<&str> {
        match self {
            Error::Http { message, .. } | Error::Validation(message) => Some(message),
            Error::Internal(_) => None,
        }
    }
}

pub fn http<T>(status: u16, message: impl Into<String>) -> Res<T> {
    Err(Error::new(status, message))
}

pub fn invalid<T>(message: impl Into<String>) -> Res<T> {
    Err(Error::Validation(message.into()))
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Internal(format!("sqlite: {e}"))
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Internal(format!("io: {e}"))
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Internal(format!("json: {e}"))
    }
}
