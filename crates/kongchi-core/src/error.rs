use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("failed to parse configuration: {0}")]
    ConfigParse(toml::de::Error),

    #[error("failed to serialize configuration: {0}")]
    ConfigSerialize(toml::ser::Error),
}
