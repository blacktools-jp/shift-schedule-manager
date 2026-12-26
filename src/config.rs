use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt::{Display, Formatter};
use std::io;
use std::path::{Path, PathBuf};
use std::{env, fs};

const DATABASE_PATH_ENV: &str = "PALLOG_DATABASE_PATH";
const DEFAULT_DATABASE_PATH: &str = "data/pallog.sqlite3";
const RUNTIME_ENVIRONMENT_ENV: &str = "PALLOG_ENV";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeEnvironment {
    Development,
    Production,
    Unknown,
}

impl RuntimeEnvironment {
    pub(crate) fn from_env() -> Self {
        Self::from_os_value(env::var_os(RUNTIME_ENVIRONMENT_ENV))
    }

    fn from_os_value(value: Option<OsString>) -> Self {
        match value.as_deref().and_then(OsStr::to_str) {
            Some("development") => Self::Development,
            Some("production") => Self::Production,
            _ => Self::Unknown,
        }
    }

    pub(crate) fn is_development(self) -> bool {
        self == Self::Development
    }
}

/// Filesystem configuration for the SQLite database.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DatabaseConfig {
    path: PathBuf,
}

#[derive(Debug)]
pub enum DatabaseConfigError {
    EmptyPath,
}

impl Display for DatabaseConfigError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyPath => formatter.write_str("SQLite database path cannot be empty"),
        }
    }
}

impl Error for DatabaseConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::EmptyPath => None,
        }
    }
}

impl DatabaseConfig {
    /// Reads the database path from the environment, using a local default.
    pub fn from_env() -> Result<Self, DatabaseConfigError> {
        Self::from_path_value(env::var_os(DATABASE_PATH_ENV))
    }

    fn from_path_value(value: Option<OsString>) -> Result<Self, DatabaseConfigError> {
        Self::new(value.map_or_else(|| PathBuf::from(DEFAULT_DATABASE_PATH), PathBuf::from))
    }

    /// Builds config from a path, which also makes path behavior easy to test.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, DatabaseConfigError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(DatabaseConfigError::EmptyPath);
        }

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates the parent directory when the database is stored in a folder.
    pub fn prepare_parent_directory(&self) -> io::Result<()> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{DatabaseConfig, DatabaseConfigError, RuntimeEnvironment};
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn defaults_to_data_directory_when_environment_is_not_set() {
        let config = DatabaseConfig::from_path_value(None).expect("default path should be valid");

        assert_eq!(config.path(), PathBuf::from("data/pallog.sqlite3"));
    }

    #[test]
    fn accepts_an_environment_override_path() {
        let config =
            DatabaseConfig::from_path_value(Some(OsString::from("/var/lib/pallog/custom.sqlite3")))
                .expect("override path should be valid");

        assert_eq!(
            config.path(),
            PathBuf::from("/var/lib/pallog/custom.sqlite3")
        );
    }

    #[test]
    fn rejects_an_empty_database_path() {
        assert!(matches!(
            DatabaseConfig::new(""),
            Err(DatabaseConfigError::EmptyPath)
        ));
    }

    #[test]
    fn creates_a_missing_parent_directory() {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let directory =
            std::env::temp_dir().join(format!("pallog-config-test-{}-{id}", std::process::id()));
        let database_path = directory.join("nested").join("pallog.sqlite3");
        let config = DatabaseConfig::new(&database_path).expect("path should be valid");

        config
            .prepare_parent_directory()
            .expect("parent directory should be created");

        assert!(database_path.parent().expect("parent exists").is_dir());
        std::fs::remove_dir_all(directory).expect("test directory should be removable");
    }

    #[test]
    fn runtime_environment_requires_exact_explicit_values() {
        assert_eq!(
            RuntimeEnvironment::from_os_value(None),
            RuntimeEnvironment::Unknown
        );
        assert_eq!(
            RuntimeEnvironment::from_os_value(Some(OsString::from("development"))),
            RuntimeEnvironment::Development
        );
        assert_eq!(
            RuntimeEnvironment::from_os_value(Some(OsString::from("production"))),
            RuntimeEnvironment::Production
        );

        for value in ["", "Development", " production", "development ", "staging"] {
            assert_eq!(
                RuntimeEnvironment::from_os_value(Some(OsString::from(value))),
                RuntimeEnvironment::Unknown,
                "{value:?} must not enable development-only routes"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn runtime_environment_rejects_non_utf8_values() {
        use std::os::unix::ffi::OsStringExt;

        assert_eq!(
            RuntimeEnvironment::from_os_value(Some(OsString::from_vec(vec![0xff]))),
            RuntimeEnvironment::Unknown
        );
    }
}
