use std::error::Error;
use std::fmt::{Display, Formatter};

use chrono_tz::Tz;

/// Errors produced when an opaque domain identifier is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainIdError {
    Empty,
}

impl Display for DomainIdError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("domain identifier cannot be empty"),
        }
    }
}

impl Error for DomainIdError {}

/// Errors produced when a store timezone is not an explicit IANA timezone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreTimezoneError {
    Invalid,
}

impl Display for StoreTimezoneError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("store timezone must be a valid IANA timezone"),
        }
    }
}

impl Error for StoreTimezoneError {}

/// A store's explicit IANA timezone. It retains the supplied identifier without normalization.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreTimezone(String);

impl StoreTimezone {
    pub fn parse(value: &str) -> Result<Self, StoreTimezoneError> {
        if value.is_empty()
            || value.trim() != value
            || value.len() > 128
            || value.parse::<Tz>().is_err()
        {
            return Err(StoreTimezoneError::Invalid);
        }

        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Stable identity for one person shared across all stores.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StaffId(String);

impl TryFrom<String> for StaffId {
    type Error = DomainIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.trim().is_empty() {
            return Err(DomainIdError::Empty);
        }

        Ok(Self(value))
    }
}

impl StaffId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Stable identity for one store.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreId(String);

impl TryFrom<String> for StoreId {
    type Error = DomainIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.trim().is_empty() {
            return Err(DomainIdError::Empty);
        }

        Ok(Self(value))
    }
}

impl StoreId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Associates one shared staff identity with one store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaffStoreMembership {
    staff_id: StaffId,
    store_id: StoreId,
}

impl StaffStoreMembership {
    pub fn new(staff_id: StaffId, store_id: StoreId) -> Self {
        Self { staff_id, store_id }
    }

    pub fn staff_id(&self) -> &StaffId {
        &self.staff_id
    }

    pub fn store_id(&self) -> &StoreId {
        &self.store_id
    }
}
