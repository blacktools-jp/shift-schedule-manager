use pallog::domain::{DomainIdError, StaffId, StaffStoreMembership, StoreId, StoreTimezone};

#[test]
fn staff_id_round_trips_opaque_value() {
    let id = StaffId::try_from("S001".to_owned()).expect("non-empty staff ID is valid");

    assert_eq!(id.as_str(), "S001");
}

#[test]
fn store_id_round_trips_opaque_value() {
    let id = StoreId::try_from("ST-01".to_owned()).expect("non-empty store ID is valid");

    assert_eq!(id.as_str(), "ST-01");
}

#[test]
fn staff_id_rejects_empty_and_whitespace_only_values() {
    for value in ["", "   "] {
        assert_eq!(
            StaffId::try_from(value.to_owned()),
            Err(DomainIdError::Empty)
        );
    }
}

#[test]
fn store_id_rejects_empty_and_whitespace_only_values() {
    for value in ["", "   "] {
        assert_eq!(
            StoreId::try_from(value.to_owned()),
            Err(DomainIdError::Empty)
        );
    }
}

#[test]
fn identifiers_preserve_whitespace_and_case_without_normalization() {
    let staff_id = StaffId::try_from(" AbC ".to_owned()).expect("non-empty staff ID is valid");
    let store_id = StoreId::try_from(" AbC ".to_owned()).expect("non-empty store ID is valid");

    assert_eq!(staff_id.as_str(), " AbC ");
    assert_eq!(store_id.as_str(), " AbC ");
}

#[test]
fn one_global_staff_id_can_be_associated_with_two_stores() {
    let staff_id = StaffId::try_from("S001".to_owned()).expect("non-empty staff ID is valid");
    let first = StoreId::try_from("ST-01".to_owned()).expect("non-empty store ID is valid");
    let second = StoreId::try_from("ST-02".to_owned()).expect("non-empty store ID is valid");
    let first_membership = StaffStoreMembership::new(staff_id.clone(), first);
    let second_membership = StaffStoreMembership::new(staff_id, second);

    assert_eq!(first_membership.staff_id().as_str(), "S001");
    assert_eq!(first_membership.store_id().as_str(), "ST-01");
    assert_eq!(second_membership.staff_id().as_str(), "S001");
    assert_eq!(second_membership.store_id().as_str(), "ST-02");
}

#[test]
fn store_timezone_accepts_valid_iana_names_without_normalizing_them() {
    for value in ["Asia/Tokyo", "America/Los_Angeles", "UTC"] {
        let timezone = StoreTimezone::parse(value).expect("valid IANA timezone should parse");
        assert_eq!(timezone.as_str(), value);
    }
}

#[test]
fn store_timezone_rejects_blank_padded_invalid_and_oversized_values() {
    for value in ["", "   ", " Asia/Tokyo ", "Not/AZone"] {
        assert!(StoreTimezone::parse(value).is_err(), "accepted {value:?}");
    }
    assert!(StoreTimezone::parse(&"A".repeat(129)).is_err());
}
