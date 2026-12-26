use sqlx::{FromRow, QueryBuilder, Sqlite, SqliteConnection};

const STAFF_ID_BATCH_SIZE: usize = 500;

#[derive(Debug, FromRow, PartialEq, Eq)]
pub(crate) struct ActiveConfirmedShift {
    pub(crate) shift_id: String,
    pub(crate) store_id: String,
    pub(crate) staff_id: String,
    pub(crate) shift_date: String,
    pub(crate) start_time: String,
    pub(crate) end_time: String,
    pub(crate) timezone: Option<String>,
}

pub(crate) async fn load_active_confirmed_shifts(
    connection: &mut SqliteConnection,
    staff_id: &str,
) -> Result<Vec<ActiveConfirmedShift>, sqlx::Error> {
    sqlx::query_as::<_, ActiveConfirmedShift>(
        "SELECT shift.shift_id, shift.store_id, shift.staff_id, shift.shift_date, shift.start_time, shift.end_time, store.timezone AS timezone FROM confirmed_shifts AS shift LEFT JOIN stores AS store ON store.store_id = shift.store_id WHERE shift.staff_id = ? AND shift.status = 'confirmed' ORDER BY shift.shift_date, shift.start_time, shift.store_id, shift.shift_id",
    )
    .bind(staff_id)
    .fetch_all(&mut *connection)
    .await
}

pub(crate) async fn load_active_confirmed_shifts_for_staff_ids(
    connection: &mut SqliteConnection,
    staff_ids: &[String],
) -> Result<Vec<ActiveConfirmedShift>, sqlx::Error> {
    let mut shifts = Vec::new();
    for staff_id_batch in staff_ids.chunks(STAFF_ID_BATCH_SIZE) {
        let mut query_builder = QueryBuilder::<Sqlite>::new(
            "SELECT shift.shift_id, shift.store_id, shift.staff_id, shift.shift_date, shift.start_time, shift.end_time, store.timezone AS timezone FROM confirmed_shifts AS shift LEFT JOIN stores AS store ON store.store_id = shift.store_id WHERE shift.status = 'confirmed' AND shift.staff_id IN (",
        );
        let mut separated = query_builder.separated(", ");
        for staff_id in staff_id_batch {
            separated.push_bind(staff_id);
        }
        separated
            .push_unseparated(
                ") ORDER BY shift.staff_id, shift.shift_date, shift.start_time, shift.store_id, shift.shift_id",
            );
        shifts.extend(
            query_builder
                .build_query_as::<ActiveConfirmedShift>()
                .fetch_all(&mut *connection)
                .await?,
        );
    }
    Ok(shifts)
}

#[cfg(test)]
mod tests {
    use sqlx::sqlite::SqlitePoolOptions;

    use super::{
        ActiveConfirmedShift, load_active_confirmed_shifts,
        load_active_confirmed_shifts_for_staff_ids,
    };

    #[tokio::test]
    async fn load_active_confirmed_shifts_finds_all_stores_and_excludes_cancelled_rows() {
        // Arrange
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("SQLite test database should connect");
        sqlx::query("CREATE TABLE stores (store_id TEXT PRIMARY KEY, timezone TEXT NOT NULL)")
            .execute(&pool)
            .await
            .expect("store test table should be created");
        sqlx::query(
            "INSERT INTO stores (store_id, timezone) VALUES ('ST-01', 'Asia/Tokyo'), ('ST-02', 'Asia/Tokyo'), ('ST-03', 'Asia/Tokyo'), ('ST-04', 'Asia/Tokyo'), ('ST-05', 'Asia/Tokyo')",
        )
        .execute(&pool)
        .await
        .expect("store timezones should be inserted");
        sqlx::query(
            "CREATE TABLE confirmed_shifts (shift_id TEXT PRIMARY KEY, store_id TEXT NOT NULL, staff_id TEXT NOT NULL, shift_date TEXT NOT NULL, start_time TEXT NOT NULL, end_time TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('confirmed', 'cancelled')))",
        )
        .execute(&pool)
        .await
        .expect("confirmed shift test table should be created");
        sqlx::query(
            "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-1', 'ST-01', 'S-001', '2025-03-01', '09:00', '12:00', 'confirmed'), ('SH-2', 'ST-02', 'S-001', '2025-03-02', '10:00', '13:00', 'confirmed'), ('SH-3', 'ST-03', 'S-001', '2025-03-03', '11:00', '14:00', 'cancelled'), ('SH-4', 'ST-04', 'S-002', '2025-03-01', '12:00', '15:00', 'confirmed'), ('SH-5', 'ST-05', 'S-BATCH-498', '2025-03-05', '09:00', '10:00', 'confirmed')",
        )
        .execute(&pool)
        .await
        .expect("confirmed shift fixtures should be inserted");
        let mut connection = pool
            .acquire()
            .await
            .expect("SQLite test connection should be acquired");

        // Act
        let result = load_active_confirmed_shifts(&mut connection, "S-001").await;

        // Assert
        let shifts = result.expect("active shift query should succeed");
        assert_eq!(
            shifts,
            vec![
                ActiveConfirmedShift {
                    shift_id: "SH-1".to_owned(),
                    store_id: "ST-01".to_owned(),
                    staff_id: "S-001".to_owned(),
                    shift_date: "2025-03-01".to_owned(),
                    start_time: "09:00".to_owned(),
                    end_time: "12:00".to_owned(),
                    timezone: Some("Asia/Tokyo".to_owned()),
                },
                ActiveConfirmedShift {
                    shift_id: "SH-2".to_owned(),
                    store_id: "ST-02".to_owned(),
                    staff_id: "S-001".to_owned(),
                    shift_date: "2025-03-02".to_owned(),
                    start_time: "10:00".to_owned(),
                    end_time: "13:00".to_owned(),
                    timezone: Some("Asia/Tokyo".to_owned()),
                },
            ],
            "the lookup must return every confirmed shift across stores for this staff member only"
        );

        // The bounded batch query must include each requested staff member and skip cancelled rows.
        let mut staff_ids = vec!["S-001".to_owned(), "S-002".to_owned()];
        staff_ids.extend((0..499).map(|index| format!("S-BATCH-{index:03}")));
        let batched_shifts =
            load_active_confirmed_shifts_for_staff_ids(&mut connection, &staff_ids)
                .await
                .expect("batched active shift query should succeed");
        assert_eq!(
            batched_shifts,
            vec![
                ActiveConfirmedShift {
                    shift_id: "SH-1".to_owned(),
                    store_id: "ST-01".to_owned(),
                    staff_id: "S-001".to_owned(),
                    shift_date: "2025-03-01".to_owned(),
                    start_time: "09:00".to_owned(),
                    end_time: "12:00".to_owned(),
                    timezone: Some("Asia/Tokyo".to_owned()),
                },
                ActiveConfirmedShift {
                    shift_id: "SH-2".to_owned(),
                    store_id: "ST-02".to_owned(),
                    staff_id: "S-001".to_owned(),
                    shift_date: "2025-03-02".to_owned(),
                    start_time: "10:00".to_owned(),
                    end_time: "13:00".to_owned(),
                    timezone: Some("Asia/Tokyo".to_owned()),
                },
                ActiveConfirmedShift {
                    shift_id: "SH-4".to_owned(),
                    store_id: "ST-04".to_owned(),
                    staff_id: "S-002".to_owned(),
                    shift_date: "2025-03-01".to_owned(),
                    start_time: "12:00".to_owned(),
                    end_time: "15:00".to_owned(),
                    timezone: Some("Asia/Tokyo".to_owned()),
                },
                ActiveConfirmedShift {
                    shift_id: "SH-5".to_owned(),
                    store_id: "ST-05".to_owned(),
                    staff_id: "S-BATCH-498".to_owned(),
                    shift_date: "2025-03-05".to_owned(),
                    start_time: "09:00".to_owned(),
                    end_time: "10:00".to_owned(),
                    timezone: Some("Asia/Tokyo".to_owned()),
                },
            ],
            "bounded queries must return active rows in every staff-ID chunk and no unrequested rows"
        );
        drop(connection);
        pool.close().await;
    }
}
