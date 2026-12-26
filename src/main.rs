use std::env;
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use pallog::auth::purge_expired_passcode_ip_attempts;
use pallog::bootstrap::bootstrap_initial_admin;
use pallog::config::DatabaseConfig;
use pallog::db::{backup_database, connect_and_migrate, database_paths_match, restore_database};
use pallog::notifications::{SmtpAuth, run_shift_reminder_job};
use pallog::web::create_router_with_trusted_proxy_cidrs_and_smtp_auth;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    match arguments.as_slice() {
        [] => run_server().await,
        [command, args @ ..] if command == "bootstrap-admin" => {
            let (staff_id, name) = parse_bootstrap_admin_args(args)
                .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
            let database_config = DatabaseConfig::from_env()?;
            database_config.prepare_parent_directory()?;
            let pool = connect_and_migrate(database_config.path()).await?;
            let passcode = bootstrap_initial_admin(&pool, &staff_id, &name).await?;
            println!("Initial administrator created.");
            println!("Staff ID: {staff_id}");
            println!("Name: {name}");
            println!("One-time passcode: {passcode}");
            println!("Save this code now; it cannot be shown again.");
            pool.close().await;
            Ok(())
        }
        [command, args @ ..] if command == "backup" => {
            let target = parse_backup_args(args)
                .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
            let database_config = DatabaseConfig::from_env()?;
            let report = backup_database(database_config.path(), &target).await?;
            println!("Verified SQLite backup created.");
            println!("Path: {target}");
            println!("Integrity check: {}", report.integrity_check);
            println!("Foreign-key check: {}", report.foreign_key_check);
            println!(
                "Migrations: {}/{}",
                report.migrations.applied_count, report.migrations.expected_count
            );
            println!("Bytes: {}", report.bytes);
            for table_count in report.table_counts {
                println!("{} rows: {}", table_count.table, table_count.rows);
            }
            Ok(())
        }
        [command, args @ ..] if command == "restore" => {
            let (backup, target) = parse_restore_args(args)
                .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
            let database_config = DatabaseConfig::from_env()?;
            if database_paths_match(database_config.path(), &target)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "restore target must be isolated from the configured live database",
                )
                .into());
            }
            let report = restore_database(&backup, &target).await?;
            println!("Verified isolated restore created.");
            println!("Backup: {backup}");
            println!("Target: {target}");
            println!("Integrity check: {}", report.integrity_check);
            println!("Foreign-key check: {}", report.foreign_key_check);
            println!(
                "Migrations: {}/{}",
                report.migrations.applied_count, report.migrations.expected_count
            );
            println!("Source bytes: {}", report.source_bytes);
            println!("Restored bytes: {}", report.restored_bytes);
            for table_count in report.table_counts {
                println!("{} rows: {}", table_count.table, table_count.rows);
            }
            Ok(())
        }
        [argument] if argument == "--help" || argument == "help" => {
            println!(
                "PalLog Rust\n  pallog                                               Start the web server\n  pallog bootstrap-admin --staff-id ID --name NAME\n  pallog backup --output PATH                          Create and verify a SQLite snapshot\n  pallog restore --input BACKUP --target ISOLATED_PATH Restore and verify into an isolated path"
            );
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown command; run with --help for usage",
        )
        .into()),
    }
}

fn parse_backup_args(args: &[String]) -> Result<String, &'static str> {
    match args {
        [flag, path]
            if flag == "--output" && !path.trim().is_empty() && !path.starts_with("--") =>
        {
            Ok(path.clone())
        }
        _ => Err("usage: pallog backup --output PATH"),
    }
}

fn parse_restore_args(args: &[String]) -> Result<(String, String), &'static str> {
    match args {
        [input_flag, backup, target_flag, target]
            if input_flag == "--input"
                && target_flag == "--target"
                && !backup.trim().is_empty()
                && !target.trim().is_empty()
                && !backup.starts_with("--")
                && !target.starts_with("--") =>
        {
            Ok((backup.clone(), target.clone()))
        }
        _ => Err("usage: pallog restore --input BACKUP --target ISOLATED_PATH"),
    }
}

fn parse_bootstrap_admin_args(args: &[String]) -> Result<(String, String), &'static str> {
    if args.len() != 4 {
        return Err("usage: pallog bootstrap-admin --staff-id ID --name NAME");
    }
    let mut staff_id = None;
    let mut name = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        let value = args[index + 1].as_str();
        if value.starts_with("--") {
            return Err("bootstrap options require values");
        }
        match flag {
            "--staff-id" if staff_id.is_none() => staff_id = Some(value.to_owned()),
            "--name" if name.is_none() => name = Some(value.to_owned()),
            "--staff-id" | "--name" => return Err("bootstrap option was repeated"),
            _ => return Err("unknown bootstrap option"),
        }
        index += 2;
    }
    match (staff_id, name) {
        (Some(staff_id), Some(name)) => Ok((staff_id, name)),
        _ => Err("usage: pallog bootstrap-admin --staff-id ID --name NAME"),
    }
}

async fn run_server() -> Result<(), Box<dyn Error>> {
    let bind_address = env::var("PALLOG_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:3000".to_owned())
        .parse::<SocketAddr>()?;
    let database_config = DatabaseConfig::from_env()?;
    let trusted_proxy_cidrs = env::var("PALLOG_TRUSTED_PROXY_CIDRS").unwrap_or_default();
    database_config.prepare_parent_directory()?;
    let pool = connect_and_migrate(database_config.path()).await?;

    let cleanup_pool = pool.clone();
    tokio::spawn(async move {
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        loop {
            cleanup.tick().await;
            if purge_expired_passcode_ip_attempts(&cleanup_pool)
                .await
                .is_err()
            {
                eprintln!("Passcode rate-limit cleanup failed");
            }
        }
    });

    let smtp_auth = SmtpAuth::from_env();
    let listener = TcpListener::bind(bind_address).await?;
    eprintln!("PalLog Rust listening on {}", listener.local_addr()?);
    let reminder_pool = pool.clone();
    let reminder_auth = smtp_auth.clone();
    let router = create_router_with_trusted_proxy_cidrs_and_smtp_auth(
        pool,
        &trusted_proxy_cidrs,
        smtp_auth,
    )?;
    tokio::spawn(async move {
        let mut reminders = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            reminders.tick().await;
            match run_shift_reminder_job(&reminder_pool, &reminder_auth).await {
                Ok(report)
                    if report.attempted > 0
                        || report.failed > 0
                        || report.stalled > 0
                        || (report.pending > 0 && !report.smtp_ready) =>
                {
                    eprintln!(
                        "Shift reminder job: month={:?}, eligible={}, attempted={}, sent={}, failed={}, pending={}, stalled={}, smtp_ready={}",
                        report.target_month,
                        report.eligible,
                        report.attempted,
                        report.sent,
                        report.failed,
                        report.pending,
                        report.stalled,
                        report.smtp_ready
                    );
                }
                Ok(_) => {}
                Err(error) => eprintln!("Shift reminder job failed: {error}"),
            }
        }
    });
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
