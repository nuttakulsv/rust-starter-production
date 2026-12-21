#[path = "cases/durability.rs"]
mod durability;
#[path = "cases/limits.rs"]
mod limits;
#[path = "cases/postgres.rs"]
mod postgres;
#[path = "cases/races.rs"]
mod races;
#[path = "cases/security.rs"]
mod security;
#[path = "cases/sessions.rs"]
mod sessions;
mod support;
#[path = "cases/wire.rs"]
mod wire;

const GROUPS: [&str; 8] = [
    "bootstrap",
    "postgres",
    "sessions",
    "durability",
    "races",
    "wire",
    "security",
    "limits",
];

use std::{io::Write, process::ExitCode, time::Duration};

fn main() -> ExitCode {
    if let Some(result) = localpg::dispatch_supervisor() {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    let mut args = std::env::args().skip(1);
    let mut group = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--group" => group = args.next(),
            _ if arg.starts_with("--group=") => group = Some(arg["--group=".len()..].into()),
            "--topology" => assert_eq!(args.next().as_deref(), Some("all")),
            "--topology=all" => (),
            "--parent-death-child" => {
                let pg = localpg::Postgres::start(args.next().expect("cluster directory")).unwrap();
                let runtime = rust_starter_production::app::runtime().unwrap();
                runtime.block_on(async {
                    support::cluster::pool(&pg.url("postgres"))
                        .await
                        .close()
                        .await;
                });
                println!("{}", pg.port());
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            }
            "--list" => {
                println!("{}", GROUPS.join("\n"));
                return ExitCode::SUCCESS;
            }
            _ => panic!("unknown harness argument"),
        }
    }
    assert!(
        group.as_deref().is_none_or(|g| GROUPS.contains(&g)),
        "unknown group"
    );
    let selected = |name: &str| group.as_deref().is_none_or(|g| g == name);
    let runtime = rust_starter_production::app::runtime().unwrap();
    runtime.block_on(async {
        let mut cluster = support::cluster::Cluster::start().await;
        if selected("bootstrap") {
            wire::bootstrap(&cluster).await;
        }
        if selected("sessions") {
            sessions::cases(&cluster).await;
        }
        if selected("durability") {
            durability::cases(&cluster).await;
        }
        if selected("races") {
            races::cases(&cluster).await;
        }
        if selected("wire") {
            wire::cases(&cluster).await;
        }
        if selected("security") {
            security::cases(&cluster).await;
        }
        if selected("limits") {
            limits::cases(&cluster).await;
        }
        // Last: it stops and restarts the cluster.
        if selected("postgres") {
            postgres::cases(&mut cluster).await;
        }
        cluster.stop().await;
    });
    runtime.shutdown_timeout(Duration::from_secs(2));
    if selected("postgres") {
        postgres::parent_death();
    }
    ExitCode::SUCCESS
}
