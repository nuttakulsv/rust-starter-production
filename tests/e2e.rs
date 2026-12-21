#[path = "cases/durability.rs"]
mod durability;
#[path = "cases/limits.rs"]
mod limits;
#[path = "cases/observability.rs"]
mod observability;
#[path = "cases/postgres.rs"]
mod postgres;
#[path = "cases/races.rs"]
mod races;
#[path = "cases/security.rs"]
mod security;
#[path = "cases/sessions.rs"]
mod sessions;
#[path = "cases/shutdown.rs"]
mod shutdown;
#[path = "cases/split.rs"]
mod split;
mod support;
#[path = "cases/wire.rs"]
mod wire;

const GROUPS: [&str; 11] = [
    "bootstrap",
    "postgres",
    "sessions",
    "durability",
    "races",
    "wire",
    "security",
    "limits",
    "split",
    "observability",
    "shutdown",
];

use std::{io::Write, process::ExitCode, time::Duration};
use support::Topology;

fn topology(name: Option<&str>) -> Topology {
    match name {
        Some("all") => Topology::All,
        Some("split") => Topology::Split,
        _ => panic!("--topology expects all or split"),
    }
}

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
    // The public groups run against both, as Go's forPublicTargets.
    let mut topologies = vec![Topology::All, Topology::Split];
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--group" => group = args.next(),
            _ if arg.starts_with("--group=") => group = Some(arg["--group=".len()..].into()),
            "--topology" => topologies = vec![topology(args.next().as_deref())],
            _ if arg.starts_with("--topology=") => {
                topologies = vec![topology(Some(&arg["--topology=".len()..]))];
            }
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
    let all = topologies.contains(&Topology::All);
    let selected = |name: &str| group.as_deref().is_none_or(|g| g == name);
    let runtime = rust_starter_production::app::runtime().unwrap();
    runtime.block_on(async {
        let mut cluster = support::cluster::Cluster::start().await;
        for &topology in &topologies {
            let only = |name: &str, only: Topology| topology == only && selected(name);
            if only("bootstrap", Topology::All) {
                wire::bootstrap(&cluster).await;
            }
            if selected("sessions") {
                sessions::cases(&cluster, topology).await;
            }
            if only("durability", Topology::All) {
                durability::cases(&cluster).await;
            }
            if selected("races") {
                races::cases(&cluster, topology).await;
            }
            if selected("wire") {
                wire::cases(&cluster, topology).await;
            }
            if selected("security") {
                security::cases(&cluster, topology).await;
            }
            if selected("limits") {
                limits::cases(&cluster, topology).await;
            }
            if only("split", Topology::Split) {
                split::cases(&cluster).await;
            }
            if selected("observability") {
                observability::cases(&cluster, topology).await;
            }
            if only("shutdown", Topology::All) {
                shutdown::cases(&cluster).await;
            }
        }
        // Last: it stops and restarts the cluster.
        if all && selected("postgres") {
            postgres::cases(&mut cluster).await;
        }
        cluster.stop().await;
    });
    runtime.shutdown_timeout(Duration::from_secs(2));
    if all && selected("postgres") {
        postgres::parent_death();
    }
    ExitCode::SUCCESS
}
