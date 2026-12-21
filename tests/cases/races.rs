//! Port of Go's test/e2e/concurrency_test.go. Every race runs to completion
//! and reports its counts; the group fails at the end if any assertion failed.
use crate::support::{
    Topology,
    api::{
        Api, ORIGINAL_PASSWORD, Replicas, Reply, at_once, bearer, expect, expect_pair, spin,
        unique_email,
    },
    cluster::Cluster,
};
use serde_json::json;
use std::time::Duration;
use tokio::sync::oneshot;

const PARALLEL: usize = 12;
const ROUNDS: usize = 15;

pub async fn cases(cluster: &Cluster, topology: Topology) {
    let replicas = Replicas::start(cluster, topology).await;
    let api = &replicas.api;
    let mut failures = Vec::new();
    parallel_refresh(api).await;
    failures.extend(replay_race(api).await);
    failures.extend(logout_race(api).await);
    failures.extend(password_change_race(api).await);
    parallel_registration(api).await;
    replicas.stop(cluster).await;
    assert!(
        failures.is_empty(),
        "race failures:\n{}",
        failures.join("\n")
    );
    println!(
        "races [{}]: parallel refresh, replay, logout, password change and registration passed",
        topology.name()
    );
}

fn summary(reply: &Reply) -> String {
    format!("{} {:?}", reply.status, reply.code)
}

async fn parallel_refresh(api: &Api) {
    let pair = api.register(&unique_email(), ORIGINAL_PASSWORD).await;
    let replies = at_once(PARALLEL, |i| {
        let (api, raw) = (api.clone(), pair.refresh_token.clone());
        async move { api.refresh(i, &raw).await }
    })
    .await;
    let (mut winners, mut losers, mut successor) = (0, 0, String::new());
    for r in &replies {
        if r.status == 200 {
            winners += 1;
            successor = expect_pair(r, 200).refresh_token;
        } else {
            expect(r, 401, "AUTH_REFRESH_REUSED");
            losers += 1;
        }
    }
    assert_eq!((winners, losers), (1, 11), "refresh wins/reuse");
    expect(
        &api.refresh(1, &successor).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
    println!("races: {PARALLEL} refreshes: {winners} win, {losers} reuse, successor revoked");
}

async fn replay_race(api: &Api) -> Vec<String> {
    let email = unique_email();
    api.register(&email, ORIGINAL_PASSWORD).await;
    let (mut wins, mut escaped, mut failures) = (0, 0, Vec::new());
    for round in 0..ROUNDS {
        let stolen = api.login(&email, ORIGINAL_PASSWORD).await.refresh_token;
        let current = expect_pair(&api.refresh(0, &stolen).await, 200).refresh_token;
        let replies = at_once(2, |i| {
            let (api, raw) = (
                api.clone(),
                if i == 0 {
                    current.clone()
                } else {
                    stolen.clone()
                },
            );
            async move { api.refresh(i, &raw).await }
        })
        .await;
        expect(&replies[1], 401, "AUTH_REFRESH_REUSED");
        if replies[0].status == 200 {
            wins += 1;
            let successor = expect_pair(&replies[0], 200).refresh_token;
            let r = api.refresh(1, &successor).await;
            if (r.status, r.code.as_str()) != (401, "AUTH_REFRESH_REUSED") {
                escaped += 1;
                failures.push(format!(
                    "replay round {round}: successor escaped replay: {}",
                    summary(&r)
                ));
            }
        } else {
            expect(&replies[0], 401, "AUTH_REFRESH_REUSED");
        }
    }
    println!(
        "races: {ROUNDS} replay-vs-rotation rounds; {wins} rotations won, {escaped} successors escaped revocation"
    );
    failures
}

async fn logout_race(api: &Api) -> Vec<String> {
    let email = unique_email();
    api.register(&email, ORIGINAL_PASSWORD).await;
    let (mut wins, mut escaped, mut failures) = (0, 0, Vec::new());
    for round in 0..ROUNDS {
        let raw = api.login(&email, ORIGINAL_PASSWORD).await.refresh_token;
        let replies = at_once(2, |i| {
            let (api, raw) = (api.clone(), raw.clone());
            async move {
                if i == 0 {
                    return api.refresh(i, &raw).await;
                }
                // Logout is cheaper than rotation and would otherwise always
                // win; a growing head start for the rotation makes some rounds
                // hit the window that matters.
                spin(Duration::from_micros((round % 8) as u64 * 400)).await;
                api.logout(i, &raw).await
            }
        })
        .await;
        expect(&replies[1], 204, "");
        if replies[0].status == 200 {
            wins += 1;
            let successor = expect_pair(&replies[0], 200).refresh_token;
            let r = api.refresh(1, &successor).await;
            if (r.status, r.code.as_str()) != (401, "AUTH_REFRESH_REUSED") {
                escaped += 1;
                failures.push(format!(
                    "logout round {round}: successor escaped logout: {}",
                    summary(&r)
                ));
            }
        } else {
            expect(&replies[0], 401, "AUTH_REFRESH_REUSED");
        }
    }
    println!(
        "races: {ROUNDS} logout-vs-rotation rounds; {wins} rotations won, {escaped} successors escaped revocation"
    );
    if wins == 0 {
        failures
            .push("logout: no rotation won, so the race this test is about never happened".into());
    }
    failures
}

async fn password_change_race(api: &Api) -> Vec<String> {
    let email = unique_email();
    let mut password = ORIGINAL_PASSWORD.to_owned();
    api.register(&email, &password).await;
    let (mut total, mut escaped, mut failures) = (0, 0, Vec::new());
    for round in 0..ROUNDS {
        let pair = api.login(&email, &password).await;
        let (stop, mut stopped) = oneshot::channel::<()>();
        let (started, first) = oneshot::channel::<()>();
        // Complete one rotation before the password change starts, then keep
        // rotating back to back until it finishes.
        let chain = tokio::spawn({
            let (api, mut latest) = (api.clone(), pair.clone());
            async move {
                let mut started = Some(started);
                let mut rotations = 0;
                let failure = loop {
                    if started.is_none() && stopped.try_recv().is_ok() {
                        break None;
                    }
                    let r = api.refresh(1, &latest.refresh_token).await;
                    if r.status != 200 {
                        break Some(r);
                    }
                    latest = r.pair.expect("token pair");
                    rotations += 1;
                    if let Some(started) = started.take() {
                        let _ = started.send(());
                    }
                };
                (latest, rotations, failure)
            }
        });
        let _ = first.await;
        let next = format!("password-{round}-correct-horse");
        let change = api.change_password(&pair, &password, &next).await;
        let _ = stop.send(());
        let (latest, rotations, chain_failure) = chain.await.unwrap();
        let fresh = expect_pair(&change, 200);
        if let Some(r) = chain_failure
            && (r.status, r.code.as_str()) != (401, "AUTH_REFRESH_INVALID")
        {
            failures.push(format!(
                "password round {round}: refresh chain failed unexpectedly: {}",
                summary(&r)
            ));
        }
        let r = api.refresh(1, &latest.refresh_token).await;
        if (r.status, r.code.as_str()) != (401, "AUTH_REFRESH_INVALID") {
            escaped += 1;
            failures.push(format!(
                "password round {round}: refresh chain survived password change: {}",
                summary(&r)
            ));
        }
        let r = api.check_bearer(&bearer(&latest)).await;
        if (r.status, r.code.as_str()) != (401, "AUTH_TOKEN_INVALID") {
            failures.push(format!(
                "password round {round}: old access token survived: {}",
                summary(&r)
            ));
        }
        api.expect_bearer(&bearer(&fresh), "").await;
        total += rotations;
        password = next;
    }
    println!(
        "races: {ROUNDS} password-change-vs-refresh rounds; {total} rotations, {escaped} refresh chains escaped invalidation"
    );
    failures
}

async fn parallel_registration(api: &Api) {
    let email = unique_email();
    let replies = at_once(PARALLEL, |i| {
        let api = api.clone();
        let body = json!({"email": email, "password": ORIGINAL_PASSWORD, "name": "Racer"});
        async move { api.post(i, "/v1/auth/register", body, "").await }
    })
    .await;
    let (mut winners, mut conflicts) = (0, 0);
    for r in &replies {
        if r.status == 201 {
            winners += 1;
            expect_pair(r, 201);
        } else {
            expect(r, 409, "AUTH_EMAIL_TAKEN");
            conflicts += 1;
        }
    }
    assert_eq!((winners, conflicts), (1, 11), "register wins/conflicts");
    println!("races: {PARALLEL} registrations: {winners} win, {conflicts} conflicts");
}
