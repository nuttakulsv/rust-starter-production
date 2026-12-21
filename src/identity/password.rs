//! Argon2id password hashing behind a bounded gate.
use super::Failure;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use unicode_normalization::UnicodeNormalization;

const SALT_SIZE: usize = 16;
const HASH_SIZE: usize = 32;
const HASH_PREFIX: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

fn argon2() -> Argon2<'static> {
    let params = Params::new(19456, 2, 1, Some(HASH_SIZE)).expect("fixed Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Limits concurrent hashes (about 19 MiB each) to `H` active slots plus a
/// queue of `2H` waiters that wait at most 100 ms.
pub struct HashGate {
    pub(super) active: Arc<Semaphore>,
    pub(super) waiting: Semaphore,
    capacity: usize,
    rejected: AtomicU64,
}

impl HashGate {
    pub fn new(concurrency: usize) -> Self {
        Self {
            active: Arc::new(Semaphore::new(concurrency)),
            waiting: Semaphore::new(2 * concurrency),
            capacity: concurrency,
            rejected: AtomicU64::new(0),
        }
    }

    /// Active hashes and queued waiters.
    pub fn load(&self) -> (usize, usize) {
        (
            self.capacity - self.active.available_permits(),
            2 * self.capacity - self.waiting.available_permits(),
        )
    }

    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    async fn acquire(&self) -> Result<OwnedSemaphorePermit, Failure> {
        if let Ok(permit) = self.active.clone().try_acquire_owned() {
            return Ok(permit);
        }
        // Dropping this future (a cancelled request) returns the ticket.
        let Ok(_ticket) = self.waiting.try_acquire() else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(Failure::HashCapacity);
        };
        match tokio::time::timeout(
            Duration::from_millis(100),
            self.active.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            _ => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                Err(Failure::HashCapacity)
            }
        }
    }

    /// Runs `work` on the blocking pool. The permit moves into the closure, so
    /// a dropped request cannot free the slot of a hash that is still running.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Failure> {
        let permit = self.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| Failure::Internal)
    }

    pub async fn hash(&self, password: &str) -> Result<String, Failure> {
        let password: String = password.nfkc().collect();
        let mut salt = [0u8; SALT_SIZE];
        getrandom::fill(&mut salt).map_err(|_| Failure::Internal)?;
        self.run(move || argon2().hash_password_with_salt(password.as_bytes(), &salt))
            .await?
            .map(|hash| hash.to_string())
            .map_err(|_| Failure::Internal)
    }

    /// A malformed or differently parameterised hash is a mismatch, rejected
    /// before Argon2 allocates its memory.
    pub async fn verify(&self, password: &str, stored: &str) -> Result<bool, Failure> {
        if !well_formed(stored) {
            return Ok(false);
        }
        let password: String = password.nfkc().collect();
        let stored = stored.to_owned();
        // The library verifier compares the outputs in constant time.
        self.run(move || {
            argon2()
                .verify_password(password.as_bytes(), stored.as_str())
                .is_ok()
        })
        .await
    }
}

fn well_formed(stored: &str) -> bool {
    let decodes = |text: &str, size: usize| {
        text.len() == (4 * size).div_ceil(3)
            && STANDARD_NO_PAD
                .decode(text)
                .is_ok_and(|bytes| bytes.len() == size)
    };
    stored
        .strip_prefix(HASH_PREFIX)
        .and_then(|rest| rest.split_once('$'))
        .is_some_and(|(salt, hash)| decodes(salt, SALT_SIZE) && decodes(hash, HASH_SIZE))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated with Spring Security 7.2.1 Argon2PasswordEncoder(16,32,1,19456,2),
    // after java.text.Normalizer NFKC (copied from Go's password_test.go).
    const SPRING_THAI: &str = "$argon2id$v=19$m=19456,t=2,p=1$203IWeTejUhGbKmlTp/J4Q$aA+KABJPXA0agIpZJC0ZAaqVc3hg0Q0U2HK8eUuFTo4";
    const SPRING_LONG_THAI: &str = "$argon2id$v=19$m=19456,t=2,p=1$W1A62oroSwuw4I8WJAZhVA$2GVGp8HjugYmCRLRA2FEAmOKh49W1qxtHxz791jfBtg";

    #[tokio::test]
    async fn spring_fixtures_and_round_trip() {
        let gate = HashGate::new(1);
        let changed = SPRING_THAI.replace("m=19456", "m=99999");
        let long = "ก".repeat(40);
        let long_wrong = "ก".repeat(39) + "ข";
        for (password, hash, want) in [
            ("รหัส\u{0e33}ผ่าน", SPRING_THAI, true),
            ("รหัส\u{0e4d}\u{0e32}ผ่าน", SPRING_THAI, true),
            ("รหัส\u{0e4d}\u{0e32}ผ่า", SPRING_THAI, false),
            (&long, SPRING_LONG_THAI, true),
            (&long_wrong, SPRING_LONG_THAI, false),
            ("x", "not-a-hash", false),
            ("x", "$argon2id$broken", false),
            ("x", &changed, false),
        ] {
            assert_eq!(gate.verify(password, hash).await, Ok(want), "{hash}");
        }
        let a = gate.hash("รหัส\u{0e33}ผ่าน").await.unwrap();
        let b = gate.hash("รหัส\u{0e33}ผ่าน").await.unwrap();
        assert!(a.starts_with(HASH_PREFIX) && well_formed(&a));
        assert_ne!(a, b, "salt was not randomised");
        assert_eq!(gate.verify("รหัส\u{0e4d}\u{0e32}ผ่าน", &a).await, Ok(true));
        assert_eq!(gate.load(), (0, 0));
    }

    async fn wait_until(gate: &HashGate, load: (usize, usize)) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while gate.load() != load {
            assert!(
                tokio::time::Instant::now() < deadline,
                "load {:?}, want {load:?}",
                gate.load()
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn gate_capacity_cancellation_and_recovery() {
        let gate = Arc::new(HashGate::new(1));
        let enqueue = |gate: &Arc<HashGate>| {
            let gate = gate.clone();
            tokio::spawn(async move { gate.acquire().await.map(drop) })
        };
        let held = gate.acquire().await.unwrap();
        let first = enqueue(&gate);
        wait_until(&gate, (1, 1)).await;
        let second = enqueue(&gate);
        wait_until(&gate, (1, 2)).await;
        assert_eq!(
            gate.acquire().await.unwrap_err(),
            Failure::HashCapacity,
            "full"
        );
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        wait_until(&gate, (1, 1)).await;
        let third = enqueue(&gate);
        assert_eq!(second.await.unwrap(), Err(Failure::HashCapacity), "timeout");
        assert_eq!(third.await.unwrap(), Err(Failure::HashCapacity), "timeout");
        assert_eq!(gate.load(), (1, 0), "rejection lost capacity");
        drop(held);

        // A dropped request leaves its running hash holding the slot.
        let running = tokio::spawn({
            let gate = gate.clone();
            async move { gate.hash("correct-horse-battery").await }
        });
        wait_until(&gate, (1, 0)).await;
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert_eq!(gate.load(), (1, 0), "running hash lost its slot");
        wait_until(&gate, (0, 0)).await;

        let held = gate.acquire().await.unwrap();
        let waiter = enqueue(&gate);
        wait_until(&gate, (1, 1)).await;
        drop(held);
        assert_eq!(waiter.await.unwrap(), Ok(()), "waiter did not recover");
        assert_eq!(gate.rejected(), 3);
        assert_eq!(gate.load(), (0, 0), "gate leaked capacity");
    }
}
