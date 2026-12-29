//! One fetch per key at a time, however many checks wait for it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

type Slot<T> = Arc<tokio::sync::Mutex<Option<T>>>;

/// Runs one future per key at a time; who arrives while it runs takes its
/// result, a failure included. A key is held only while someone uses it.
#[derive(Debug)]
pub(super) struct SingleFlight<T> {
    slots: Mutex<HashMap<String, Slot<T>>>,
}

impl<T> Default for SingleFlight<T> {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
        }
    }
}

/// A caller's hold on a slot. The last one to leave, by return or by
/// cancellation, removes the key.
struct Seat<'a, T> {
    flights: &'a SingleFlight<T>,
    key: &'a str,
    slot: Slot<T>,
}

impl<T> Drop for Seat<'_, T> {
    fn drop(&mut self) {
        let mut slots = self.flights.lock();
        // The map's and this seat's.
        if Arc::strong_count(&self.slot) == 2 {
            slots.remove(self.key);
        }
    }
}

impl<T: Clone> SingleFlight<T> {
    pub(super) async fn run(&self, key: &str, fetch: impl Future<Output = T>) -> T {
        let seat = Seat {
            flights: self,
            key,
            slot: self.lock().entry(key.to_string()).or_default().clone(),
        };
        let mut result = match seat.slot.try_lock() {
            Ok(result) => result,
            Err(_) => {
                let result = seat.slot.lock().await;
                // `None`: the caller that was fetching was cancelled.
                if let Some(result) = result.as_ref() {
                    return result.clone();
                }
                result
            }
        };
        let fetched = fetch.await;
        *result = Some(fetched.clone());
        fetched
    }
}

impl<T> SingleFlight<T> {
    /// Whether a fetch of `key` is running.
    pub(super) fn running(&self, key: &str) -> bool {
        self.lock()
            .get(key)
            .is_some_and(|slot| slot.try_lock().is_err())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Slot<T>>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Semaphore;

    #[tokio::test]
    async fn waiters_share_one_result_and_the_key_is_released() {
        let flights = Arc::new(SingleFlight::<usize>::default());
        let fetches = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let start = || {
            let (flights, fetches, gate) = (flights.clone(), fetches.clone(), gate.clone());
            tokio::spawn(async move {
                let fetch = async {
                    let _permit = gate.acquire().await;
                    fetches.fetch_add(1, Ordering::SeqCst) + 1
                };
                flights.run("k", fetch).await
            })
        };
        let first = start();
        tokio::task::yield_now().await;
        assert!(flights.running("k"));
        let waiters: Vec<_> = (0..10).map(|_| start()).collect();
        tokio::task::yield_now().await;
        // A cancelled fetch passes on to one waiter.
        first.abort();
        assert!(first.await.is_err());
        gate.add_permits(1);
        for waiter in waiters {
            assert_eq!(waiter.await.unwrap(), 1);
        }
        assert!(!flights.running("k"));
        assert!(flights.lock().is_empty());
        // A later caller fetches again.
        assert_eq!(start().await.unwrap(), 2);
        assert!(flights.lock().is_empty());
    }
}
