use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Bucket {
    count: usize,
    window_start: Instant,
}

pub struct RateLimiter {
    max_per_min: usize,
    max_daily_search: usize,
    minute_buckets: Mutex<HashMap<String, Bucket>>,
    daily_search_buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    pub fn new(max_per_min: usize, max_daily_search: usize) -> Self {
        Self {
            max_per_min,
            max_daily_search,
            minute_buckets: Mutex::new(HashMap::new()),
            daily_search_buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow_minute(&self, ip: &str) -> bool {
        if self.max_per_min == 0 {
            return true;
        }
        Self::check_bucket(&self.minute_buckets, ip, self.max_per_min, Duration::from_secs(60))
    }

    pub fn allow_daily_search(&self, ip: &str) -> bool {
        if self.max_daily_search == 0 {
            return true;
        }
        Self::check_bucket(
            &self.daily_search_buckets,
            ip,
            self.max_daily_search,
            Duration::from_secs(86_400),
        )
    }

    fn check_bucket(
        map: &Mutex<HashMap<String, Bucket>>,
        key: &str,
        limit: usize,
        window: Duration,
    ) -> bool {
        let mut guard = map.lock().unwrap();
        let now = Instant::now();
        if guard.len() > 10_000 {
            guard.retain(|_, b| now.duration_since(b.window_start) < window);
        }
        let entry = guard.entry(key.to_string()).or_insert(Bucket {
            count: 0,
            window_start: now,
        });
        if now.duration_since(entry.window_start) >= window {
            entry.count = 0;
            entry.window_start = now;
        }
        if entry.count >= limit {
            return false;
        }
        entry.count += 1;
        true
    }
}
