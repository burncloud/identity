use std::time::{SystemTime, UNIX_EPOCH};

use kernel::model::UnixMillis;
use kernel::ports::Clock;

use crate::StoreError;

/// 操作系统时钟。`now` 是 UTC Unix 毫秒。
///
/// 纪元之前或毫秒超出 `u64` 时返回 `UnixMillis::new(u64::MAX)`。发 key 时该值放不进 `BIGINT`，得到 [`StoreError::ClockOutOfRange`]。
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixMillis {
        unix_millis(SystemTime::now()).unwrap_or(UnixMillis::new(u64::MAX))
    }
}

fn unix_millis(time: SystemTime) -> Result<UnixMillis, StoreError> {
    let since_epoch = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::ClockOutOfRange)?;
    let millis = u64::try_from(since_epoch.as_millis()).map_err(|_| StoreError::ClockOutOfRange)?;
    Ok(UnixMillis::new(millis))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use kernel::ports::Clock;

    use super::{unix_millis, SystemClock};

    #[test]
    fn out_of_range_maps_to_the_store_error() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        let later = UNIX_EPOCH.checked_add(Duration::from_secs(u64::MAX / 1_000 + 1));
        assert!(unix_millis(before).is_err());
        assert!(unix_millis(later.expect("span")).is_err());
        assert!(SystemClock.now().0 > 1_700_000_000_000);
    }
}
