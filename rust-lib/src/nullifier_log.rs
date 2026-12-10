use std::collections::HashMap;
use std::sync::Mutex;

pub(crate) enum RecordOutcome {
    Fresh,
    Duplicate,
    Collision {
        prior_x: [u8; 32],
        prior_y: [u8; 32],
    },
    BelowFloor,
}

type Shares = ([u8; 32], [u8; 32]);
type EpochBucket = HashMap<[u8; 32], Shares>;

#[derive(Default)]
struct RegistryLog {
    prune_floor: u64,
    epochs: HashMap<u64, EpochBucket>,
}

static LOG: Mutex<Option<HashMap<(String, u64), RegistryLog>>> = Mutex::new(None);

pub(crate) fn record_verified(
    registry: &str,
    epoch_size_sec: u64,
    epoch: u64,
    nullifier: [u8; 32],
    share_x: [u8; 32],
    share_y: [u8; 32],
    retain_floor: u64,
) -> RecordOutcome {
    let mut guard = crate::util::lock(&LOG);
    let log = guard.get_or_insert_with(HashMap::new);
    let state = log
        .entry((registry.to_string(), epoch_size_sec))
        .or_default();
    let highest_pruned_plus_one = state
        .epochs
        .keys()
        .copied()
        .filter(|&e| e < retain_floor)
        .map(|e| e.saturating_add(1))
        .max();
    if let Some(h) = highest_pruned_plus_one {
        state.prune_floor = state.prune_floor.max(retain_floor.min(h));
    }
    state.epochs.retain(|&e, _| e >= state.prune_floor);
    if epoch < state.prune_floor {
        return RecordOutcome::BelowFloor;
    }
    let bucket = state.epochs.entry(epoch).or_default();
    match bucket.get(&nullifier).copied() {
        None => {
            bucket.insert(nullifier, (share_x, share_y));
            RecordOutcome::Fresh
        }
        Some((prior_x, _)) if prior_x == share_x => RecordOutcome::Duplicate,
        Some((prior_x, prior_y)) => RecordOutcome::Collision { prior_x, prior_y },
    }
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    *crate::util::lock(&LOG) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    const REG: &str = "logos:local:d";
    const EPOCH_SEC: u64 = 600;

    #[test]
    fn fresh_then_duplicate_then_collision() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let n = [0xa1u8; 32];
        let (x1, y1) = ([0x11u8; 32], [0x21u8; 32]);
        let (x2, y2) = ([0x12u8; 32], [0x22u8; 32]);

        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 0),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 0),
            RecordOutcome::Duplicate
        ));
        match record_verified(REG, EPOCH_SEC, 100, n, x2, y2, 0) {
            RecordOutcome::Collision { prior_x, prior_y } => {
                assert_eq!(prior_x, x1);
                assert_eq!(prior_y, y1);
            }
            _ => panic!("expected collision carrying the prior share"),
        }
    }

    #[test]
    fn prunes_below_retain_floor() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let n = [0xb2u8; 32];
        let (x1, y1) = ([0x31u8; 32], [0x41u8; 32]);

        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 0),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 102, n, x1, y1, 101),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 0),
            RecordOutcome::BelowFloor
        ));
    }

    #[test]
    fn prune_is_per_registry() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let slow = "logos:local:d";
        let fast = "logos:local:m";
        let n = [0xc3u8; 32];
        let (x1, y1) = ([0x51u8; 32], [0x61u8; 32]);

        assert!(matches!(
            record_verified(slow, 600, 2_980_000, n, x1, y1, 2_979_999),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(fast, 10, 178_800_000, n, x1, y1, 178_799_997),
            RecordOutcome::Fresh
        ));
        assert!(
            matches!(
                record_verified(slow, 600, 2_980_000, n, x1, y1, 2_979_999),
                RecordOutcome::Duplicate
            ),
            "the fast registry's prune floor emptied the slow registry's log"
        );
    }

    #[test]
    fn widened_gap_never_resurrects_pruned_epoch() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let n = [0xd4u8; 32];
        let (x1, y1) = ([0x71u8; 32], [0x81u8; 32]);
        let (x2, y2) = ([0x72u8; 32], [0x82u8; 32]);

        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 99),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 102, n, x1, y1, 101),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x2, y2, 95),
            RecordOutcome::BelowFloor
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 101, n, x1, y1, 95),
            RecordOutcome::Fresh
        ));
    }

    #[test]
    fn log_is_isolated_by_epoch_size_sec() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let n = [0xe5u8; 32];
        let (x1, y1) = ([0x91u8; 32], [0xa1u8; 32]);

        assert!(matches!(
            record_verified(REG, 600, 100, n, x1, y1, 99),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, 10, 6_000, n, x1, y1, 5_997),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, 600, 100, n, x1, y1, 99),
            RecordOutcome::Duplicate
        ));
    }

    #[test]
    fn forward_clock_spike_does_not_brick_normal_epochs() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let n = [0xf6u8; 32];
        let (x1, y1) = ([0xa1u8; 32], [0xb1u8; 32]);

        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 99),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 1_000_000, n, x1, y1, 999_999),
            RecordOutcome::Fresh
        ));
        assert!(
            matches!(
                record_verified(REG, EPOCH_SEC, 101, n, x1, y1, 100),
                RecordOutcome::Fresh
            ),
            "a forward clock spike must not brick subsequent normal epochs"
        );
        assert!(
            matches!(
                record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 95),
                RecordOutcome::BelowFloor
            ),
            "pruned epoch 100 must remain rejected after the clock returns"
        );
    }

    #[test]
    fn forward_clock_spike_on_empty_log_leaves_floor_at_zero() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let n = [0xf7u8; 32];
        let (x1, y1) = ([0xa2u8; 32], [0xb2u8; 32]);

        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 1_000_000, n, x1, y1, 999_999),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 99),
            RecordOutcome::Fresh
        ));
    }

    #[test]
    fn two_forward_spikes_do_not_drag_floor_to_spiked_clock() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_for_test();
        let n = [0xf8u8; 32];
        let (x1, y1) = ([0xa3u8; 32], [0xb3u8; 32]);

        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 100, n, x1, y1, 99),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 1_000_000, n, x1, y1, 999_999),
            RecordOutcome::Fresh
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 1_000_000, n, x1, y1, 999_999),
            RecordOutcome::Duplicate
        ));
        assert!(matches!(
            record_verified(REG, EPOCH_SEC, 102, n, x1, y1, 101),
            RecordOutcome::Fresh
        ));
    }
}
