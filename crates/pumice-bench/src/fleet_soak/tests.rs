//! Integration test verifying `run_fleet_soak` under concurrent churn, drain, and TTL reaping.

use super::{FleetSoakConfig, run_fleet_soak};

#[tokio::test]
async fn fleet_soak_passes_with_zero_orphans_under_drain_and_ttl_reap() {
    let report = run_fleet_soak(FleetSoakConfig {
        hosts: 3,
        concurrency: 6,
        iterations_per_worker: 8,
        ttl_reap_count: 3,
        drain_cycles: 2,
    })
    .await
    .expect("fleet_soak should complete");

    assert!(report.passed, "expected passed=true, got {report:?}");
    assert_eq!(report.completed_iterations, 48);
    assert_eq!(report.failed_iterations, 0);
    assert_eq!(report.orphan_sandboxes, 0);
    assert_eq!(report.leaked_host_tokens, 0);
    assert_eq!(report.active_leases_remaining, 0);
    assert_eq!(report.reaped_leases, 3);
    assert_eq!(report.drain_cycles_completed, 2);
}
