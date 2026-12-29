// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! Axum server setup for Chain8:Regulatory - state binding and routes.

use crate::handlers::{self, AppState};
use axum::routing::{get, post};

/// Build the regulatory service state from the shell core.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let config = crate::config::RegulatoryConfig::from_env();
    let workload_registry = match sentin8::auth::workload_registry::WorkloadMap::boot_load(
        "chain8:regulatory",
    )
    .await
    {
        Ok(map) => map,
        Err(error) => {
            tracing::warn!(%error, "regulatory: workload registry unavailable at boot - certificate fallback fails closed");
            sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("chain8:regulatory")
        }
    };
    Ok(AppState {
        config: std::sync::Arc::new(config),
        pool: core.pool.clone(),
        policy: core.admin.policy.clone(),
        workload_registry,
    })
}

/// Add regulatory routes onto the shell router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    router
        .route("/v1/health", get(handlers::health))
        .route(
            "/v1/filings/{period}/generate",
            post(handlers::generate_filing),
        )
        .route(
            "/v1/complaints",
            get(handlers::list_complaints).post(handlers::create_complaint),
        )
        .route(
            "/v1/complaints/{id}/resolve",
            post(handlers::resolve_complaint),
        )
        .route(
            "/v1/policies",
            get(handlers::list_policies).post(handlers::publish_policy),
        )
        .route("/v1/filings/{id}/submit", post(handlers::submit_filing))
        .route(
            "/v1/incidents",
            get(handlers::list_incidents).post(handlers::create_incident),
        )
        .route(
            "/v1/changes",
            get(handlers::list_changes).post(handlers::create_change),
        )
        .route(
            "/v1/records",
            get(handlers::list_records).post(handlers::create_record),
        )
        .route("/v1/records/{id}/hold", post(handlers::set_record_hold))
        .route("/v1/internal/schedules/run", post(handlers::run_schedule))
        // ── Operator surface (SDUI, DESIGN.md §4) ─────────────────────
        .route("/v1/admin/ui/{*page}", get(crate::admin_ui::get_admin_ui))
        .route("/v1/admin/overview", get(crate::admin_ui::admin_overview))
        .route(
            "/v1/admin/filings",
            get(crate::admin_ui::admin_filings).post(crate::admin_ui::admin_generate_filing),
        )
        .route(
            "/v1/admin/filings/{id}/submit",
            post(crate::admin_ui::admin_submit_filing),
        )
        .route(
            "/v1/admin/incidents",
            get(crate::admin_ui::admin_incidents).post(crate::admin_ui::admin_create_incident),
        )
        .route(
            "/v1/admin/changes",
            get(crate::admin_ui::admin_changes).post(crate::admin_ui::admin_create_change),
        )
        .route(
            "/v1/admin/complaints",
            get(crate::admin_ui::admin_complaints).post(crate::admin_ui::admin_create_complaint),
        )
        .route(
            "/v1/admin/policies",
            get(crate::admin_ui::admin_policies).post(crate::admin_ui::admin_publish_policy),
        )
        .route(
            "/v1/admin/records",
            get(crate::admin_ui::admin_records).post(crate::admin_ui::admin_create_record),
        )
        .route(
            "/v1/admin/records/{id}/hold",
            post(crate::admin_ui::admin_hold_record),
        )
        .route(
            "/v1/admin/records/{id}/release",
            post(crate::admin_ui::admin_release_record),
        )
        .route(
            "/v1/admin/registry/jurisdictions",
            get(crate::admin_ui::admin_registry_jurisdictions),
        )
        .route(
            "/v1/admin/registry/rule-profiles",
            get(crate::admin_ui::admin_registry_rule_profiles),
        )
        .route(
            "/v1/admin/registry/seed",
            post(crate::admin_ui::admin_seed_registry),
        )
        .route("/v1/admin/settings", get(crate::admin_ui::admin_settings))
}
