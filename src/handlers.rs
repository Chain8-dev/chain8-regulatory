// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! Chain8:Regulatory HTTP handlers - filings, incidents, significant
//! changes, complaints and policy records.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::auth;
use crate::config::RegulatoryConfig;
use crate::policy::Engine;

/// Shared application state bound into the shell.
#[derive(Clone)]
pub struct AppState {
    /// Regulatory configuration.
    pub config: Arc<RegulatoryConfig>,
    /// Capped PostgreSQL pool.
    pub pool: sqlx::PgPool,
    /// Shield policy engine - step 5 is the only gate.
    pub policy: Arc<Engine>,
    /// Certificate workload map for bearer-first fallback authentication.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
}

/// Liveness payload returned by `GET /v1/health`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HealthBuild {
    /// `ok` while the process is live.
    pub status: String,
    /// Service short name.
    pub service: String,
    /// Build identity.
    pub version: String,
    /// Build hash.
    pub build: String,
}

/// Filing generation request body.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FilingRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Jurisdiction identifier.
    pub jurisdiction_id: i64,
    /// Inclusive period start day.
    pub period_start: String,
    /// Inclusive period end day.
    pub period_end: String,
    /// Certified accountant evidence reference.
    pub accountant_ref: i64,
    /// Issued units counted in the period.
    pub issued: i64,
    /// Redeemed units counted in the period.
    pub redeemed: i64,
    /// Breached days counted in the period.
    pub breaches: i64,
}

/// Filing run view.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FilingView {
    /// Filing run identity.
    pub run_id: Uuid,
    /// Asset identifier.
    pub asset_id: i64,
    /// Jurisdiction identifier.
    pub jurisdiction_id: i64,
    /// Inclusive period start day.
    pub period_start: String,
    /// Inclusive period end day.
    pub period_end: String,
    /// Current state.
    pub state: String,
    /// Issued units.
    pub issued: i64,
    /// Redeemed units.
    pub redeemed: i64,
    /// Breached days.
    pub breaches: i64,
}

/// Incident notice request body.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct IncidentRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Occurrence instant.
    pub occurred_at: String,
    /// Description of the incident.
    pub description: String,
    /// Business impact.
    pub impact: Option<String>,
}

/// Significant-change notice request body.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChangeRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Jurisdiction identifier whose rule profile sets the notice window.
    #[serde(default)]
    pub jurisdiction_id: Option<i64>,
    /// Change category.
    pub category: String,
    /// Effective day.
    pub effective_day: String,
    /// Description of the change.
    pub description: String,
}

/// Complaint request body.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ComplaintRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Jurisdiction identifier whose rule profile sets the complaint clocks.
    #[serde(default)]
    pub jurisdiction_id: Option<i64>,
    /// Holder identifier.
    pub holder_id: i64,
    /// Receipt day.
    pub received_on: String,
    /// Complaint text.
    pub description: String,
}

/// Complaint view.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ComplaintView {
    /// Complaint identity.
    pub complaint_id: Uuid,
    /// Asset identifier.
    pub asset_id: i64,
    /// Receipt day.
    pub received_on: String,
    /// Acknowledgment day when set.
    pub acknowledged_on: Option<String>,
    /// Resolution day when set.
    pub resolved_on: Option<String>,
    /// Outcome text.
    pub outcome: Option<String>,
}

/// Policy publication request body.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PolicyRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Policy kind.
    pub kind: String,
    /// Policy version.
    pub version: i64,
    /// Responsible senior officer.
    pub senior_officer: String,
    /// Approved summary object in each required language.
    pub summary: Option<serde_json::Value>,
}

/// Policy view.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PolicyView {
    /// Policy identity.
    pub policy_id: Uuid,
    /// Asset identifier.
    pub asset_id: i64,
    /// Policy kind.
    pub kind: String,
    /// Policy version.
    pub version: i64,
    /// Responsible senior officer.
    pub senior_officer: String,
    /// Whether published.
    pub published: bool,
}

/// Set transaction-local tenant context on the connection.
async fn set_tenant_context(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Map a database failure to a sanitized HTTP 500.
/// Validate an ISO-8601 calendar day (`YYYY-MM-DD`) from a request field.
///
/// The filing period days bind to `$n::date`, so an unvalidated malformed value
/// surfaced as a 500 "database error" rather than a 400 naming the field.
fn parse_period_day(field: &str, value: &str) -> Result<String, (StatusCode, String)> {
    NaiveDate::parse_from_str(value.trim(), "%Y-%m-%d")
        .map(|d| d.format("%Y-%m-%d").to_string())
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                format!("{field} must be YYYY-MM-DD"),
            )
        })
}

fn err_db<E>(_: E) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
}

/// Authorize one regulatory action after identity verification.
async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
) -> Result<auth::AuthContext, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        headers,
        sentin8::shield::EvalTarget::new(action),
    )
    .await?;
    Ok(a)
}

/// Load the jurisdiction's active rule profile from `regulatory.rule_profiles`.
///
/// `rule_version` zero picks the highest version recorded for the jurisdiction.
/// A missing profile is a 404, never a silent default: a deadline window is
/// jurisdiction configuration and has no built-in fallback.
async fn load_rule_profile(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    jurisdiction_id: i64,
    rule_version: Option<i64>,
) -> Result<crate::RuleProfile, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT complaint_ack_days, complaint_resolution_days, fee_notice_days, \
                standard_change_days, data_change_days, location_change_days, \
                annual_review_months, independent_review_months, retention_months \
         FROM regulatory.rule_profiles \
         WHERE env_id = $1 AND jurisdiction_id = $2 \
           AND ($3::BIGINT IS NULL OR rule_version = $3) \
         ORDER BY rule_version DESC LIMIT 1",
    )
    .bind(env_id)
    .bind(jurisdiction_id)
    .bind(rule_version)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "no rule profile for this jurisdiction and rule version".to_string(),
        )
    })?;
    Ok(crate::RuleProfile {
        complaint_ack_days: row.get::<i32, _>("complaint_ack_days").max(0) as u32,
        complaint_resolution_days: row.get::<i32, _>("complaint_resolution_days").max(0) as u32,
        fee_notice_days: row.get::<i32, _>("fee_notice_days").max(0) as u32,
        standard_change_days: row.get::<i32, _>("standard_change_days").max(0) as u32,
        data_change_days: row.get::<i32, _>("data_change_days").max(0) as u32,
        location_change_days: row.get::<i32, _>("location_change_days").max(0) as u32,
        annual_review_months: row.get::<i32, _>("annual_review_months").max(0) as u32,
        independent_review_months: row.get::<i32, _>("independent_review_months").max(0) as u32,
        retention_months: row.get::<i32, _>("retention_months").max(0) as u32,
    })
}

/// Resolve a deadline for a clock against the jurisdiction's profile.
fn deadline_for(
    clock: crate::Clock,
    anchor: NaiveDate,
    profile: &crate::RuleProfile,
) -> Result<String, (StatusCode, String)> {
    clock
        .deadline(anchor, profile)
        .map(|day| day.format("%Y-%m-%d").to_string())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "the rule profile's date arithmetic leaves the representable range".to_string(),
            )
        })
}

/// Resolve the jurisdiction that governs an asset for a deadline lookup.
///
/// An explicit `jurisdiction_id` wins; otherwise the asset's active filing
/// obligation names it. No obligation and no explicit jurisdiction is a 400:
/// a deadline window is jurisdiction configuration and has no built-in
/// fallback.
async fn resolve_jurisdiction(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    asset_id: i64,
    requested: Option<i64>,
) -> Result<i64, (StatusCode, String)> {
    if let Some(jurisdiction) = requested {
        return Ok(jurisdiction);
    }
    sqlx::query_scalar(
        "SELECT jurisdiction_id FROM regulatory.filing_obligations \
         WHERE env_id = $1 AND asset_id = $2 AND active \
         ORDER BY rule_version DESC LIMIT 1",
    )
    .bind(env_id)
    .bind(asset_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "jurisdiction_id is required: the asset has no active filing obligation".to_string(),
        )
    })
}

/// Liveness probe for Captain.
#[utoipa::path(
    get,
    path = "/v1/health",
    responses((status = 200, description = "Liveness", body = HealthBuild)),
    tag = "meta"
)]
pub async fn health() -> Json<HealthBuild> {
    Json(HealthBuild {
        status: "ok".into(),
        service: "regulatory".into(),
        version: sentin8::build_info::id(),
        build: sentin8::build_info::build_hash().to_string(),
    })
}

/// Generate or replay a periodic filing run for a period.
#[utoipa::path(
    post,
    path = "/v1/filings/{period}/generate",
    params(("period" = String, Path, description = "Period label")),
    request_body = FilingRequest,
    responses(
        (status = 200, description = "Filing run", body = FilingView),
        (status = 403, description = "Missing chain8:regulatory:filings:write")
    ),
    security(("chain8:regulatory:filings:write" = [])),
    tag = "regulatory"
)]
pub async fn generate_filing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(_period): Path<String>,
    Json(body): Json<FilingRequest>,
) -> Result<Json<FilingView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:filings:write").await?;
    // The period days bind to `$n::date`: reject a malformed value at the
    // boundary so it is a 400 naming the field instead of a 500 from Postgres.
    let period_start = parse_period_day("period_start", &body.period_start)?;
    let period_end = parse_period_day("period_end", &body.period_end)?;
    let run_id = Uuid::new_v4();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "INSERT INTO regulatory.filing_runs \
         (env_id, run_id, asset_id, jurisdiction_id, period_start, period_end, issued, redeemed, breaches, accountant_ref) \
         VALUES ($1, $2, $3, $4, $5::date, $6::date, $7, $8, $9, $10) \
         ON CONFLICT (env_id, asset_id, jurisdiction_id, period_start, period_end) DO UPDATE SET run_id = regulatory.filing_runs.run_id \
         RETURNING run_id, asset_id, jurisdiction_id, to_char(period_start, 'YYYY-MM-DD') AS period_start, \
                   to_char(period_end, 'YYYY-MM-DD') AS period_end, state, issued, redeemed, breaches",
    )
    .bind(a.env_id())
    .bind(run_id)
    .bind(body.asset_id)
    .bind(body.jurisdiction_id)
    .bind(&period_start)
    .bind(&period_end)
    .bind(body.issued)
    .bind(body.redeemed)
    .bind(body.breaches)
    .bind(body.accountant_ref)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(FilingView {
        run_id: row.get("run_id"),
        asset_id: row.get("asset_id"),
        jurisdiction_id: row.get("jurisdiction_id"),
        period_start: row.get("period_start"),
        period_end: row.get("period_end"),
        state: row.get("state"),
        issued: row.get("issued"),
        redeemed: row.get("redeemed"),
        breaches: row.get("breaches"),
    }))
}

/// Record an incident notice without delay.
#[utoipa::path(
    post,
    path = "/v1/incidents",
    request_body = IncidentRequest,
    responses(
        (status = 200, description = "Incident recorded"),
        (status = 403, description = "Missing chain8:regulatory:incidents:write")
    ),
    security(("chain8:regulatory:incidents:write" = [])),
    tag = "regulatory"
)]
pub async fn create_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<IncidentRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:incidents:write").await?;
    let incident_id = Uuid::new_v4();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    sqlx::query(
        "INSERT INTO regulatory.incidents \
         (env_id, incident_id, asset_id, occurred_at, description, impact) \
         VALUES ($1, $2, $3, $4::timestamptz, $5, $6)",
    )
    .bind(a.env_id())
    .bind(incident_id)
    .bind(body.asset_id)
    .bind(&body.occurred_at)
    .bind(&body.description)
    .bind(body.impact.as_deref())
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        serde_json::json!({ "incident_id": incident_id, "state": "open" }),
    ))
}

/// Record a significant-change notice with its computed due day.
#[utoipa::path(
    post,
    path = "/v1/changes",
    request_body = ChangeRequest,
    responses(
        (status = 200, description = "Change recorded"),
        (status = 403, description = "Missing chain8:regulatory:changes:write")
    ),
    security(("chain8:regulatory:changes:write" = [])),
    tag = "regulatory"
)]
pub async fn create_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ChangeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:changes:write").await?;
    let change_id = Uuid::new_v4();
    let effective =
        NaiveDate::parse_from_str(body.effective_day.trim(), "%Y-%m-%d").map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "effective_day must be YYYY-MM-DD".to_string(),
            )
        })?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let jurisdiction =
        resolve_jurisdiction(&mut conn, a.env_id(), body.asset_id, body.jurisdiction_id).await?;
    let profile = load_rule_profile(&mut conn, a.env_id(), jurisdiction, None).await?;
    let clock = match body.category.trim() {
        "location-change" => crate::Clock::LocationChange,
        "data-change" => crate::Clock::DataChange,
        "fee-change" => crate::Clock::FeeNotice,
        _ => crate::Clock::StandardChange,
    };
    let due_day = deadline_for(clock, effective, &profile)?;
    sqlx::query(
        "INSERT INTO regulatory.significant_changes \
         (env_id, change_id, asset_id, category, effective_day, due_day, description) \
         VALUES ($1, $2, $3, $4, $5::date, $6::date, $7)",
    )
    .bind(a.env_id())
    .bind(change_id)
    .bind(body.asset_id)
    .bind(&body.category)
    .bind(&body.effective_day)
    .bind(&due_day)
    .bind(&body.description)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        serde_json::json!({ "change_id": change_id, "due_day": due_day, "state": "planned" }),
    ))
}

/// List complaints for the tenant.
#[utoipa::path(
    get,
    path = "/v1/complaints",
    responses(
        (status = 200, description = "Complaints", body = Vec<ComplaintView>),
        (status = 403, description = "Missing chain8:regulatory:complaints:read")
    ),
    security(("chain8:regulatory:complaints:read" = [])),
    tag = "regulatory"
)]
pub async fn list_complaints(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ComplaintView>>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:complaints:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        "SELECT complaint_id, asset_id, to_char(received_on, 'YYYY-MM-DD') AS received_on, \
                to_char(acknowledged_on, 'YYYY-MM-DD') AS acknowledged_on, \
                to_char(resolved_on, 'YYYY-MM-DD') AS resolved_on, outcome \
         FROM regulatory.complaints WHERE env_id = $1 ORDER BY received_on DESC",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|row| ComplaintView {
                complaint_id: row.get("complaint_id"),
                asset_id: row.get("asset_id"),
                received_on: row.get("received_on"),
                acknowledged_on: row.get("acknowledged_on"),
                resolved_on: row.get("resolved_on"),
                outcome: row.get("outcome"),
            })
            .collect(),
    ))
}

/// Record a complaint with its acknowledgment due from the jurisdiction profile.
#[utoipa::path(
    post,
    path = "/v1/complaints",
    request_body = ComplaintRequest,
    responses(
        (status = 200, description = "Complaint recorded", body = ComplaintView),
        (status = 403, description = "Missing chain8:regulatory:complaints:write")
    ),
    security(("chain8:regulatory:complaints:write" = [])),
    tag = "regulatory"
)]
pub async fn create_complaint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ComplaintRequest>,
) -> Result<Json<ComplaintView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:complaints:write").await?;
    let complaint_id = Uuid::new_v4();
    let received =
        NaiveDate::parse_from_str(body.received_on.trim(), "%Y-%m-%d").map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "received_on must be YYYY-MM-DD".to_string(),
            )
        })?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let jurisdiction =
        resolve_jurisdiction(&mut conn, a.env_id(), body.asset_id, body.jurisdiction_id).await?;
    // A complaint cannot be recorded for a jurisdiction with no rule profile:
    // the complaint clocks are jurisdiction configuration, not code defaults.
    let _profile = load_rule_profile(&mut conn, a.env_id(), jurisdiction, None).await?;
    let _ = received;
    let row = sqlx::query(
        "INSERT INTO regulatory.complaints (env_id, complaint_id, asset_id, holder_id, received_on) \
         VALUES ($1, $2, $3, $4, $5::date) \
         RETURNING complaint_id, asset_id, to_char(received_on, 'YYYY-MM-DD') AS received_on, \
                   to_char(acknowledged_on, 'YYYY-MM-DD') AS acknowledged_on, \
                   to_char(resolved_on, 'YYYY-MM-DD') AS resolved_on, outcome",
    )
    .bind(a.env_id())
    .bind(complaint_id)
    .bind(body.asset_id)
    .bind(body.holder_id)
    .bind(&body.received_on)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(ComplaintView {
        complaint_id: row.get("complaint_id"),
        asset_id: row.get("asset_id"),
        received_on: row.get("received_on"),
        acknowledged_on: row.get("acknowledged_on"),
        resolved_on: row.get("resolved_on"),
        outcome: row.get("outcome"),
    }))
}

/// Resolve a complaint and record its outcome.
#[utoipa::path(
    post,
    path = "/v1/complaints/{id}/resolve",
    params(("id" = Uuid, Path, description = "Complaint identifier")),
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Complaint resolved"),
        (status = 404, description = "Complaint not found"),
        (status = 403, description = "Missing chain8:regulatory:complaints:write")
    ),
    security(("chain8:regulatory:complaints:write" = [])),
    tag = "regulatory"
)]
pub async fn resolve_complaint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:complaints:write").await?;
    let outcome = body["outcome"].as_str().unwrap_or("resolved").to_string();
    let corrective = body["corrective_action"].as_str().map(str::to_string);
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let updated = sqlx::query(
        "UPDATE regulatory.complaints SET resolved_on = CURRENT_DATE, acknowledged_on = COALESCE(acknowledged_on, CURRENT_DATE), \
                outcome = $3, corrective_action = $4 \
         WHERE env_id = $1 AND complaint_id = $2",
    )
    .bind(a.env_id())
    .bind(id)
    .bind(&outcome)
    .bind(corrective.as_deref())
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    if updated.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "complaint not found".into()));
    }
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        serde_json::json!({ "complaint_id": id, "outcome": outcome }),
    ))
}

/// List policy records for the tenant.
#[utoipa::path(
    get,
    path = "/v1/policies",
    responses(
        (status = 200, description = "Policies", body = Vec<PolicyView>),
        (status = 403, description = "Missing chain8:regulatory:policies:read")
    ),
    security(("chain8:regulatory:policies:read" = [])),
    tag = "regulatory"
)]
pub async fn list_policies(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PolicyView>>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:policies:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        "SELECT policy_id, asset_id, kind, version, senior_officer, published_at IS NOT NULL AS published \
         FROM regulatory.policy_records WHERE env_id = $1 ORDER BY kind, version DESC",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|row| PolicyView {
                policy_id: row.get("policy_id"),
                asset_id: row.get("asset_id"),
                kind: row.get("kind"),
                version: row.get("version"),
                senior_officer: row.get("senior_officer"),
                published: row.get("published"),
            })
            .collect(),
    ))
}

/// Publish or update a policy record.
#[utoipa::path(
    post,
    path = "/v1/policies",
    request_body = PolicyRequest,
    responses(
        (status = 200, description = "Policy published", body = PolicyView),
        (status = 403, description = "Missing chain8:regulatory:policies:write")
    ),
    security(("chain8:regulatory:policies:write" = [])),
    tag = "regulatory"
)]
pub async fn publish_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PolicyRequest>,
) -> Result<Json<PolicyView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:policies:write").await?;
    let policy_id = Uuid::new_v4();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "INSERT INTO regulatory.policy_records \
         (env_id, policy_id, asset_id, kind, version, senior_officer, summary, published_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, now()) \
         RETURNING policy_id, asset_id, kind, version, senior_officer, published_at IS NOT NULL AS published",
    )
    .bind(a.env_id())
    .bind(policy_id)
    .bind(body.asset_id)
    .bind(&body.kind)
    .bind(body.version)
    .bind(&body.senior_officer)
    .bind(&body.summary)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(PolicyView {
        policy_id: row.get("policy_id"),
        asset_id: row.get("asset_id"),
        kind: row.get("kind"),
        version: row.get("version"),
        senior_officer: row.get("senior_officer"),
        published: row.get("published"),
    }))
}

/// Record retention entry.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RecordRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Jurisdiction identifier whose rule profile sets the retention horizon.
    #[serde(default)]
    pub jurisdiction_id: Option<i64>,
    /// Record class.
    pub record_class: String,
    /// Day the record stopped demonstrating compliance.
    pub ceased_on: Option<String>,
}

/// Retention record view.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RecordView {
    /// Record identity.
    pub record_id: Uuid,
    /// Asset identifier.
    pub asset_id: i64,
    /// Record class.
    pub record_class: String,
    /// Retain-until day when computed.
    pub retain_until: Option<String>,
    /// Whether a legal hold applies.
    pub held: bool,
}

/// Record a retention entry with its computed five-year horizon.
#[utoipa::path(
    post,
    path = "/v1/records",
    request_body = RecordRequest,
    responses(
        (status = 200, description = "Record registered", body = RecordView),
        (status = 403, description = "Missing chain8:regulatory:records:write")
    ),
    security(("chain8:regulatory:records:write" = [])),
    tag = "regulatory"
)]
pub async fn create_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RecordRequest>,
) -> Result<Json<RecordView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:records:write").await?;
    let record_id = Uuid::new_v4();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    // The retention horizon is the jurisdiction's rule; resolve it before the
    // insert so a missing profile fails closed instead of defaulting.
    let retain_until = match body
        .ceased_on
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ceased) => {
            let ceased_day = NaiveDate::parse_from_str(ceased, "%Y-%m-%d").map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "ceased_on must be YYYY-MM-DD".to_string(),
                )
            })?;
            let jurisdiction =
                resolve_jurisdiction(&mut conn, a.env_id(), body.asset_id, body.jurisdiction_id)
                    .await?;
            let profile = load_rule_profile(&mut conn, a.env_id(), jurisdiction, None).await?;
            Some(deadline_for(crate::Clock::Retention, ceased_day, &profile)?)
        }
        None => None,
    };
    let row = sqlx::query(
        "INSERT INTO regulatory.records \
         (env_id, record_id, asset_id, record_class, ceased_on, retain_until) \
         VALUES ($1, $2, $3, $4, $5::date, $6::date) \
         RETURNING record_id, asset_id, record_class, to_char(retain_until, 'YYYY-MM-DD') AS retain_until, held",
    )
    .bind(a.env_id())
    .bind(record_id)
    .bind(body.asset_id)
    .bind(&body.record_class)
    .bind(body.ceased_on.as_deref())
    .bind(&retain_until)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(RecordView {
        record_id: row.get("record_id"),
        asset_id: row.get("asset_id"),
        record_class: row.get("record_class"),
        retain_until: row.get("retain_until"),
        held: row.get("held"),
    }))
}

/// List retention records.
#[utoipa::path(
    get,
    path = "/v1/records",
    responses(
        (status = 200, description = "Records", body = Vec<RecordView>),
        (status = 403, description = "Missing chain8:regulatory:records:read")
    ),
    security(("chain8:regulatory:records:read" = [])),
    tag = "regulatory"
)]
pub async fn list_records(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RecordView>>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:records:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        "SELECT record_id, asset_id, record_class, to_char(retain_until, 'YYYY-MM-DD') AS retain_until, held \
         FROM regulatory.records WHERE env_id = $1 ORDER BY created_at DESC",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|row| RecordView {
                record_id: row.get("record_id"),
                asset_id: row.get("asset_id"),
                record_class: row.get("record_class"),
                retain_until: row.get("retain_until"),
                held: row.get("held"),
            })
            .collect(),
    ))
}

/// Place or release a legal hold on a retention record.
#[utoipa::path(
    post,
    path = "/v1/records/{id}/hold",
    params(("id" = Uuid, Path, description = "Record identifier")),
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Hold updated"),
        (status = 404, description = "Record not found"),
        (status = 403, description = "Missing chain8:regulatory:records:write")
    ),
    security(("chain8:regulatory:records:write" = [])),
    tag = "regulatory"
)]
pub async fn set_record_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:records:write").await?;
    let held = body["held"].as_bool().unwrap_or(true);
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let updated =
        sqlx::query("UPDATE regulatory.records SET held = $3 WHERE env_id = $1 AND record_id = $2")
            .bind(a.env_id())
            .bind(id)
            .bind(held)
            .execute(&mut *conn)
            .await
            .map_err(err_db)?;
    if updated.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "record not found".into()));
    }
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({ "record_id": id, "held": held })))
}

/// Internal schedule trigger for notice and review clocks.
#[utoipa::path(
    post,
    path = "/v1/internal/schedules/run",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Schedule handled"),
        (status = 403, description = "Missing chain8:regulatory:schedules:write")
    ),
    security(("chain8:regulatory:schedules:write" = [])),
    tag = "regulatory"
)]
pub async fn run_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:schedules:write").await?;
    let schedule_type = body["schedule_type"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    // Overdue complaints are computed from each jurisdiction's profile: the
    // acknowledgment window is configuration, never a fixed seven days.
    let today: NaiveDate = sqlx::query_scalar("SELECT CURRENT_DATE")
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        "SELECT c.received_on, o.jurisdiction_id \
         FROM regulatory.complaints c \
         JOIN regulatory.filing_obligations o \
           ON o.env_id = c.env_id AND o.asset_id = c.asset_id AND o.active \
         WHERE c.env_id = $1 AND c.resolved_on IS NULL",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    let mut profiles: std::collections::HashMap<i64, crate::RuleProfile> =
        std::collections::HashMap::new();
    let mut due_complaints: i64 = 0;
    for row in &rows {
        let received: NaiveDate = row.get("received_on");
        let jurisdiction: i64 = row.get("jurisdiction_id");
        if !profiles.contains_key(&jurisdiction) {
            let profile = load_rule_profile(&mut conn, a.env_id(), jurisdiction, None).await?;
            profiles.insert(jurisdiction, profile);
        }
        let profile = &profiles[&jurisdiction];
        if crate::Clock::ComplaintAck
            .deadline(received, profile)
            .is_some_and(|due| due <= today)
        {
            due_complaints += 1;
        }
    }
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "schedule_type": schedule_type,
        "overdue_complaints": due_complaints,
    })))
}

/// Filing submission body.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SubmitFilingRequest {
    /// Artifact reference in Sentinel Storage.
    pub artifact_ref: Option<Uuid>,
}

/// Mark a generated filing run as submitted with its artifact reference.
#[utoipa::path(
    post,
    path = "/v1/filings/{id}/submit",
    params(("id" = Uuid, Path, description = "Filing run identifier")),
    request_body = SubmitFilingRequest,
    responses(
        (status = 200, description = "Filing submitted"),
        (status = 404, description = "Filing run not found"),
        (status = 409, description = "Filing run already submitted"),
        (status = 403, description = "Missing chain8:regulatory:filings:write")
    ),
    security(("chain8:regulatory:filings:write" = [])),
    tag = "regulatory"
)]
pub async fn submit_filing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<SubmitFilingRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:filings:write").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "UPDATE regulatory.filing_runs \
         SET state = 'submitted', submitted_at = now(), artifact_ref = COALESCE($3, artifact_ref) \
         WHERE env_id = $1 AND run_id = $2 AND state = 'generated' \
         RETURNING run_id, state, to_char(period_start, 'YYYY-MM-DD') AS period_start, \
                   to_char(period_end, 'YYYY-MM-DD') AS period_end",
    )
    .bind(a.env_id())
    .bind(id)
    .bind(body.artifact_ref)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            "filing run not found or already submitted".into(),
        ));
    };
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "run_id": row.get::<Uuid, _>("run_id"),
        "state": row.get::<String, _>("state"),
        "period_start": row.get::<String, _>("period_start"),
        "period_end": row.get::<String, _>("period_end"),
    })))
}

/// List incidents for the tenant.
#[utoipa::path(
    get,
    path = "/v1/incidents",
    responses(
        (status = 200, description = "Incidents"),
        (status = 403, description = "Missing chain8:regulatory:filings:read")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "regulatory"
)]
pub async fn list_incidents(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:filings:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        "SELECT incident_id, asset_id, description, state, to_char(occurred_at, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS occurred_at \
         FROM regulatory.incidents WHERE env_id = $1 ORDER BY occurred_at DESC",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!(rows
        .iter()
        .map(|row| serde_json::json!({
            "incident_id": row.get::<Uuid, _>("incident_id"),
            "asset_id": row.get::<i64, _>("asset_id"),
            "description": row.get::<String, _>("description"),
            "state": row.get::<String, _>("state"),
            "occurred_at": row.get::<String, _>("occurred_at"),
        }))
        .collect::<Vec<_>>())))
}

/// List significant-change notices for the tenant.
#[utoipa::path(
    get,
    path = "/v1/changes",
    responses(
        (status = 200, description = "Changes"),
        (status = 403, description = "Missing chain8:regulatory:filings:read")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "regulatory"
)]
pub async fn list_changes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:regulatory:filings:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        "SELECT change_id, asset_id, category, to_char(effective_day, 'YYYY-MM-DD') AS effective_day, \
                to_char(due_day, 'YYYY-MM-DD') AS due_day, state \
         FROM regulatory.significant_changes WHERE env_id = $1 ORDER BY effective_day DESC",
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!(rows
        .iter()
        .map(|row| serde_json::json!({
            "change_id": row.get::<Uuid, _>("change_id"),
            "asset_id": row.get::<i64, _>("asset_id"),
            "category": row.get::<String, _>("category"),
            "effective_day": row.get::<String, _>("effective_day"),
            "due_day": row.get::<String, _>("due_day"),
            "state": row.get::<String, _>("state"),
        }))
        .collect::<Vec<_>>())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_period_day_accepts_a_calendar_day() {
        assert_eq!(parse_period_day("period_start", "2026-11-01").unwrap(), "2026-11-01");
    }

    #[test]
    fn parse_period_day_refuses_a_malformed_day_with_400() {
        for bad in ["not-a-day", "2026-13-01", "2026-02-30", ""] {
            let (status, message) = parse_period_day("period_start", bad).unwrap_err();
            assert_eq!(status, StatusCode::BAD_REQUEST, "for {bad:?}");
            assert!(message.contains("period_start must be YYYY-MM-DD"), "message names the field: {message}");
        }
    }
}
