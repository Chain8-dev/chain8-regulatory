// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! Chain8:Regulatory operator surface - SDUI page and data definitions
//! (`DESIGN.md` §4).
//!
//! The console is a rendering host: this service describes its admin pages
//! here and `admin_ui` in the service registration publishes the sidebar
//! entries. Notices, complaints, policies, retention records and filings are
//! recorded through the public handlers so the notification, complaint and
//! retention clocks have one owner. The tenant is the verified caller's own.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use sentin8::sdui::page::{AdminPage, AdminUiAction, AdminUiActionType, AdminUiPage};
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::{
    ButtonType, FormFieldOption, FormFieldType, FormMethod, SduiWidget, TextAlign, WidgetButton, WidgetCard,
    WidgetDataTable, WidgetDataTableColumn, WidgetForm, WidgetFormField, WidgetText,
    WidgetTextType,
};
use sqlx::Row;
use uuid::Uuid;

use crate::handlers::AppState;

/// Scopes that may open the regulatory operator surface.
const READ_SCOPES: &[&str] = &[
    "chain8:regulatory:filings:read",
    "chain8:regulatory:complaints:read",
    "chain8:regulatory:policies:read",
    "chain8:regulatory:records:read",
];

/// Authorize any one of the given Shield actions after identity verification.
async fn authorize_any(
    state: &AppState,
    headers: &HeaderMap,
    actions: &[&str],
) -> Result<crate::auth::AuthContext, (StatusCode, String)> {
    let a = crate::auth::verify(&state.workload_registry, &state.config, headers).await?;
    let mut last = None;
    for action in actions {
        match crate::policy::require(
            &state.policy,
            &a,
            headers,
            sentin8::shield::EvalTarget::new(*action),
        )
        .await
        {
            Ok(_) => return Ok(a),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or((
        StatusCode::FORBIDDEN,
        "missing a chain8:regulatory read scope".into(),
    )))
}

/// Set the transaction-local tenant context on a connection.
pub async fn set_tenant_context(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(conn)
        .await
        .map(|_| ())
}

fn db_err() -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
}

fn int_value(value: &serde_json::Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn text_value(value: &serde_json::Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn col(key: &str, label: &str, sortable: bool) -> WidgetDataTableColumn {
    WidgetDataTableColumn {
        key: key.into(),
        label: label.into(),
        sortable,
        width: None,
        format: None,
    }
}

fn table(
    columns: Vec<WidgetDataTableColumn>,
    endpoint: &str,
    empty: &str,
    row_actions: Vec<WidgetButton>,
) -> SduiWidget {
    SduiWidget::DataTable(WidgetDataTable {
        columns,
        data_endpoint: endpoint.into(),
        sortable: true,
        filterable: true,
        page_size: 50,
        empty_message: Some(empty.into()),
        row_link: None,
        row_actions,
    })
}

fn row_action(label: &str, endpoint: &str) -> WidgetButton {
    WidgetButton {
        label: label.into(),
        button_type: ButtonType::Primary,
        route: None,
        endpoint: Some(endpoint.into()),
        icon: None,
    }
}

fn card(title: &str, body: &str) -> SduiWidget {
    SduiWidget::Card(WidgetCard {
        title: Some(title.into()),
        subtitle: None,
        children: vec![SduiWidget::Text(WidgetText {
            text: body.into(),
            text_type: WidgetTextType::Body,
            align: TextAlign::Left,
            max_lines: None,
        })],
        actions: vec![],
    })
}

fn form_field(
    key: &str,
    label: &str,
    field_type: FormFieldType,
    required: bool,
    placeholder: Option<&str>,
    help_text: Option<&str>,
) -> WidgetFormField {
    WidgetFormField {
        key: key.into(),
        label: label.into(),
        field_type,
        required,
        placeholder: placeholder.map(Into::into),
        default_value: None,
        options: None,
        validation: None,
        width: None,
        help_text: help_text.map(Into::into),
        visible_if: None,
    }
}

fn form_field_with_options(
    key: &str,
    label: &str,
    field_type: FormFieldType,
    required: bool,
    placeholder: Option<&str>,
    help_text: Option<&str>,
    options: Vec<FormFieldOption>,
) -> WidgetFormField {
    WidgetFormField {
        options: Some(options),
        ..form_field(key, label, field_type, required, placeholder, help_text)
    }
}

/// The published policy kinds, as operator-selectable options.
///
/// The vocabulary is the one the regulatory design names (governance, risk
/// management, data security, recovery-and-resolution). A select field with no
/// options renders an empty dropdown, so an operator could not publish a policy
/// at all; the options are the contract between the form and the record.
fn policy_kind_options() -> Vec<FormFieldOption> {
    vec![
        FormFieldOption {
            value: "governance".into(),
            label: "Governance".into(),
        },
        FormFieldOption {
            value: "risk".into(),
            label: "Risk management".into(),
        },
        FormFieldOption {
            value: "data-security".into(),
            label: "Data security".into(),
        },
        FormFieldOption {
            value: "recovery".into(),
            label: "Recovery and resolution".into(),
        },
    ]
}

fn link(label: &str, route: &str) -> AdminUiAction {
    AdminUiAction {
        label: label.into(),
        action_type: AdminUiActionType::Link,
        route: Some(route.into()),
        endpoint: None,
        icon: Some("0xe145".into()),
    }
}

/// `GET /v1/admin/ui/{page}` - SDUI page definitions for the regulatory
/// surface.
///
/// # Errors
///
/// Returns `403` when the caller holds no regulatory read scope and `404` for
/// an unknown page route.
#[utoipa::path(
    get,
    path = "/v1/admin/ui/{page}",
    params(("page" = String, Path, description = "Admin UI page route")),
    responses(
        (status = 200, description = "SDUI page definition", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks a chain8:regulatory read scope"),
        (status = 404, description = "Unknown page")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let _ = authorize_any(&state, &headers, READ_SCOPES).await?;
    // The route is a wildcard (`/v1/admin/ui/{*page}`) so nested page routes
    // such as `filings/new` resolve; the capture carries a leading slash.
    let page = page.trim_start_matches('/');
    let Some(def) = page_definition(page) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("Unknown admin UI page: {page}"),
        ));
    };
    Ok(Json(AdminUiResponse::page(def)))
}

/// Resolve one admin page definition, or `None` for an unknown route.
///
/// Pure: no state, no authentication. The handler authorizes and then calls
/// this, and the contract test asserts every registered page resolves.
pub fn page_definition(page: &str) -> Option<AdminUiPage> {
    match page {
        "overview" => Some(
            AdminPage::new("Regulatory Overview")
                .widget(card(
                    "Regulatory surfaces",
                    "Chain8:Regulatory keeps the per-asset regulatory record: periodic filings \
                 reproduced from pinned evidence, incident and significant-change notices, \
                 published policies, complaints answered within the jurisdiction's \
                 complaint clocks, and retention records kept for the jurisdiction's \
                 retention horizon after they stop demonstrating current compliance.",
                ))
                .widget(table(
                    vec![col("metric", "Metric", true), col("value", "Value", true)],
                    "/overview",
                    "No regulatory activity yet.",
                    vec![],
                ))
                .build(),
        ),
        "filings" => Some(
            AdminPage::new("Filings")
                .action(link("Generate filing", "filings/new"))
                .widget(card(
                    "Periodic filings",
                    "A filing run is generated from pinned evidence for one asset, jurisdiction \
                 and period: issued, redeemed and breached counts with the certified \
                 accountant reference. A generated run is submitted with an artifact \
                 reference; an already-submitted run cannot be submitted again.",
                ))
                .widget(table(
                    vec![
                        col("period_start", "Period start", true),
                        col("period_end", "Period end", true),
                        col("asset_id", "Asset", true),
                        col("jurisdiction_id", "Jurisdiction", true),
                        col("state", "State", true),
                        col("issued", "Issued", true),
                        col("redeemed", "Redeemed", true),
                        col("breaches", "Breaches", true),
                        col("accountant_ref", "Accountant", false),
                        col("artifact_ref", "Artifact", false),
                    ],
                    "/filings",
                    "No filing run generated yet.",
                    vec![row_action("Submit", "/v1/admin/filings/{id}/submit")],
                ))
                .build(),
        ),
        "filings/new" => Some(
            AdminPage::new("Generate Filing")
                .widget(card(
                    "Periodic filing generation",
                    "Generate (or return the existing) filing run for one asset, jurisdiction \
                 and period. The count fields must match the pinned evidence; a re-run for \
                 the same period returns the existing run rather than creating a second.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "period",
                            "Period label",
                            FormFieldType::Text,
                            true,
                            Some("e.g. 2026-11"),
                            None,
                        ),
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "jurisdiction_id",
                            "Jurisdiction id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "period_start",
                            "Period start",
                            FormFieldType::Date,
                            true,
                            Some("YYYY-MM-DD"),
                            None,
                        ),
                        form_field(
                            "period_end",
                            "Period end",
                            FormFieldType::Date,
                            true,
                            Some("YYYY-MM-DD"),
                            None,
                        ),
                        form_field(
                            "accountant_ref",
                            "Certified accountant reference",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "issued",
                            "Issued units",
                            FormFieldType::Number,
                            false,
                            None,
                            None,
                        ),
                        form_field(
                            "redeemed",
                            "Redeemed units",
                            FormFieldType::Number,
                            false,
                            None,
                            None,
                        ),
                        form_field(
                            "breaches",
                            "Breached days",
                            FormFieldType::Number,
                            false,
                            None,
                            None,
                        ),
                    ],
                    submit_endpoint: "/v1/admin/filings".into(),
                    submit_label: "Generate filing".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "incidents" => Some(
            AdminPage::new("Incidents")
                .action(link("Record incident", "incidents/new"))
                .widget(card(
                    "Incident notices",
                    "An incident records when it occurred, what happened and its business \
                 impact. The notification clock runs from detection, not from when the \
                 notice is written.",
                ))
                .widget(table(
                    vec![
                        col("asset_id", "Asset", true),
                        col("occurred_at", "Occurred", true),
                        col("state", "State", true),
                        col("description", "Description", false),
                        col("impact", "Impact", false),
                    ],
                    "/incidents",
                    "No incident recorded yet.",
                    vec![],
                ))
                .build(),
        ),
        "incidents/new" => Some(
            AdminPage::new("Record Incident")
                .widget(card(
                    "Incident notice",
                    "Record an incident notice for an asset. The state begins open and moves \
                 to notified once the notice is issued.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "occurred_at",
                            "Occurred at",
                            FormFieldType::DateTime,
                            true,
                            Some("RFC 3339 instant"),
                            None,
                        ),
                        form_field(
                            "description",
                            "Description",
                            FormFieldType::Textarea,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "impact",
                            "Business impact",
                            FormFieldType::Textarea,
                            false,
                            None,
                            None,
                        ),
                    ],
                    submit_endpoint: "/v1/admin/incidents".into(),
                    submit_label: "Record incident".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "changes" => Some(
            AdminPage::new("Significant Changes")
                .action(link("Record change", "changes/new"))
                .widget(card(
                    "Significant-change notices",
                    "A significant change records its category, effective day and the day the \
                 notice is due, computed from the effective day rather than entered.",
                ))
                .widget(table(
                    vec![
                        col("asset_id", "Asset", true),
                        col("category", "Category", true),
                        col("effective_day", "Effective day", true),
                        col("due_day", "Notice due", true),
                        col("state", "State", true),
                        col("description", "Description", false),
                    ],
                    "/changes",
                    "No change recorded yet.",
                    vec![],
                ))
                .build(),
        ),
        "changes/new" => Some(
            AdminPage::new("Record Significant Change")
                .widget(card(
                    "Significant-change notice",
                    "Record a planned change for an asset. The notice due day is computed by \
                 the service from the effective day.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "jurisdiction_id",
                            "Jurisdiction id",
                            FormFieldType::Number,
                            true,
                            None,
                            Some("The jurisdiction whose rule profile sets the deadline window."),
                        ),
                        form_field(
                            "category",
                            "Category",
                            FormFieldType::Text,
                            true,
                            Some("e.g. governance, risk, data-security, recovery"),
                            None,
                        ),
                        form_field(
                            "effective_day",
                            "Effective day",
                            FormFieldType::Date,
                            true,
                            Some("YYYY-MM-DD"),
                            None,
                        ),
                        form_field(
                            "description",
                            "Description",
                            FormFieldType::Textarea,
                            true,
                            None,
                            None,
                        ),
                    ],
                    submit_endpoint: "/v1/admin/changes".into(),
                    submit_label: "Record change".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "complaints" => Some(
            AdminPage::new("Complaints")
                .action(link("Record complaint", "complaints/new"))
                .widget(card(
                    "Holder complaints",
                    "A complaint is acknowledged and resolved within the jurisdiction's \
                 complaint clocks, read from its rule profile. A resolution records its \
                 outcome and any corrective action; the receipt day is never rewritten.",
                ))
                .widget(table(
                    vec![
                        col("asset_id", "Asset", true),
                        col("received_on", "Received", true),
                        col("acknowledged_on", "Acknowledged", true),
                        col("resolved_on", "Resolved", true),
                        col("outcome", "Outcome", false),
                    ],
                    "/complaints",
                    "No complaint recorded yet.",
                    vec![],
                ))
                .build(),
        ),
        "complaints/new" => Some(
            AdminPage::new("Record Complaint")
                .widget(card(
                    "Complaint intake",
                    "Record a holder complaint against an asset. The acknowledgement and \
                 resolution clocks start from the receipt day.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "jurisdiction_id",
                            "Jurisdiction id",
                            FormFieldType::Number,
                            true,
                            None,
                            Some("The jurisdiction whose rule profile sets the deadline window."),
                        ),
                        form_field(
                            "holder_id",
                            "Holder id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "received_on",
                            "Received on",
                            FormFieldType::Date,
                            true,
                            Some("YYYY-MM-DD"),
                            None,
                        ),
                        form_field(
                            "description",
                            "Complaint text",
                            FormFieldType::Textarea,
                            true,
                            None,
                            None,
                        ),
                    ],
                    submit_endpoint: "/v1/admin/complaints".into(),
                    submit_label: "Record complaint".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "policies" => Some(
            AdminPage::new("Policies")
                .action(link("Publish policy", "policies/new"))
                .widget(card(
                    "Published policies",
                    "Governance, risk, data-security and recovery policies are versioned per \
                 asset with a responsible senior officer and an approved summary in the \
                 languages that jurisdiction requires.",
                ))
                .widget(table(
                    vec![
                        col("asset_id", "Asset", true),
                        col("kind", "Kind", true),
                        col("version", "Version", true),
                        col("senior_officer", "Senior officer", true),
                        col("published", "Published", true),
                    ],
                    "/policies",
                    "No policy published yet.",
                    vec![],
                ))
                .build(),
        ),
        "policies/new" => Some(
            AdminPage::new("Publish Policy")
                .widget(card(
                    "Policy publication",
                    "Publish a policy version for an asset. The service validates the kind and \
                 records the senior officer accountable for it.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field_with_options(
                            "kind",
                            "Policy kind",
                            FormFieldType::Select,
                            true,
                            None,
                            Some("Governance, risk, data-security or recovery."),
                            policy_kind_options(),
                        ),
                        form_field(
                            "version",
                            "Version",
                            FormFieldType::Number,
                            true,
                            Some("increasing version"),
                            None,
                        ),
                        form_field(
                            "senior_officer",
                            "Responsible senior officer",
                            FormFieldType::Text,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "summary",
                            "Approved summary",
                            FormFieldType::Textarea,
                            false,
                            Some("summary text in each required language"),
                            None,
                        ),
                    ],
                    submit_endpoint: "/v1/admin/policies".into(),
                    submit_label: "Publish policy".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "records" => Some(
            AdminPage::new("Retention Records")
                .action(link("Record retention entry", "records/new"))
                .widget(card(
                    "Retention ledger",
                    "Records demonstrating compliance are retained for the jurisdiction's \
                 retention horizon after they stop demonstrating current compliance. A \
                 legal hold blocks destruction; no record is deleted by this service.",
                ))
                .widget(table(
                    vec![
                        col("asset_id", "Asset", true),
                        col("record_class", "Record class", true),
                        col("retain_until", "Retain until", true),
                        col("held", "On hold", true),
                    ],
                    "/records",
                    "No retention record yet.",
                    vec![
                        row_action("Hold", "/v1/admin/records/{id}/hold"),
                        row_action("Release", "/v1/admin/records/{id}/release"),
                    ],
                ))
                .build(),
        ),
        "records/new" => {
            Some(
                AdminPage::new("Record Retention Entry")
                    .widget(card(
                        "Retention entry",
                        "Record a compliance record class for an asset, with the day it stopped \
                 demonstrating current compliance. The retain-until day is computed from \
                 it, never entered.",
                    ))
                    .widget(SduiWidget::Form(WidgetForm {
                        fields: vec![
                    form_field("asset_id", "Asset id", FormFieldType::Number, true, None, None),
                        form_field(
                            "jurisdiction_id",
                            "Jurisdiction id",
                            FormFieldType::Number,
                            true,
                            None,
                            Some("The jurisdiction whose rule profile sets the retention horizon."),
                        ),
                    form_field(
                        "record_class",
                        "Record class",
                        FormFieldType::Text,
                        true,
                        Some("e.g. filing-evidence, complaint-record"),
                        None,
                    ),
                    form_field(
                        "ceased_on",
                        "Ceased on",
                        FormFieldType::Date,
                        false,
                        Some("YYYY-MM-DD"),
                        Some("Required only when the record no longer demonstrates compliance."),
                    ),
                ],
                        submit_endpoint: "/v1/admin/records".into(),
                        submit_label: "Record retention entry".into(),
                        cancel_label: "Cancel".into(),
                        method: FormMethod::Post,
                    }))
                    .build(),
            )
        }
        "registry" => Some(
            AdminPage::new("Jurisdiction Registry")
                .widget(card(
                    "Jurisdiction profile",
                    "Jurisdictions, regulators, rule profiles, approved return templates and \
                 filing obligations are registry rows. Every deadline window and caption this \
                 service applies is read from them; a missing rule profile fails closed rather \
                 than defaulting. Seed the deployment profile to load them together.",
                ))
                .widget(table(
                    vec![
                        col("jurisdiction_id", "Jurisdiction", true),
                        col("name", "Name", true),
                    ],
                    "/registry/jurisdictions",
                    "No jurisdictions registered yet.",
                    vec![],
                ))
                .widget(table(
                    vec![
                        col("jurisdiction_id", "Jurisdiction", true),
                        col("rule_version", "Rule version", true),
                        col("complaint_ack_days", "Complaint ack (days)", true),
                        col(
                            "complaint_resolution_days",
                            "Complaint resolution (days)",
                            true,
                        ),
                        col("retention_months", "Retention (months)", true),
                    ],
                    "/registry/rule-profiles",
                    "No rule profiles registered yet.",
                    vec![],
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![],
                    submit_endpoint: "/v1/admin/registry/seed".into(),
                    submit_label: "Seed regulatory profile".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "settings" => Some(
            AdminPage::new("Regulatory Settings")
                .widget(card(
                    "Configuration",
                    "The regulatory database comes from CHAIN8_REGULATORY_DATABASE_URL. \
                 Registries (jurisdictions, regulators, return templates, obligations) are \
                 runtime data provisioned at enroll, never hardcoded identifiers.",
                ))
                .widget(table(
                    vec![col("key", "Setting", true), col("value", "Value", true)],
                    "/settings",
                    "No settings recorded.",
                    vec![],
                ))
                .build(),
        ),
        _ => None,
    }
}

/// `GET /v1/admin/overview` - regulatory posture counters.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/overview",
    responses(
        (status = 200, description = "Regulatory posture counters", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:regulatory read scope")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let metrics: Vec<(&str, &str)> = vec![
        (
            "Filing runs",
            "SELECT count(*)::BIGINT FROM regulatory.filing_runs WHERE env_id = $1",
        ),
        (
            "Submitted filings",
            "SELECT count(*)::BIGINT FROM regulatory.filing_runs WHERE env_id = $1 AND state = 'submitted'",
        ),
        (
            "Open incidents",
            "SELECT count(*)::BIGINT FROM regulatory.incidents WHERE env_id = $1 AND state = 'open'",
        ),
        (
            "Planned changes",
            "SELECT count(*)::BIGINT FROM regulatory.significant_changes WHERE env_id = $1 AND state = 'planned'",
        ),
        (
            "Open complaints",
            "SELECT count(*)::BIGINT FROM regulatory.complaints WHERE env_id = $1 AND resolved_on IS NULL",
        ),
        (
            "Retention records",
            "SELECT count(*)::BIGINT FROM regulatory.records WHERE env_id = $1",
        ),
    ];
    let mut rows = Vec::with_capacity(metrics.len());
    for (metric, sql) in metrics {
        let value: i64 = sqlx::query_scalar(sql)
            .bind(env_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|_| db_err())?;
        rows.push(serde_json::json!({ "id": metric, "metric": metric, "value": value }));
    }
    conn.commit().await.map_err(|_| db_err())?;
    Ok(Json(serde_json::Value::Array(rows)))
}

/// `GET /v1/admin/filings` - filing runs.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/filings",
    responses(
        (status = 200, description = "Filing rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:regulatory:filings:read")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_filings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT run_id, asset_id, jurisdiction_id, \
                to_char(period_start, 'YYYY-MM-DD') AS period_start, \
                to_char(period_end, 'YYYY-MM-DD') AS period_end, state, issued, redeemed, \
                breaches, accountant_ref, artifact_ref \
         FROM regulatory.filing_runs WHERE env_id = $1 \
         ORDER BY period_end DESC, asset_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let run_id: Uuid = row.get("run_id");
            serde_json::json!({
                "id": run_id,
                "run_id": run_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "jurisdiction_id": row.get::<i64, _>("jurisdiction_id"),
                "period_start": row.get::<String, _>("period_start"),
                "period_end": row.get::<String, _>("period_end"),
                "state": row.get::<String, _>("state"),
                "issued": row.get::<i64, _>("issued"),
                "redeemed": row.get::<i64, _>("redeemed"),
                "breaches": row.get::<i64, _>("breaches"),
                "accountant_ref": row.get::<i64, _>("accountant_ref"),
                "artifact_ref": row.get::<Option<Uuid>, _>("artifact_ref"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/incidents` - incident notices.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/incidents",
    responses(
        (status = 200, description = "Incident rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:regulatory:filings:read")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_incidents(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT incident_id, asset_id, description, impact, state, \
                to_char(occurred_at, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS occurred_at \
         FROM regulatory.incidents WHERE env_id = $1 ORDER BY occurred_at DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let incident_id: Uuid = row.get("incident_id");
            serde_json::json!({
                "id": incident_id,
                "incident_id": incident_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "description": row.get::<String, _>("description"),
                "impact": row.get::<Option<String>, _>("impact"),
                "state": row.get::<String, _>("state"),
                "occurred_at": row.get::<String, _>("occurred_at"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/changes` - significant-change notices.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/changes",
    responses(
        (status = 200, description = "Change rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:regulatory:filings:read")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_changes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT change_id, asset_id, category, \
                to_char(effective_day, 'YYYY-MM-DD') AS effective_day, \
                to_char(due_day, 'YYYY-MM-DD') AS due_day, state, description \
         FROM regulatory.significant_changes WHERE env_id = $1 \
         ORDER BY effective_day DESC, change_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let change_id: Uuid = row.get("change_id");
            serde_json::json!({
                "id": change_id,
                "change_id": change_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "category": row.get::<String, _>("category"),
                "effective_day": row.get::<String, _>("effective_day"),
                "due_day": row.get::<String, _>("due_day"),
                "state": row.get::<String, _>("state"),
                "description": row.get::<String, _>("description"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/complaints` - holder complaints.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/complaints",
    responses(
        (status = 200, description = "Complaint rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:regulatory:complaints:read")
    ),
    security(("chain8:regulatory:complaints:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_complaints(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT complaint_id, asset_id, \
                to_char(received_on, 'YYYY-MM-DD') AS received_on, \
                to_char(acknowledged_on, 'YYYY-MM-DD') AS acknowledged_on, \
                to_char(resolved_on, 'YYYY-MM-DD') AS resolved_on, outcome, corrective_action \
         FROM regulatory.complaints WHERE env_id = $1 ORDER BY received_on DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let complaint_id: Uuid = row.get("complaint_id");
            serde_json::json!({
                "id": complaint_id,
                "complaint_id": complaint_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "received_on": row.get::<String, _>("received_on"),
                "acknowledged_on": row.get::<Option<String>, _>("acknowledged_on"),
                "resolved_on": row.get::<Option<String>, _>("resolved_on"),
                "outcome": row.get::<Option<String>, _>("outcome"),
                "corrective_action": row.get::<Option<String>, _>("corrective_action"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/policies` - published policies.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/policies",
    responses(
        (status = 200, description = "Policy rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:regulatory:policies:read")
    ),
    security(("chain8:regulatory:policies:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_policies(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT policy_id, asset_id, kind, version, senior_officer, \
                published_at IS NOT NULL AS published \
         FROM regulatory.policy_records WHERE env_id = $1 \
         ORDER BY kind, version DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let policy_id: Uuid = row.get("policy_id");
            serde_json::json!({
                "id": policy_id,
                "policy_id": policy_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "kind": row.get::<String, _>("kind"),
                "version": row.get::<i64, _>("version"),
                "senior_officer": row.get::<String, _>("senior_officer"),
                "published": row.get::<bool, _>("published"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/records` - retention records.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/records",
    responses(
        (status = 200, description = "Retention rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:regulatory:records:read")
    ),
    security(("chain8:regulatory:records:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_records(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT record_id, asset_id, record_class, \
                to_char(retain_until, 'YYYY-MM-DD') AS retain_until, held \
         FROM regulatory.records WHERE env_id = $1 ORDER BY created_at DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let record_id: Uuid = row.get("record_id");
            serde_json::json!({
                "id": record_id,
                "record_id": record_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "record_class": row.get::<String, _>("record_class"),
                "retain_until": row.get::<Option<String>, _>("retain_until"),
                "held": row.get::<bool, _>("held"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/settings` - read-only regulatory posture.
///
/// # Errors
///
/// Returns the caller's authorization refusal.
#[utoipa::path(
    get,
    path = "/v1/admin/settings",
    responses(
        (status = 200, description = "Regulatory posture rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:regulatory read scope")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let rows = vec![
        serde_json::json!({
            "id": "environment",
            "key": "Environment",
            "value": a.env_id().to_string(),
        }),
        serde_json::json!({
            "id": "retention",
            "key": "Retention horizon",
            "value": "the jurisdiction's retention profile, in months after a record stops demonstrating current compliance",
        }),
        serde_json::json!({
            "id": "registries",
            "key": "Jurisdiction and regulator registries",
            "value": "runtime data provisioned at enroll - never hardcoded",
        }),
    ];
    Ok(Json(serde_json::Value::Array(rows)))
}

/// `POST /v1/admin/filings` - generate a filing from the admin form.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the filings
/// list.
#[utoipa::path(
    post,
    path = "/v1/admin/filings",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Filing generated (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid filing fields"),
        (status = 403, description = "Caller lacks chain8:regulatory:filings:write")
    ),
    security(("chain8:regulatory:filings:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_generate_filing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let period = text_value(&body["period"])
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "period is required".to_string()))?;
    let required = |field: &str| {
        int_value(&body[field]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("{field} must be an integer"),
            )
        })
    };
    let request = crate::handlers::FilingRequest {
        asset_id: required("asset_id")?,
        jurisdiction_id: required("jurisdiction_id")?,
        period_start: text_value(&body["period_start"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "period_start is required".to_string(),
            )
        })?,
        period_end: text_value(&body["period_end"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "period_end is required".to_string(),
            )
        })?,
        accountant_ref: required("accountant_ref")?,
        issued: int_value(&body["issued"]).unwrap_or(0),
        redeemed: int_value(&body["redeemed"]).unwrap_or(0),
        breaches: int_value(&body["breaches"]).unwrap_or(0),
    };
    let _ = crate::handlers::generate_filing(State(state), headers, Path(period), Json(request))
        .await?;
    Ok(Json(AdminUiResponse::redirect("filings")))
}

/// `POST /v1/admin/filings/{id}/submit` - submit a generated filing run.
///
/// # Errors
///
/// Returns the public submit handler's refusal, or redirects to the filings
/// list.
#[utoipa::path(
    post,
    path = "/v1/admin/filings/{id}/submit",
    params(("id" = Uuid, Path, description = "Filing run identity")),
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Filing submitted (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:regulatory:filings:write"),
        (status = 404, description = "Filing run not found"),
        (status = 409, description = "Filing run already submitted")
    ),
    security(("chain8:regulatory:filings:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_submit_filing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<serde_json::Value>>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let artifact_ref = body
        .as_ref()
        .and_then(|Json(value)| text_value(&value["artifact_ref"]))
        .map(|value| Uuid::parse_str(&value))
        .transpose()
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "artifact_ref must be a UUID".to_string(),
            )
        })?;
    let request = crate::handlers::SubmitFilingRequest { artifact_ref };
    let _ = crate::handlers::submit_filing(State(state), headers, Path(id), Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("filings")))
}

/// `POST /v1/admin/incidents` - record an incident notice.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the
/// incidents list.
#[utoipa::path(
    post,
    path = "/v1/admin/incidents",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Incident recorded (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid incident fields"),
        (status = 403, description = "Caller lacks chain8:regulatory:incidents:write")
    ),
    security(("chain8:regulatory:incidents:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_create_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let request = crate::handlers::IncidentRequest {
        asset_id: int_value(&body["asset_id"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "asset_id must be an integer".to_string(),
            )
        })?,
        occurred_at: text_value(&body["occurred_at"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "occurred_at is required".to_string(),
            )
        })?,
        description: text_value(&body["description"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "description is required".to_string(),
            )
        })?,
        impact: text_value(&body["impact"]),
    };
    let _ = crate::handlers::create_incident(State(state), headers, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("incidents")))
}

/// `POST /v1/admin/changes` - record a significant-change notice.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the changes
/// list.
#[utoipa::path(
    post,
    path = "/v1/admin/changes",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Change recorded (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid change fields"),
        (status = 403, description = "Caller lacks chain8:regulatory:changes:write")
    ),
    security(("chain8:regulatory:changes:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_create_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let request = crate::handlers::ChangeRequest {
        asset_id: int_value(&body["asset_id"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "asset_id must be an integer".to_string(),
            )
        })?,
        jurisdiction_id: int_value(&body["jurisdiction_id"]),
        category: text_value(&body["category"])
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "category is required".to_string()))?,
        effective_day: text_value(&body["effective_day"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "effective_day is required".to_string(),
            )
        })?,
        description: text_value(&body["description"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "description is required".to_string(),
            )
        })?,
    };
    let _ = crate::handlers::create_change(State(state), headers, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("changes")))
}

/// `POST /v1/admin/complaints` - record a holder complaint.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the
/// complaints list.
#[utoipa::path(
    post,
    path = "/v1/admin/complaints",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Complaint recorded (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid complaint fields"),
        (status = 403, description = "Caller lacks chain8:regulatory:complaints:write")
    ),
    security(("chain8:regulatory:complaints:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_create_complaint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let required = |field: &str| {
        int_value(&body[field]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("{field} must be an integer"),
            )
        })
    };
    let request = crate::handlers::ComplaintRequest {
        asset_id: required("asset_id")?,
        jurisdiction_id: int_value(&body["jurisdiction_id"]),
        holder_id: required("holder_id")?,
        received_on: text_value(&body["received_on"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "received_on is required".to_string(),
            )
        })?,
        description: text_value(&body["description"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "description is required".to_string(),
            )
        })?,
    };
    let _ = crate::handlers::create_complaint(State(state), headers, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("complaints")))
}

/// `POST /v1/admin/policies` - publish a policy version.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the policies
/// list.
#[utoipa::path(
    post,
    path = "/v1/admin/policies",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Policy published (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid policy fields"),
        (status = 403, description = "Caller lacks chain8:regulatory:policies:write")
    ),
    security(("chain8:regulatory:policies:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_publish_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let request = crate::handlers::PolicyRequest {
        asset_id: int_value(&body["asset_id"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "asset_id must be an integer".to_string(),
            )
        })?,
        kind: text_value(&body["kind"])
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "kind is required".to_string()))?,
        version: int_value(&body["version"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "version must be an integer".to_string(),
            )
        })?,
        senior_officer: text_value(&body["senior_officer"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "senior_officer is required".to_string(),
            )
        })?,
        summary: text_value(&body["summary"]).map(|text| serde_json::json!({ "text": text })),
    };
    let _ = crate::handlers::publish_policy(State(state), headers, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("policies")))
}

/// `POST /v1/admin/records` - record a retention entry.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the records
/// list.
#[utoipa::path(
    post,
    path = "/v1/admin/records",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Retention entry recorded (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid retention fields"),
        (status = 403, description = "Caller lacks chain8:regulatory:records:write")
    ),
    security(("chain8:regulatory:records:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_create_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let request = crate::handlers::RecordRequest {
        asset_id: int_value(&body["asset_id"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "asset_id must be an integer".to_string(),
            )
        })?,
        jurisdiction_id: int_value(&body["jurisdiction_id"]),
        record_class: text_value(&body["record_class"]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "record_class is required".to_string(),
            )
        })?,
        ceased_on: text_value(&body["ceased_on"]),
    };
    let _ = crate::handlers::create_record(State(state), headers, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("records")))
}

/// `POST /v1/admin/records/{id}/hold` - apply a legal hold.
///
/// # Errors
///
/// Returns the public hold handler's refusal, or redirects to the records list.
#[utoipa::path(
    post,
    path = "/v1/admin/records/{id}/hold",
    params(("id" = Uuid, Path, description = "Retention record identity")),
    responses(
        (status = 200, description = "Record held (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:regulatory:records:write"),
        (status = 404, description = "Record not found")
    ),
    security(("chain8:regulatory:records:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_hold_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let _ = crate::handlers::set_record_hold(
        State(state),
        headers,
        Path(id),
        Json(serde_json::json!({ "held": true })),
    )
    .await?;
    Ok(Json(AdminUiResponse::redirect("records")))
}

/// `POST /v1/admin/records/{id}/release` - release a legal hold.
///
/// # Errors
///
/// Returns the public hold handler's refusal, or redirects to the records list.
#[utoipa::path(
    post,
    path = "/v1/admin/records/{id}/release",
    params(("id" = Uuid, Path, description = "Retention record identity")),
    responses(
        (status = 200, description = "Hold released (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:regulatory:records:write"),
        (status = 404, description = "Record not found")
    ),
    security(("chain8:regulatory:records:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_release_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let _ = crate::handlers::set_record_hold(
        State(state),
        headers,
        Path(id),
        Json(serde_json::json!({ "held": false })),
    )
    .await?;
    Ok(Json(AdminUiResponse::redirect("records")))
}

/// `GET /v1/admin/registry/jurisdictions` - registered jurisdictions.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/registry/jurisdictions",
    responses(
        (status = 200, description = "Jurisdiction rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:regulatory read scope")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_registry_jurisdictions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT jurisdiction_id, name FROM regulatory.jurisdictions \
         WHERE env_id = $1 ORDER BY jurisdiction_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let jurisdiction_id: i64 = row.get("jurisdiction_id");
            serde_json::json!({
                "id": jurisdiction_id,
                "jurisdiction_id": jurisdiction_id,
                "name": row.get::<String, _>("name"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/registry/rule-profiles` - registered rule profiles.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/registry/rule-profiles",
    responses(
        (status = 200, description = "Rule profile rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:regulatory read scope")
    ),
    security(("chain8:regulatory:filings:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_registry_rule_profiles(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT jurisdiction_id, rule_version, complaint_ack_days, \
                complaint_resolution_days, fee_notice_days, standard_change_days, \
                data_change_days, location_change_days, annual_review_months, \
                independent_review_months, retention_months \
         FROM regulatory.rule_profiles WHERE env_id = $1 \
         ORDER BY jurisdiction_id, rule_version DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let jurisdiction_id: i64 = row.get("jurisdiction_id");
            let rule_version: i64 = row.get("rule_version");
            serde_json::json!({
                "id": format!("{jurisdiction_id}:{rule_version}"),
                "jurisdiction_id": jurisdiction_id,
                "rule_version": rule_version,
                "complaint_ack_days": row.get::<i32, _>("complaint_ack_days"),
                "complaint_resolution_days": row.get::<i32, _>("complaint_resolution_days"),
                "fee_notice_days": row.get::<i32, _>("fee_notice_days"),
                "standard_change_days": row.get::<i32, _>("standard_change_days"),
                "data_change_days": row.get::<i32, _>("data_change_days"),
                "location_change_days": row.get::<i32, _>("location_change_days"),
                "annual_review_months": row.get::<i32, _>("annual_review_months"),
                "independent_review_months": row.get::<i32, _>("independent_review_months"),
                "retention_months": row.get::<i32, _>("retention_months"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `POST /v1/admin/registry/seed` - load the deployment regulatory profile.
///
/// Applies the embedded profile idempotently: a row already registered is left
/// as the operator left it.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the registry
/// page.
#[utoipa::path(
    post,
    path = "/v1/admin/registry/seed",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Regulatory profile applied (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid regulatory profile"),
        (status = 403, description = "Caller lacks chain8:regulatory:filings:write")
    ),
    security(("chain8:regulatory:filings:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_seed_registry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(_body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:regulatory:filings:write"]).await?;
    let profile = crate::seed::profile().map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    let inserted = crate::seed::apply(&state.pool, a.env_id(), &profile)
        .await
        .map_err(|_| db_err())?;
    tracing::info!(
        env_id = %a.env_id(),
        rows = inserted,
        "regulatory: deployment regulatory profile applied"
    );
    Ok(Json(AdminUiResponse::redirect("registry")))
}
