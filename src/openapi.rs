// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Chain8:Regulatory.

use crate::admin_ui;
use crate::handlers;
use utoipa::OpenApi;

/// The regulatory service's HTTP contract.
#[derive(OpenApi)]
#[openapi(
    paths(
        handlers::health,
        handlers::generate_filing,
        handlers::create_incident,
        handlers::create_change,
        handlers::list_complaints,
        handlers::create_complaint,
        handlers::resolve_complaint,
        handlers::list_policies,
        handlers::publish_policy,
        handlers::create_record,
        handlers::list_records,
        handlers::set_record_hold,
        handlers::run_schedule,
        handlers::submit_filing,
        handlers::list_incidents,
        handlers::list_changes,
        admin_ui::get_admin_ui,
        admin_ui::admin_overview,
        admin_ui::admin_filings,
        admin_ui::admin_generate_filing,
        admin_ui::admin_submit_filing,
        admin_ui::admin_incidents,
        admin_ui::admin_create_incident,
        admin_ui::admin_changes,
        admin_ui::admin_create_change,
        admin_ui::admin_complaints,
        admin_ui::admin_create_complaint,
        admin_ui::admin_policies,
        admin_ui::admin_publish_policy,
        admin_ui::admin_records,
        admin_ui::admin_create_record,
        admin_ui::admin_hold_record,
        admin_ui::admin_release_record,
        admin_ui::admin_registry_jurisdictions,
        admin_ui::admin_registry_rule_profiles,
        admin_ui::admin_seed_registry,
        admin_ui::admin_settings,
    ),
    components(schemas(
        handlers::HealthBuild,
        handlers::FilingRequest,
        handlers::FilingView,
        handlers::IncidentRequest,
        handlers::ChangeRequest,
        handlers::ComplaintRequest,
        handlers::ComplaintView,
        handlers::PolicyRequest,
        handlers::PolicyView,
        handlers::RecordRequest,
        handlers::RecordView,
        handlers::SubmitFilingRequest,
    )),
    tags(
        (name = "regulatory", description = "Chain8:Regulatory - filings, notices and retention"),
        (name = "meta", description = "Liveness"),
        (name = "admin-ui", description = "SDUI admin UI"),
    )
)]
pub struct RegulatoryOpenApi;
