// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Chain8:Regulatory.

use sentin8::registration::{
    AdminScope, AdminUi, AdminUiPage, ErrorCode, M2mGrant, PgRole, PolicySetDecl, Registration,
    SqlMigration,
};

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "chain8:regulatory:read,chain8:regulatory:write",
    role: "chain8_regulatory_service",
    bypass_rls: false,
    database: "chain8",
    cross_schema_grants: &[],
}];

const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "chain8:regulatory",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "chain8:regulatory:admin",
        ],
    },
    M2mGrant {
        workload: "regulatory",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "chain8:regulatory:admin",
        ],
    },
    M2mGrant {
        workload: "regulatory-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    M2mGrant {
        workload: "chain8:regulatory-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "regulatory-policy",
        scopes: &["sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "chain8-regulatory-tls",
        scopes: &["sentin8:sys:instances:read"],
    },
];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:filings:write",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:filings:read",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:incidents:write",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:changes:write",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:complaints:read",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:complaints:write",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:policies:read",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:policies:write",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:records:read",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:records:write",
    },
    AdminScope::Typed {
        role: "chain8:regulatory:admin",
        scope: "chain8:regulatory:schedules:write",
    },
];

const SCOPE_MIRROR_POLICIES: &str = "permit(principal, action == Action::\"chain8:regulatory:filings:write\", resource) when { principal.scopes.contains(\"chain8:regulatory:filings:write\") };\npermit(principal, action == Action::\"chain8:regulatory:filings:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:filings:read\", resource) when { principal.scopes.contains(\"chain8:regulatory:filings:read\") };\npermit(principal, action == Action::\"chain8:regulatory:filings:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:incidents:write\", resource) when { principal.scopes.contains(\"chain8:regulatory:incidents:write\") };\npermit(principal, action == Action::\"chain8:regulatory:incidents:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:changes:write\", resource) when { principal.scopes.contains(\"chain8:regulatory:changes:write\") };\npermit(principal, action == Action::\"chain8:regulatory:changes:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:complaints:read\", resource) when { principal.scopes.contains(\"chain8:regulatory:complaints:read\") };\npermit(principal, action == Action::\"chain8:regulatory:complaints:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:complaints:write\", resource) when { principal.scopes.contains(\"chain8:regulatory:complaints:write\") };\npermit(principal, action == Action::\"chain8:regulatory:complaints:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:policies:read\", resource) when { principal.scopes.contains(\"chain8:regulatory:policies:read\") };\npermit(principal, action == Action::\"chain8:regulatory:policies:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:policies:write\", resource) when { principal.scopes.contains(\"chain8:regulatory:policies:write\") };\npermit(principal, action == Action::\"chain8:regulatory:policies:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:records:read\", resource) when { principal.scopes.contains(\"chain8:regulatory:records:read\") };\npermit(principal, action == Action::\"chain8:regulatory:records:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:records:write\", resource) when { principal.scopes.contains(\"chain8:regulatory:records:write\") };\npermit(principal, action == Action::\"chain8:regulatory:records:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:regulatory:schedules:write\", resource) when { principal.scopes.contains(\"chain8:regulatory:schedules:write\") };\npermit(principal, action == Action::\"chain8:regulatory:schedules:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n";

const ADMIN_UI_PAGES: &[AdminUiPage] = &[
    AdminUiPage {
        route: "overview",
        label: "Overview",
        ui_endpoint: "/v1/admin/ui/overview",
        data_endpoint: "/v1/admin/overview",
        icon: "0xe1b1",
    },
    AdminUiPage {
        route: "filings",
        label: "Filings",
        ui_endpoint: "/v1/admin/ui/filings",
        data_endpoint: "/v1/admin/filings",
        icon: "0xe8a2",
    },
    AdminUiPage {
        route: "incidents",
        label: "Incidents",
        ui_endpoint: "/v1/admin/ui/incidents",
        data_endpoint: "/v1/admin/incidents",
        icon: "0xe8c8",
    },
    AdminUiPage {
        route: "changes",
        label: "Significant Changes",
        ui_endpoint: "/v1/admin/ui/changes",
        data_endpoint: "/v1/admin/changes",
        icon: "0xe8b5",
    },
    AdminUiPage {
        route: "complaints",
        label: "Complaints",
        ui_endpoint: "/v1/admin/ui/complaints",
        data_endpoint: "/v1/admin/complaints",
        icon: "0xe263",
    },
    AdminUiPage {
        route: "policies",
        label: "Policies",
        ui_endpoint: "/v1/admin/ui/policies",
        data_endpoint: "/v1/admin/policies",
        icon: "0xe8d7",
    },
    AdminUiPage {
        route: "records",
        label: "Retention Records",
        ui_endpoint: "/v1/admin/ui/records",
        data_endpoint: "/v1/admin/records",
        icon: "0xe8ef",
    },
    AdminUiPage {
        route: "registry",
        label: "Registry",
        ui_endpoint: "/v1/admin/ui/registry",
        data_endpoint: "/v1/admin/registry/jurisdictions",
        icon: "0xe57f",
    },
    AdminUiPage {
        route: "settings",
        label: "Settings",
        ui_endpoint: "/v1/admin/ui/settings",
        data_endpoint: "/v1/admin/settings",
        icon: "0xe57f",
    },
];

/// The admin UI page routes this service publishes (contract-test input).
#[allow(dead_code)]
pub fn admin_ui_pages() -> Vec<&'static str> {
    ADMIN_UI_PAGES.iter().map(|page| page.route).collect()
}

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "scope-mirror",
    description:
        "Action-granular scope permits for chain8:regulatory over the live effective scope set.",
    policies: SCOPE_MIRROR_POLICIES,
    schema: None,
    mode: "enforced",
    default_enabled: true,
}];

const ERROR_CODES: &[ErrorCode] = &[ErrorCode {
    enum_name: "Invalid",
    error_code: "chain8.regulatory.invalid",
    status_code: 400,
}];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

/// Static service identity used by registration and drift tests.
#[allow(dead_code)]
pub fn service_info() -> (&'static str, &'static str, &'static str, &'static str) {
    (
        "chain8:regulatory",
        "chain8-regulatory",
        "/v1/health",
        "/openapi.json",
    )
}

/// Print the registration JSON for a requested section.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    #[cfg(not(test))]
    let dump: fn() -> serde_json::Value = crate::OPENAPI_DUMP;
    #[cfg(test)]
    let dump: fn() -> serde_json::Value = || serde_json::Value::Null;

    let reg = Registration {
        service_type: "chain8:regulatory",
        subdomain: "chain8-regulatory",
        exposure: "internal",
        health_path: "/v1/health",
        admin_scopes: ADMIN_SCOPES,
        error_codes: ERROR_CODES,
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(AdminUi {
            label: "Regulatory",
            icon: "0xe1b1",
            service_flag: "chain8:regulatory",
            pages: ADMIN_UI_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: &[],
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: dump,
    };
    sentin8::registration::print_registration(section, &reg, dump)
}
