// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! SDUI contract tests for the Chain8:Regulatory operator surface.
//!
//! Every page the registration publishes must resolve to a definition, and
//! every data endpoint a definition points at must be a route the service
//! actually serves. A page registered without a definition (or a definition
//! pointing at a dead endpoint) is a blank console page in production, so the
//! contract is pinned here.

/// Every page registered in `admin_ui` resolves to a definition.
#[test]
fn every_registered_page_resolves() {
    let pages = registration_pages();
    assert!(!pages.is_empty(), "the service registers at least one page");
    for route in &pages {
        let def = chain8_regulatory::admin_ui::page_definition(route);
        assert!(
            def.is_some(),
            "registered page '{route}' has no SDUI definition"
        );
    }
}

/// An unknown page route resolves to `None` (the handler returns 404).
#[test]
fn unknown_page_has_no_definition() {
    assert!(chain8_regulatory::admin_ui::page_definition("does-not-exist").is_none());
}

/// Every data endpoint a definition points at is served by the router.
#[tokio::test]
async fn every_page_data_endpoint_is_served() {
    let router: axum::Router<chain8_regulatory::handlers::AppState> =
        chain8_regulatory::server::routes(axum::Router::new());
    let served: Vec<String> = sentin8::shell::drift_guard::served_routes(&router)
        .into_iter()
        .map(|r| r.path)
        .collect();
    for route in registration_pages() {
        let def = chain8_regulatory::admin_ui::page_definition(&route).expect("page resolves");
        for widget in &def.widgets {
            let json = serde_json::to_value(widget).expect("widget serializes");
            let Some(endpoint) = json.get("data_endpoint").and_then(|v| v.as_str()) else {
                continue;
            };
            // A data endpoint is admin-relative (`/overview`); the route is
            // served at `/v1/admin{endpoint}`.
            let path = format!("/v1/admin{endpoint}");
            assert!(
                served.iter().any(|p| p == &path),
                "page '{route}' reads {path}, which the router does not serve"
            );
        }
    }
}

/// The registered page routes, read from the service registration itself.
fn registration_pages() -> Vec<String> {
    chain8_regulatory::registration::admin_ui_pages()
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// A select field publishes a non-empty option list.
///
/// A `FormFieldType::Select` with no options renders an EMPTY dropdown, so an
/// operator cannot complete the form at all: the publish-policy form was
/// exactly that. Every select in every registered page must therefore carry at
/// least one option, and every option must carry a value and a label.
#[test]
fn every_select_field_publishes_options() {
    for route in registration_pages() {
        let def = chain8_regulatory::admin_ui::page_definition(&route).expect("page resolves");
        for widget in &def.widgets {
            let json = serde_json::to_value(widget).expect("widget serializes");
            let Some(fields) = json.get("fields").and_then(|v| v.as_array()) else {
                continue;
            };
            for field in fields {
                let field_type = field.get("field_type").and_then(|v| v.as_str()).unwrap_or("");
                if field_type != "select" {
                    continue;
                }
                let key = field.get("key").and_then(|v| v.as_str()).unwrap_or("");
                let options = field.get("options").and_then(|v| v.as_array());
                assert!(
                    options.is_some_and(|o| !o.is_empty()),
                    "page '{route}' renders a select field '{key}' with no options"
                );
                for option in options.expect("options present") {
                    let value = option.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    let label = option.get("label").and_then(|v| v.as_str()).unwrap_or("");
                    assert!(
                        !value.is_empty() && !label.is_empty(),
                        "page '{route}' field '{key}' has an option without value or label"
                    );
                }
            }
        }
    }
}
