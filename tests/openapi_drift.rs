// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! Router drift guard.

use sentin8::shell::drift_guard::{assert_openapi_covers_router, served_routes, spec_pairs};

#[tokio::test]
async fn openapi_spec_covers_every_served_route() {
    let router: axum::Router<chain8_regulatory::handlers::AppState> =
        chain8_regulatory::server::routes(axum::Router::new());
    let served = served_routes(&router);
    let pairs = spec_pairs(
        &<chain8_regulatory::openapi::RegulatoryOpenApi as sentin8::openapi::OpenApi>::openapi(),
    );
    assert_openapi_covers_router(&served, &pairs, &[]);
}

#[test]
fn registration_declares_regulatory_service() {
    let reg = chain8_regulatory::registration::service_info();
    assert_eq!(
        reg,
        (
            "chain8:regulatory",
            "chain8-regulatory",
            "/v1/health",
            "/openapi.json"
        )
    );
}
