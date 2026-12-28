// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! Deployment regulatory profile (`DESIGN.md` §3 - configuration).
//!
//! Jurisdictions, regulators, rule profiles, return templates and filing
//! obligations are registry rows, never code constants. A deployment loads its
//! profile through the operator surface; a second jurisdiction is another
//! profile row, never a release. The seed file is data: [`SEED_PROFILE`] is
//! compiled in so an operator can apply it from a fresh environment, and the
//! apply is idempotent so an operator's later edits survive a re-seed.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The embedded deployment regulatory profile.
pub const SEED_PROFILE: &str = include_str!("../seed/profile.json");

/// One jurisdiction's deadline profile.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SeedRuleProfile {
    /// Rule version.
    pub rule_version: i64,
    /// Complaint acknowledgement window, in days.
    pub complaint_ack_days: i32,
    /// Complaint resolution window, in days.
    pub complaint_resolution_days: i32,
    /// Fee-change notice window, in days.
    pub fee_notice_days: i32,
    /// Standard significant-change notice window, in days.
    pub standard_change_days: i32,
    /// Data-change notice window, in days.
    pub data_change_days: i32,
    /// Location-change notice window, in days.
    pub location_change_days: i32,
    /// Annual policy review cadence, in months.
    pub annual_review_months: i32,
    /// Independent policy review cadence, in months.
    pub independent_review_months: i32,
    /// Record retention horizon after a record stops demonstrating compliance,
    /// in months.
    pub retention_months: i32,
}

/// One regulator row in a jurisdiction.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SeedRegulator {
    /// Regulator identifier.
    pub regulator_id: i64,
    /// Regulator name.
    pub name: String,
}

/// One approved return template: the field set the jurisdiction allows in
/// public copy, and the approved caption per language for each field.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SeedTemplate {
    /// Template identifier.
    pub template_id: i64,
    /// Asset identifier the template applies to.
    pub asset_id: i64,
    /// Template version.
    pub version: i64,
    /// Allowed public metric fields.
    pub fields: Vec<String>,
    /// Captions per field, one per required language.
    pub captions: serde_json::Value,
}

/// One active filing obligation for an asset.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SeedObligation {
    /// Obligation identifier.
    pub obligation_id: Uuid,
    /// Asset identifier.
    pub asset_id: i64,
    /// Template identifier.
    pub template_id: i64,
    /// Rule version governing the obligation.
    pub rule_version: i64,
}

/// One jurisdiction and everything its profile carries.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SeedJurisdiction {
    /// Jurisdiction identifier.
    pub jurisdiction_id: i64,
    /// Jurisdiction name.
    pub name: String,
    /// Regulators in the jurisdiction.
    #[serde(default)]
    pub regulators: Vec<SeedRegulator>,
    /// Deadline profiles, one per rule version.
    #[serde(default)]
    pub rule_profiles: Vec<SeedRuleProfile>,
    /// Approved return templates.
    #[serde(default)]
    pub return_templates: Vec<SeedTemplate>,
    /// Active filing obligations.
    #[serde(default)]
    pub filing_obligations: Vec<SeedObligation>,
}

/// The deployment regulatory profile.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedProfile {
    /// Jurisdictions the deployment reports to.
    pub jurisdictions: Vec<SeedJurisdiction>,
}

/// Validate one jurisdiction row.
///
/// # Errors
/// Returns a message when a field cannot form a valid registry row.
pub fn validate(jurisdiction: &SeedJurisdiction) -> Result<(), String> {
    if jurisdiction.jurisdiction_id <= 0 {
        return Err("jurisdiction_id must be positive".into());
    }
    if jurisdiction.name.trim().is_empty() {
        return Err(format!(
            "jurisdiction {} needs a name",
            jurisdiction.jurisdiction_id
        ));
    }
    for regulator in &jurisdiction.regulators {
        if regulator.regulator_id <= 0 || regulator.name.trim().is_empty() {
            return Err(format!(
                "jurisdiction {} has a regulator with no id or name",
                jurisdiction.jurisdiction_id
            ));
        }
    }
    for profile in &jurisdiction.rule_profiles {
        if profile.rule_version <= 0 {
            return Err(format!(
                "jurisdiction {} has a rule profile with no version",
                jurisdiction.jurisdiction_id
            ));
        }
        let windows = [
            profile.complaint_ack_days,
            profile.complaint_resolution_days,
            profile.fee_notice_days,
            profile.standard_change_days,
            profile.data_change_days,
            profile.location_change_days,
            profile.annual_review_months,
            profile.independent_review_months,
            profile.retention_months,
        ];
        if windows.iter().any(|value| *value < 0) {
            return Err(format!(
                "jurisdiction {} rule version {} has a negative window",
                jurisdiction.jurisdiction_id, profile.rule_version
            ));
        }
    }
    for template in &jurisdiction.return_templates {
        if template.template_id <= 0 || template.asset_id <= 0 || template.version <= 0 {
            return Err(format!(
                "jurisdiction {} has a return template with a non-positive identifier",
                jurisdiction.jurisdiction_id
            ));
        }
        if template.fields.is_empty() {
            return Err(format!(
                "jurisdiction {} return template {} names no fields",
                jurisdiction.jurisdiction_id, template.template_id
            ));
        }
        let captions = template.captions.as_object().ok_or_else(|| {
            format!(
                "jurisdiction {} return template {} captions must be an object keyed by field",
                jurisdiction.jurisdiction_id, template.template_id
            )
        })?;
        for field in &template.fields {
            let labels = captions
                .get(field)
                .and_then(|value| value.as_array())
                .ok_or_else(|| {
                    format!(
                        "jurisdiction {} return template {} has no captions for field {field}",
                        jurisdiction.jurisdiction_id, template.template_id
                    )
                })?;
            if labels.is_empty()
                || labels
                    .iter()
                    .any(|label| label.as_str().map(str::trim).unwrap_or("").is_empty())
            {
                return Err(format!(
                    "jurisdiction {} return template {field} has an empty or blank caption",
                    jurisdiction.jurisdiction_id
                ));
            }
        }
    }
    Ok(())
}

/// Parse one profile document.
///
/// # Errors
/// Returns a message when the document does not decode, validates a row as
/// invalid, or repeats a jurisdiction identifier.
pub fn parse(json: &str) -> Result<SeedProfile, String> {
    let profile: SeedProfile = serde_json::from_str(json)
        .map_err(|error| format!("invalid regulatory profile: {error}"))?;
    let mut ids = std::collections::BTreeSet::new();
    for jurisdiction in &profile.jurisdictions {
        validate(jurisdiction)?;
        if !ids.insert(jurisdiction.jurisdiction_id) {
            return Err(format!(
                "regulatory profile repeats jurisdiction {}",
                jurisdiction.jurisdiction_id
            ));
        }
    }
    if profile.jurisdictions.is_empty() {
        return Err("regulatory profile: no jurisdictions".into());
    }
    Ok(profile)
}

/// Parse the embedded deployment profile.
///
/// # Errors
/// Returns a message when the embedded profile is not a valid profile.
pub fn profile() -> Result<SeedProfile, String> {
    parse(SEED_PROFILE)
}

/// Apply one profile to an env's regulatory registry. Idempotent: a row
/// already present is left untouched, so an operator's edits are not reset.
///
/// # Errors
/// Returns the database error text when an insert fails.
pub async fn apply(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    profile: &SeedProfile,
) -> Result<usize, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await?;
    let mut inserted = 0usize;
    for jurisdiction in &profile.jurisdictions {
        inserted += sqlx::query(
            "INSERT INTO regulatory.jurisdictions (env_id, jurisdiction_id, name) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (env_id, jurisdiction_id) DO NOTHING",
        )
        .bind(env_id)
        .bind(jurisdiction.jurisdiction_id)
        .bind(jurisdiction.name.trim())
        .execute(&mut *tx)
        .await?
        .rows_affected() as usize;
        for regulator in &jurisdiction.regulators {
            inserted += sqlx::query(
                "INSERT INTO regulatory.regulators \
                 (env_id, regulator_id, jurisdiction_id, name) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (env_id, regulator_id) DO NOTHING",
            )
            .bind(env_id)
            .bind(regulator.regulator_id)
            .bind(jurisdiction.jurisdiction_id)
            .bind(regulator.name.trim())
            .execute(&mut *tx)
            .await?
            .rows_affected() as usize;
        }
        for rule in &jurisdiction.rule_profiles {
            inserted += sqlx::query(
                "INSERT INTO regulatory.rule_profiles \
                 (env_id, jurisdiction_id, rule_version, complaint_ack_days, \
                  complaint_resolution_days, fee_notice_days, standard_change_days, \
                  data_change_days, location_change_days, annual_review_months, \
                  independent_review_months, retention_months) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
                 ON CONFLICT (env_id, jurisdiction_id, rule_version) DO NOTHING",
            )
            .bind(env_id)
            .bind(jurisdiction.jurisdiction_id)
            .bind(rule.rule_version)
            .bind(rule.complaint_ack_days)
            .bind(rule.complaint_resolution_days)
            .bind(rule.fee_notice_days)
            .bind(rule.standard_change_days)
            .bind(rule.data_change_days)
            .bind(rule.location_change_days)
            .bind(rule.annual_review_months)
            .bind(rule.independent_review_months)
            .bind(rule.retention_months)
            .execute(&mut *tx)
            .await?
            .rows_affected() as usize;
        }
        for template in &jurisdiction.return_templates {
            inserted += sqlx::query(
                "INSERT INTO regulatory.return_templates \
                 (env_id, template_id, jurisdiction_id, asset_id, version, fields, captions) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (env_id, template_id) DO NOTHING",
            )
            .bind(env_id)
            .bind(template.template_id)
            .bind(jurisdiction.jurisdiction_id)
            .bind(template.asset_id)
            .bind(template.version)
            .bind(&template.fields)
            .bind(&template.captions)
            .execute(&mut *tx)
            .await?
            .rows_affected() as usize;
        }
        for obligation in &jurisdiction.filing_obligations {
            inserted += sqlx::query(
                "INSERT INTO regulatory.filing_obligations \
                 (env_id, obligation_id, asset_id, jurisdiction_id, template_id, \
                  rule_version, active) \
                 VALUES ($1, $2, $3, $4, $5, $6, true) \
                 ON CONFLICT (env_id, obligation_id) DO NOTHING",
            )
            .bind(env_id)
            .bind(obligation.obligation_id)
            .bind(obligation.asset_id)
            .bind(jurisdiction.jurisdiction_id)
            .bind(obligation.template_id)
            .bind(obligation.rule_version)
            .execute(&mut *tx)
            .await?
            .rows_affected() as usize;
        }
    }
    tx.commit().await?;
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_profile_parses() {
        let profile = profile().expect("embedded profile is valid");
        assert!(!profile.jurisdictions.is_empty());
    }

    #[test]
    fn a_blank_caption_is_refused() {
        let json = r#"{"jurisdictions":[{"jurisdiction_id":1,"name":"X",
            "return_templates":[{"template_id":1,"asset_id":1,"version":1,
            "fields":["issued"],"captions":{"issued":["ok"," "]}}]}]}"#;
        assert!(parse(json).is_err());
    }

    #[test]
    fn a_negative_window_is_refused() {
        let json = r#"{"jurisdictions":[{"jurisdiction_id":1,"name":"X",
            "rule_profiles":[{"rule_version":1,"complaint_ack_days":-1,
            "complaint_resolution_days":30,"fee_notice_days":7,
            "standard_change_days":7,"data_change_days":30,
            "location_change_days":60,"annual_review_months":12,
            "independent_review_months":36,"retention_months":60}]}]}"#;
        assert!(parse(json).is_err());
    }

    #[test]
    fn a_template_missing_a_field_caption_is_refused() {
        let json = r#"{"jurisdictions":[{"jurisdiction_id":1,"name":"X",
            "return_templates":[{"template_id":1,"asset_id":1,"version":1,
            "fields":["issued","redeemed"],
            "captions":{"issued":["ok","ok"]}}]}]}"#;
        assert!(parse(json).is_err());
    }
}
