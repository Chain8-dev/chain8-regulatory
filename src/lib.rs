// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
// SPDX-License-Identifier: Apache-2.0

//! Reproducible filing projections, calendar rules and service runtime.
pub mod admin_ui;
pub mod auth;
pub mod config;
pub mod handlers;
pub mod openapi;
pub mod policy;
pub mod registration;
pub mod seed;
pub mod server;

#[allow(dead_code)]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::RegulatoryOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};

use chrono::{Days, Months, NaiveDate};
use std::collections::{BTreeMap, BTreeSet};

/// Scope of an externally reviewed rule set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub environment: u64,
    pub asset: u64,
    pub jurisdiction: u64,
    pub version: u64,
}

/// Evidence classes must all be independently verified before activation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Approval {
    Operator,
    Issuer,
    Registration,
    Legal,
    Custody,
    Rail,
    Signing,
    ValidatorAccess,
    Publication,
}

/// A missing, expired or incorrectly scoped approval leaves the asset in draft.
pub fn eligible(
    scope: Scope,
    day: NaiveDate,
    verified: &BTreeMap<Approval, (Scope, u64, NaiveDate)>,
) -> bool {
    use Approval::*;
    ![
        scope.environment,
        scope.asset,
        scope.jurisdiction,
        scope.version,
    ]
    .contains(&0)
        && [
            Operator,
            Issuer,
            Registration,
            Legal,
            Custody,
            Rail,
            Signing,
            ValidatorAccess,
            Publication,
        ]
        .iter()
        .all(|kind| {
            verified.get(kind).is_some_and(|(bound, reference, until)| {
                *bound == scope && *reference != 0 && *until >= day
            })
        })
}

/// The deadline profile of one jurisdiction at one rule version.
///
/// Read from `regulatory.rule_profiles`; never a constant in code. A second
/// jurisdiction is another profile row, not a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleProfile {
    /// Days to acknowledge a complaint after receipt.
    pub complaint_ack_days: u32,
    /// Days to resolve a complaint after receipt.
    pub complaint_resolution_days: u32,
    /// Days before a fee change takes effect that the notice is due.
    pub fee_notice_days: u32,
    /// Days before a standard change takes effect that the notice is due.
    pub standard_change_days: u32,
    /// Days before a data change takes effect that the notice is due.
    pub data_change_days: u32,
    /// Days before a location change takes effect that the notice is due.
    pub location_change_days: u32,
    /// Months between annual policy reviews.
    pub annual_review_months: u32,
    /// Months between independent policy reviews.
    pub independent_review_months: u32,
    /// Months a record is retained after it stops demonstrating compliance.
    pub retention_months: u32,
}

/// A deadline kind the profile can resolve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    /// Incident notice; due on the day the incident occurs.
    Incident,
    /// Incident follow-up update; due on the day measures are taken.
    IncidentUpdate,
    /// Notice anchored on the day the issuer becomes aware.
    OnAwareness,
    /// Complaint acknowledgment.
    ComplaintAck,
    /// Complaint resolution.
    ComplaintResolution,
    /// Fee-change notice.
    FeeNotice,
    /// Standard category change notice.
    StandardChange,
    /// Personal or financial information change notice.
    DataChange,
    /// Data-location change notice.
    LocationChange,
    /// Annual policy review.
    AnnualReview,
    /// Independent policy review.
    IndependentReview,
    /// Retention horizon after cessation.
    Retention,
}

impl Clock {
    /// For changes the anchor is the effective day; other clocks run from the
    /// triggering event. Every window comes from the supplied profile.
    pub fn deadline(self, anchor: NaiveDate, profile: &RuleProfile) -> Option<NaiveDate> {
        match self {
            Self::Incident | Self::IncidentUpdate | Self::OnAwareness => Some(anchor),
            Self::ComplaintAck => {
                anchor.checked_add_days(Days::new(profile.complaint_ack_days.into()))
            }
            Self::ComplaintResolution => {
                anchor.checked_add_days(Days::new(profile.complaint_resolution_days.into()))
            }
            Self::FeeNotice => anchor.checked_sub_days(Days::new(profile.fee_notice_days.into())),
            Self::StandardChange => {
                anchor.checked_sub_days(Days::new(profile.standard_change_days.into()))
            }
            Self::DataChange => anchor.checked_sub_days(Days::new(profile.data_change_days.into())),
            Self::LocationChange => {
                anchor.checked_sub_days(Days::new(profile.location_change_days.into()))
            }
            Self::AnnualReview => {
                anchor.checked_add_months(Months::new(profile.annual_review_months))
            }
            Self::IndependentReview => {
                anchor.checked_add_months(Months::new(profile.independent_review_months))
            }
            Self::Retention => anchor.checked_add_months(Months::new(profile.retention_months)),
        }
    }
}

/// Only off-chain records can expire; active compliance evidence and holds
/// never expire here. The horizon comes from the jurisdiction's profile.
pub fn retention_elapsed(
    ceased: Option<NaiveDate>,
    held: bool,
    today: NaiveDate,
    profile: &RuleProfile,
) -> bool {
    !held
        && ceased
            .and_then(|day| Clock::Retention.deadline(day, profile))
            .is_some_and(|end| today > end)
}

/// Historical issuance or redemption with residency fixed when the event occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Movement {
    pub scope: Scope,
    pub day: NaiveDate,
    pub id: u64,
    pub residency: u64,
    pub units: u64,
    pub redemption: bool,
}

/// Finalized close with a matching valuation. Breaches are reportable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Close {
    pub scope: Scope,
    pub height: u64,
    pub root: [u8; 32],
    pub evidence: u64,
    pub supply: u64,
    /// Per-unit value on the asset's backing basis.
    pub par: u64,
    /// The backing basis the breach test is computed on: `par`, `nav` or
    /// `quantity` (`design/asset-types.md` section 3.1).
    pub basis: String,
    pub reserve: u64,
}

/// Private schedule, including evidence that cannot be released by default.
#[derive(Debug, PartialEq, Eq)]
pub struct Filing {
    scope: Scope,
    closes: BTreeMap<NaiveDate, Close>,
    accountant: u64,
    issued: u64,
    redeemed: u64,
    breaches: u64,
}

/// The complete set of possible public metrics. Evidence is not a public metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Field {
    Issued,
    Redeemed,
    Breaches,
}

/// Approved language-specific captions and metric values, separate from private
/// evidence. The caption list carries one entry per required language and is
/// sized by the jurisdiction's return template, never fixed at two.
pub type PublicCopy = BTreeMap<Field, (Vec<String>, u64)>;

impl Filing {
    /// Reject missing days, conflicting deliveries, arithmetic overflow and mixed scopes.
    pub fn generate(
        scope: Scope,
        start: NaiveDate,
        end: NaiveDate,
        closes: BTreeMap<NaiveDate, Close>,
        events: &[Movement],
        accountant: u64,
    ) -> Option<Self> {
        if [
            scope.environment,
            scope.asset,
            scope.jurisdiction,
            scope.version,
            accountant,
        ]
        .contains(&0)
            || end < start
            || closes.len() as i64 != (end - start).num_days() + 1
        {
            return None;
        }
        let mut breaches = 0;
        let mut last = 0;
        for (day, close) in &closes {
            if !(start..=end).contains(day)
                || close.scope != scope
                || close.height <= last
                || close.root == [0; 32]
                || close.evidence == 0
                || close.par == 0
                || !matches!(close.basis.as_str(), "par" | "nav" | "quantity")
            {
                return None;
            }
            last = close.height;
            // A breach is reserve below supply times the pinned per-unit value
            // on the asset's declared backing basis; the basis is the declared
            // rule, never a constant (`design/asset-types.md` section 3.1).
            breaches += u64::from(close.reserve < close.supply.checked_mul(close.par)?);
        }
        let mut seen = BTreeMap::new();
        let (mut issued, mut redeemed) = (0u64, 0u64);
        for event in events {
            if event.scope != scope
                || !closes.contains_key(&event.day)
                || [event.id, event.residency, event.units].contains(&0)
            {
                return None;
            }
            if let Some(old) = seen.insert(event.id, event) {
                if old != event {
                    return None;
                }
                continue;
            }
            if event.residency == scope.jurisdiction {
                let count = if event.redemption {
                    &mut redeemed
                } else {
                    &mut issued
                };
                *count = count.checked_add(event.units)?;
            }
        }
        Some(Self {
            scope,
            closes,
            accountant,
            issued,
            redeemed,
            breaches,
        })
    }

    /// Require an exact approved caption template; no fallback to the private schedule.
    ///
    /// The template carries one caption per language the jurisdiction requires;
    /// an empty caption list or a blank caption is refused.
    pub fn publish(
        &self,
        approved_scope: Scope,
        allowed: &BTreeSet<Field>,
        template: &BTreeMap<Field, Vec<String>>,
    ) -> Option<PublicCopy> {
        if self.scope != approved_scope || allowed.is_empty() || template.keys().ne(allowed.iter())
        {
            return None;
        }
        template
            .iter()
            .map(|(field, labels)| {
                if labels.is_empty() || labels.iter().any(|label| label.trim().is_empty()) {
                    return None;
                }
                let value = match field {
                    Field::Issued => self.issued,
                    Field::Redeemed => self.redeemed,
                    Field::Breaches => self.breaches,
                };
                Some((*field, (labels.clone(), value)))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SCOPE: Scope = Scope {
        environment: 1,
        asset: 2,
        jurisdiction: 3,
        version: 4,
    };
    fn day(number: i32) -> NaiveDate {
        NaiveDate::from_num_days_from_ce_opt(number).unwrap()
    }

    #[test]
    fn incomplete_or_expired_approvals_block_activation() {
        use Approval::*;
        let mut approvals = BTreeMap::new();
        for kind in [
            Operator,
            Issuer,
            Registration,
            Legal,
            Custody,
            Rail,
            Signing,
            ValidatorAccess,
            Publication,
        ] {
            assert!(!eligible(SCOPE, day(1), &approvals));
            approvals.insert(kind, (SCOPE, 1, day(2)));
        }
        assert!(eligible(SCOPE, day(2), &approvals));
        assert!(!eligible(SCOPE, day(3), &approvals));
        assert!(!eligible(
            Scope {
                version: 5,
                ..SCOPE
            },
            day(1),
            &approvals
        ));
    }

    #[test]
    fn private_schedule_and_public_projection_are_distinct() {
        let closes = BTreeMap::from([(
            day(1),
            Close {
                scope: SCOPE,
                height: 1,
                root: [1; 32],
                evidence: 8,
                supply: 9,
                par: 2,
                basis: "par".into(),
                reserve: 17,
            },
        )]);
        let movement = Movement {
            scope: SCOPE,
            day: day(1),
            id: 1,
            residency: 3,
            units: 7,
            redemption: false,
        };
        let other = Movement {
            id: 2,
            residency: 4,
            ..movement
        };
        let generate = |events: &[Movement]| {
            Filing::generate(SCOPE, day(1), day(1), closes.clone(), events, 9)
        };
        let report = generate(&[movement, other, movement]).unwrap();
        assert_eq!(report, generate(&[other, movement]).unwrap());
        assert_eq!((report.issued, report.breaches), (7, 1));
        assert!(generate(&[
            movement,
            Movement {
                units: 9,
                ..movement
            }
        ])
        .is_none());
        assert!(Filing::generate(SCOPE, day(1), day(2), closes, &[], 9).is_none());
        let template = BTreeMap::from([(
            Field::Issued,
            vec!["issued-en".to_string(), "issued-fr".to_string()],
        )]);
        assert!(report.publish(SCOPE, &BTreeSet::new(), &template).is_none());
        let copy = report
            .publish(SCOPE, &BTreeSet::from([Field::Issued]), &template)
            .unwrap();
        assert_eq!(copy.len(), 1);
        assert_eq!(copy[&Field::Issued].1, 7);
    }

    fn close(basis: &str, supply: u64, par: u64, reserve: u64) -> Close {
        Close {
            scope: SCOPE,
            height: 1,
            root: [1; 32],
            evidence: 8,
            supply,
            par,
            basis: basis.into(),
            reserve,
        }
    }

    fn filing_with(closes: BTreeMap<NaiveDate, Close>) -> Option<Filing> {
        Filing::generate(SCOPE, day(1), day(1), closes, &[], 9)
    }

    #[test]
    fn a_breach_is_reserve_below_supply_times_the_per_unit_value_on_the_basis() {
        // supply 9 * per-unit value 2 = 18 required; reserve 17 breaches.
        let breached = filing_with(BTreeMap::from([(day(1), close("par", 9, 2, 17))]))
            .expect("a complete period files");
        assert_eq!(breached.breaches, 1);
        // reserve 18 covers exactly.
        let covered = filing_with(BTreeMap::from([(day(1), close("par", 9, 2, 18))]))
            .expect("a complete period files");
        assert_eq!(covered.breaches, 0);
        // A NAV basis computes the same way: the pinned per-unit value is the
        // NAV, so supply 9 * NAV 3 = 27, reserve 26 breaches and 27 covers.
        assert_eq!(
            filing_with(BTreeMap::from([(day(1), close("nav", 9, 3, 26))]))
                .expect("a complete period files")
                .breaches,
            1
        );
        assert_eq!(
            filing_with(BTreeMap::from([(day(1), close("nav", 9, 3, 27))]))
                .expect("a complete period files")
                .breaches,
            0
        );
        // A quantity basis (spot value) behaves identically.
        assert_eq!(
            filing_with(BTreeMap::from([(day(1), close("quantity", 9, 4, 35))]))
                .expect("a complete period files")
                .breaches,
            1
        );
    }

    #[test]
    fn a_close_with_an_unknown_backing_basis_is_refused() {
        for basis in ["", "spot", "NAV", "par_value"] {
            assert!(
                filing_with(BTreeMap::from([(day(1), close(basis, 9, 2, 99))])).is_none(),
                "basis {basis:?} is refused rather than quietly counted"
            );
        }
        for basis in ["par", "nav", "quantity"] {
            assert!(
                filing_with(BTreeMap::from([(day(1), close(basis, 9, 2, 99))])).is_some(),
                "basis {basis:?} is declared"
            );
        }
    }

    #[test]
    fn clocks_and_holds() {
        use Clock::*;
        // One sample jurisdiction profile; the windows are data, not code.
        let profile = RuleProfile {
            complaint_ack_days: 7,
            complaint_resolution_days: 30,
            fee_notice_days: 7,
            standard_change_days: 7,
            data_change_days: 30,
            location_change_days: 60,
            annual_review_months: 12,
            independent_review_months: 36,
            retention_months: 60,
        };
        for (clock, expected) in [
            (Incident, 100),
            (IncidentUpdate, 100),
            (ComplaintAck, 107),
            (ComplaintResolution, 130),
            (FeeNotice, 93),
            (StandardChange, 93),
            (DataChange, 70),
            (LocationChange, 40),
        ] {
            assert_eq!(clock.deadline(day(100), &profile), Some(day(expected)));
        }
        // A different profile yields different windows without a code change.
        let strict = RuleProfile {
            complaint_resolution_days: 10,
            retention_months: 24,
            ..profile
        };
        assert_eq!(
            ComplaintResolution.deadline(day(100), &strict),
            Some(day(110))
        );
        let end = Retention.deadline(day(1), &profile).unwrap();
        assert!(!retention_elapsed(Some(day(1)), false, end, &profile));
        let next = end.succ_opt().unwrap();
        assert!(!retention_elapsed(Some(day(1)), true, next, &profile));
        assert!(!retention_elapsed(None, false, next, &profile));
        assert!(retention_elapsed(Some(day(1)), false, next, &profile));
        assert!(retention_elapsed(Some(day(1)), false, next, &strict));
    }
}
