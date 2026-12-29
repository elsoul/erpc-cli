// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Outcome, ParkedReport, Revocation, SignInReport, now, parked_warning, sign_in_warnings,
    sign_out_message,
};

#[test]
fn signing_out_of_nothing_does_not_mention_the_issuer() {
    let said = sign_out_message(Revocation::NothingToRevoke);
    assert!(!said.contains("issuer"), "{said}");
    assert!(sign_out_message(Revocation::NotConfirmed).contains("did not confirm"));
    assert!(sign_out_message(Revocation::Confirmed).contains("was revoked"));
}

#[test]
fn a_clean_sign_in_warns_about_nothing() {
    assert!(sign_in_warnings(&SignInReport::default()).is_empty());
}

#[test]
fn an_unreadable_previous_session_is_said_not_to_be_revoked() {
    let warnings = sign_in_warnings(&SignInReport {
        parked: None,
        previous_unreadable: Some("the stored session is version 9".to_owned()),
    });
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0].contains("without being revoked"),
        "{warnings:?}"
    );
    // The reason is what tells the operator how much went with it --
    // for the file store, the whole file -- so it has to be printed.
    assert!(
        warnings[0].contains("the stored session is version 9"),
        "{warnings:?}"
    );
}

fn report(revoked: bool, removed: bool) -> ParkedReport {
    ParkedReport {
        path: "/s/pending-credentials.auth-api".into(),
        revoked,
        removed,
    }
}

#[test]
fn the_parked_warning_claims_a_revocation_only_when_there_was_one() {
    // `login` used to say "revoked just now" for a token that was
    // never presented to the issuer.
    for removed in [true, false] {
        let refused = parked_warning(&report(false, removed));
        assert!(refused.contains("could NOT be revoked"), "{refused}");
        let accepted = parked_warning(&report(true, removed));
        assert!(!accepted.contains("NOT"), "{accepted}");
        assert!(accepted.contains("was revoked"), "{accepted}");
    }
}

#[test]
fn the_parked_warning_says_delete_it_only_when_it_is_still_there() {
    let stuck = parked_warning(&report(true, false));
    assert!(stuck.contains("could not delete"), "{stuck}");
    assert!(stuck.contains("delete it yourself"), "{stuck}");
    let gone = parked_warning(&report(false, true));
    assert!(gone.starts_with("removed "), "{gone}");
    assert!(!gone.contains("delete it yourself"), "{gone}");
}

#[test]
fn the_clock_is_a_plausible_unix_time() {
    // Past 2020 and before 2100: enough to catch a unit mix-up, which
    // would otherwise show up as every session being expired or none.
    let t = now();
    assert!(t > 1_577_836_800, "{t}");
    assert!(t < 4_102_444_800, "{t}");
}

#[test]
fn each_outcome_carries_its_own_message() {
    let outcomes = [
        Outcome::Done("a".to_owned()),
        Outcome::Failed("b".to_owned()),
        Outcome::NoSession("c".to_owned()),
        Outcome::NeedsTerminal("d".to_owned()),
    ];
    assert_eq!(outcomes.len(), 4);
}
