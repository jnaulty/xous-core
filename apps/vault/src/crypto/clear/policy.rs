//! What the user must do to approve a review (spec §1.6, owner decisions
//! D1 and D13).
//!
//! - Blind signing is a persistent setting, off by default. Once enabled it stays on (D1); every blind
//!   request still shows the blind screen and can be rejected.
//! - The Sui generic view is allowed with blind signing off (D13).

/// Pref key in `vault.prefs`.
pub const BLIND_SIGN_PREF: &str = "crypto.blind_sign";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlindSign {
    Off,
    On,
}

impl BlindSign {
    pub fn from_pref(v: Option<&str>) -> Self {
        match v {
            Some("on") => BlindSign::On,
            _ => BlindSign::Off,
        }
    }

    pub fn as_pref(&self) -> &'static str {
        match self {
            BlindSign::On => "on",
            BlindSign::Off => "off",
        }
    }
}

/// How the user confirms (or that the device refuses outright).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    /// Plain approve/reject.
    YesNo,
    /// User must type this word.
    Typed(&'static str),
    /// Refuse without asking: blind signing is off.
    RefuseBlindOff,
}

pub fn confirmation(review: &super::Review, setting: BlindSign) -> Confirm {
    use super::Coverage::*;
    match (review.coverage, setting) {
        (Blind, BlindSign::Off) => Confirm::RefuseBlindOff,
        (Blind, BlindSign::On) => Confirm::Typed("blind"),
        // Handing control of the account to another key: its own word, so it
        // is never approved by habit (the same "yes" as a fee warning).
        _ if review
            .badges
            .iter()
            .any(|b| matches!(b, super::Badge::AliasNotYours | super::Badge::AliasMixed)) =>
        {
            Confirm::Typed("control")
        }
        (Generic, _) => Confirm::Typed("yes"),
        (Full, _) if review.needs_typed_confirm() => Confirm::Typed("yes"),
        (Full, _) => Confirm::YesNo,
    }
}

/// Shown when a blind request arrives with the setting off.
pub const BLIND_OFF_MESSAGE: &str = "Blind signing is off.\nThis request could not be decoded, so it was refused.\nTo allow it: Crypto menu > Blind signing.";

#[cfg(test)]
mod tests {
    use super::super::{Badge, Coverage, Review};
    use super::*;

    #[test]
    fn test_confirmation_levels() {
        let mut r = Review::new("t", "c");
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::YesNo);
        r.badge(Badge::UnlimitedApproval);
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));
        r.coverage = Coverage::Generic;
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));
        r.coverage = Coverage::Blind;
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::RefuseBlindOff);
        assert_eq!(confirmation(&r, BlindSign::On), Confirm::Typed("blind"));
        assert_eq!(BlindSign::from_pref(None), BlindSign::Off);
        assert_eq!(BlindSign::from_pref(Some("garbage")), BlindSign::Off);
    }

    /// A plain send to someone else is shown but needs only yes/no; the
    /// drainer shape (whole gas coin to an unknown address) still needs the
    /// typed word.
    #[test]
    fn test_recipient_not_self_alone_is_yes_no() {
        let mut r = Review::new("t", "c");
        r.badge(Badge::RecipientNotSelf);
        assert!(!r.needs_typed_confirm());
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::YesNo);
        assert!(super::super::render(&r).starts_with("Note: Recipient is not your account\n"));

        r.badge(Badge::WholeGasCoin);
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));

        let mut r = Review::new("t", "c");
        r.badge(Badge::RecipientNotSelf);
        r.coverage = Coverage::Generic;
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));

        let mut r = Review::new("t", "c");
        r.badge(Badge::RecipientNotSelf);
        r.badge(Badge::ZeroAddress);
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));
    }
}
