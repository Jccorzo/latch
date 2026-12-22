//! Reading Windows access rules from their text form (SDDL).
//!
//! Windows writes the owner of an object and the list of who may use it as
//! text, for example `O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;SY)`. Judging that
//! text needs no Windows call, so it is tested on every system.

/// Who can get at an object, judged against one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    /// Only the user, the system itself and the computer's administrators.
    Private,
    /// The object belongs to another user, who can change its access rules.
    OtherOwner,
    /// Others are let in, named as SDDL names them (`WD` is everyone, `BU`
    /// the group of all users). Empty when there are no access rules at all,
    /// which lets everybody in.
    OpenTo(Vec<String>),
}

/// The owner in `sddl`, as an alias or a security identifier.
pub(crate) fn owner(sddl: &str) -> Option<&str> {
    let rest = sddl.strip_prefix("O:")?;
    // The next section starts with one letter and a colon.
    let end = rest.find(':').map_or(rest.len(), |colon| colon.saturating_sub(1));
    rest.get(..end).filter(|owner| !owner.is_empty())
}

/// Judges the owner and access list in `sddl`. `user` is the user's name as
/// SDDL writes it.
pub(crate) fn access(sddl: &str, user: &str) -> Access {
    // The system and the administrators can get at any file anyway.
    let trusted = |who: &str| [user, "SY", "BA"].contains(&who);
    if !owner(sddl).is_some_and(trusted) {
        return Access::OtherOwner;
    }
    let Some((_, list)) = sddl.split_once("D:") else { return Access::OpenTo(Vec::new()) };
    if list.starts_with("NO_ACCESS_CONTROL") {
        return Access::OpenTo(Vec::new());
    }
    let mut others: Vec<String> = Vec::new();
    for rule in rules(list) {
        let fields: Vec<&str> = rule.split(';').collect();
        // Type, flags, rights, two object types, who.
        let kind = fields[0];
        let who = fields.get(5).copied().unwrap_or("?");
        let denies = matches!(kind, "D" | "OD" | "XD");
        // "Creator owner" and "owner rights" stand for the owner.
        if !denies && !trusted(who) && who != "CO" && who != "OW" && !others.iter().any(|o| o == who) {
            others.push(who.to_owned());
        }
    }
    if others.is_empty() {
        Access::Private
    } else {
        Access::OpenTo(others)
    }
}

/// The content of each outermost pair of parentheses.
fn rules(list: &str) -> Vec<&str> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0usize, 0);
    for (at, c) in list.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    start = at + 1;
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(&list[start..at]);
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn the_owner_is_found_as_alias_and_as_identifier() {
        assert_eq!(owner("O:BAG:SYD:P(A;;FA;;;SY)"), Some("BA"));
        assert_eq!(owner(&format!("O:{ME}G:DUD:(A;;FA;;;SY)")), Some(ME));
        assert_eq!(owner(&format!("O:{ME}")), Some(ME));
        assert_eq!(owner("D:(A;;FA;;;SY)"), None);
        assert_eq!(owner(""), None);
        assert_eq!(owner("O:"), None);
    }

    #[test]
    fn a_directory_in_the_profile_is_private() {
        let inherited = format!("O:{ME}G:{ME}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;{ME})");
        assert_eq!(access(&inherited, ME), Access::Private);
        let by_admin = format!("O:BAD:PAI(A;OICIIO;GA;;;CO)(A;;FA;;;{ME})");
        assert_eq!(access(&by_admin, ME), Access::Private);
        // A rule that keeps somebody out does not let them in. An empty list
        // lets nobody in.
        assert_eq!(access(&format!("O:{ME}D:(D;;FA;;;WD)(A;;FA;;;{ME})"), ME), Access::Private);
        assert_eq!(access(&format!("O:{ME}D:P"), ME), Access::Private);
        // The built-in administrator account has an alias.
        assert_eq!(access("O:LAD:P(A;;FA;;;LA)", "LA"), Access::Private);
    }

    #[test]
    fn anybody_else_is_named() {
        let drive_root = format!("O:{ME}D:AI(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)");
        assert_eq!(access(&drive_root, ME), Access::OpenTo(vec!["BU".into(), "AU".into()]));
        let conditional = format!("O:{ME}D:(XA;;FX;;;WD;(@User.Title==\"PM\"))(A;;FA;;;{ME}2)");
        assert_eq!(access(&conditional, ME), Access::OpenTo(vec!["WD".into(), format!("{ME}2")]));
        assert_eq!(access(&format!("O:{ME}D:(broken)"), ME), Access::OpenTo(vec!["?".into()]));
        assert_eq!(access(&format!("O:{ME}D:NO_ACCESS_CONTROL"), ME), Access::OpenTo(vec![]));
        assert_eq!(access(&format!("O:{ME}"), ME), Access::OpenTo(vec![]));
        assert_eq!(access("O:S-1-5-21-9-9-9-1002D:(A;;FA;;;SY)", ME), Access::OtherOwner);
        assert_eq!(access("", ME), Access::OtherOwner);
    }
}
