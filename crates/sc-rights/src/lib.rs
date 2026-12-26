//! Who can open a file on Windows, and how to make one that only its owner
//! can (threat T456). Unix has this in the standard library; on Windows it
//! takes the system's own calls, which Rust knows only as `unsafe`. They are
//! all in [`windows`], as thin as can be: they give and take the text form of
//! an access list (SDDL). What the text means is decided here, in safe code
//! that is tested on every system.
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{close_folder, close_to_others, create_new, open, who_else};

/// An account or group, by its number (`S-1-5-32-545`), or by the two letters
/// that Windows has for a few when this has no number for them.
pub type Sid = String;

/// Rights with which nobody reads or changes a file, its list or its name.
/// Everything else counts.
const HARMLESS: u32 = READ_ATTRIBUTES | READ_EA | READ_CONTROL | SYNCHRONIZE | EXECUTE;
const READ_EA: u32 = 0x8;
const EXECUTE: u32 = 0x20;
const READ_ATTRIBUTES: u32 = 0x80;
const READ_CONTROL: u32 = 0x2_0000;
const SYNCHRONIZE: u32 = 0x10_0000;

/// Those with letters whom a key file is likely to be open to.
const LETTERS: [(&str, &str); 9] = [
    ("WD", EVERYONE),
    ("AN", "S-1-5-7"),  // nobody signed in
    ("NU", "S-1-5-2"),  // over the network
    ("IU", "S-1-5-4"),  // at the computer
    ("AU", "S-1-5-11"), // everybody signed in
    ("LS", "S-1-5-19"), // two for services
    ("NS", "S-1-5-20"),
    ("BU", "S-1-5-32-545"), // the computer's users
    ("BG", "S-1-5-32-546"), // its guests
];

/// Who besides `me` can read or change the file whose security descriptor is
/// `sddl`. As for SSH's keys, the system itself and the computer's
/// administrators do not count: nothing keeps them out. What this does not
/// understand counts as everyone.
pub fn others(sddl: &str, me: &str) -> Vec<Sid> {
    read(sddl, me).unwrap_or_else(|| vec![EVERYONE.into()])
}

const EVERYONE: &str = "S-1-1-0";

/// `None`: not understood.
fn read(sddl: &str, me: &str) -> Option<Vec<Sid>> {
    // The system, the administrators, and the account that Windows makes as the
    // first of them.
    let trusted = ["SY", "S-1-5-18", "BA", "S-1-5-32-544", "LA"];
    let mut found: Vec<Sid> = Vec::new();
    let mut add = |who: &str| {
        let who = LETTERS.iter().find(|l| l.0 == who).map_or(who, |l| l.1);
        if who != me && !trusted.contains(&who) && !found.iter().any(|f| f == who) {
            found.push(who.into());
        }
    };
    // "O:<sid>G:<sid>D:<flags>(ace)(ace)S:...": none of these letters with a
    // colon is anywhere else outside the brackets.
    let owner = sddl.strip_prefix("O:")?;
    let (owner, rest) = owner.split_once("D:")?;
    let owner = owner.split_once("G:").map_or(owner, |(o, _)| o);
    if owner.is_empty() {
        return None;
    }
    // Whoever owns it can give themselves every right.
    add(owner);
    let (flags, mut aces) = rest.split_at(rest.find('(').unwrap_or(rest.len()));
    // No list at all, which lets everyone in; other than an empty one.
    if flags.contains("NO_ACCESS_CONTROL") {
        return None;
    }
    if !flags.chars().all(|c| "PARI".contains(c)) {
        return None;
    }
    while let Some(ace) = aces.strip_prefix('(') {
        // Conditions have brackets of their own; no key file has any.
        let (ace, more) = ace.split_once(')')?;
        aces = more;
        let part: Vec<&str> = ace.split(';').collect();
        let [kind, flags, rights, _, _, who] = part[..] else {
            return None;
        };
        // One that denies takes nothing from what another list entry says here:
        // which of them counts is a question of their order.
        if ["D", "OD"].contains(&kind) {
            continue;
        }
        if kind != "A" && kind != "OA" {
            return None;
        }
        // For files made in a folder, not for this one.
        if flags.as_bytes().chunks(2).any(|f| f == b"IO") {
            continue;
        }
        // A program in a container, which needs the person's right as well.
        let contained = who == "AC" || who.starts_with("S-1-15-2-") || who.starts_with("S-1-15-3-");
        if !contained && mask(rights)? & !HARMLESS != 0 {
            // The rights of whoever owns it, who is looked at above.
            if who != "OW" && who != "S-1-3-4" {
                add(who);
            }
        }
    }
    aces.is_empty().then_some(found)
}

/// The rights in the third part of an entry.
fn mask(rights: &str) -> Option<u32> {
    if let Some(hex) = rights.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !rights.is_ascii() || rights.len() % 2 != 0 {
        return None;
    }
    let mut all = 0;
    for two in rights.as_bytes().chunks(2) {
        all |= match two {
            b"GA" => 0x1000_0000,
            b"GX" => EXECUTE,
            b"GW" => 0x4000_0000,
            b"GR" => 0x8000_0000,
            b"FA" => 0x1F_01FF,
            b"FR" => 0x12_0089,
            b"FW" => 0x12_0116,
            b"FX" => 0x12_00A0,
            b"RC" => READ_CONTROL,
            b"SD" => 0x1_0000,
            b"WD" => 0x4_0000,
            b"WO" => 0x8_0000,
            // Letters for a directory service, by the bits that they are.
            b"CC" => 0x1,
            b"DC" => 0x2,
            b"LC" => 0x4,
            b"SW" => 0x8,
            b"RP" => 0x10,
            b"WP" => 0x20,
            b"DT" => 0x40,
            b"LO" => 0x80,
            b"CR" => 0x100,
            _ => return None,
        };
    }
    Some(all)
}

/// What a person types to keep `others` out of `path` and let `me` in, in
/// either of Windows' shells and in every language.
pub fn how_to_close(path: &std::path::Path, others: &[Sid], me: &str) -> String {
    let gone: String = others
        .iter()
        .filter(|o| o.starts_with("S-1-"))
        .map(|o| format!(" /remove:g \"*{o}\""))
        .collect();
    format!(
        "icacls \"{}\" /inheritance:r{gone} /grant:r \"*{me}:F\"",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    fn list(dacl: &str) -> Vec<Sid> {
        others(&format!("O:{ME}G:{ME}D:{dacl}"), ME)
    }

    #[test]
    fn t456_a_file_of_ones_own_is_open_to_nobody_else() {
        for own in [
            "P(A;;FA;;;S-1-5-21-1-2-3-1001)",
            // As in a person's own folder.
            "AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-21-1-2-3-1001)",
            "PAI(A;;0x1f01ff;;;S-1-5-18)(A;;FA;;;LA)",
            // Attributes only; for files to come; a container of one's own.
            "(A;;0x100080;;;BU)(A;OICIIO;FA;;;WD)(A;ID;0x1200a9;;;AC)",
            "(D;;FA;;;WD)(A;;FA;;;OW)",
            "P",
        ] {
            assert_eq!(list(own), Vec::<Sid>::new(), "{own}");
        }
        // Made by an administrator, or by the system for the person.
        for by in ["BA", "SY"] {
            assert!(others(&format!("O:{by}G:SYD:P(A;;FA;;;{ME})"), ME).is_empty());
        }
    }

    #[test]
    fn t456_everybody_who_can_read_or_change_it_is_found() {
        for (to, who) in [
            ("(A;;FR;;;WD)", "S-1-1-0"),
            ("(A;ID;0x1200a9;;;BU)", "S-1-5-32-545"),
            ("(A;;CCSW;;;AU)", "S-1-5-11"),
            ("(A;;GR;;;IU)", "S-1-5-4"),
            // No reading, but the right to give it to oneself, or to put
            // another key there.
            ("(A;;WD;;;S-1-5-21-1-2-3-1002)", "S-1-5-21-1-2-3-1002"),
            ("(A;;WO;;;S-1-5-21-1-2-3-1002)", "S-1-5-21-1-2-3-1002"),
            ("(A;;0x2;;;S-1-5-21-1-2-3-1002)", "S-1-5-21-1-2-3-1002"),
            ("(A;;SD;;;S-1-5-21-1-2-3-1002)", "S-1-5-21-1-2-3-1002"),
            // One who is denied something first is still named.
            ("(D;;0x2;;;BG)(A;;FR;;;BG)", "S-1-5-32-546"),
            ("(A;;FR;;;DU)", "DU"),
        ] {
            assert_eq!(list(to), [who], "{to}");
        }
        let two = list("(A;;FR;;;WD)(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FR;;;BU)(A;;FW;;;WD)");
        assert_eq!(two, ["S-1-1-0", "S-1-5-32-545"]);
        // Whoever owns it can open it whatever the list says.
        let theirs = format!("O:S-1-5-21-1-2-3-1002G:SYD:P(A;;FA;;;{ME})");
        assert_eq!(others(&theirs, ME), ["S-1-5-21-1-2-3-1002"]);
    }

    #[test]
    fn t456_what_is_not_understood_is_open_to_everyone() {
        let whole = format!("O:{ME}G:{ME}D:P(A;;FA;;;{ME})");
        assert!(others(&whole, ME).is_empty());
        for no in [
            String::new(),
            "O:".into(),
            "D:P(A;;FA;;;SY)".into(),
            format!("O:{ME}G:{ME}"),
            format!("O:G:{ME}D:P"),
            format!("O:{ME}G:{ME}D:NO_ACCESS_CONTROL"),
            format!("{whole}S:(AU;SAFA;FA;;;WD)"),
            whole.replace("(A;", "(XA;"),
            whole.replace("FA;", "QQ;"),
            whole.replace("FA;", "0xzz;"),
            whole.replace("FA;", "F\u{e4};"),
            whole.replace("(A;", "(A;;"),
            whole.replace(')', ""),
            whole.replace("D:P", "D:PX"),
        ] {
            assert_eq!(others(&no, ME), [EVERYONE], "{no}");
        }
        // Cut off anywhere it lets nobody in unseen, and never ends in a panic.
        for n in 0..whole.len() {
            let cut = others(&whole[..n], ME);
            assert!(cut == [EVERYONE] || whole[..n].ends_with("D:") || whole[..n].ends_with("D:P"));
        }
    }

    #[test]
    fn the_way_out_names_everybody_by_number() {
        let c = how_to_close(
            std::path::Path::new("k"),
            &["S-1-1-0".into(), "DU".into()],
            ME,
        );
        assert_eq!(
            c,
            format!("icacls \"k\" /inheritance:r /remove:g \"*S-1-1-0\" /grant:r \"*{ME}:F\"")
        );
    }
}
