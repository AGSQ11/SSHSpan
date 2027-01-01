//! The names that are left out: one list for files and folders, on both sides and for all
//! servers. A folder is sent without them, and the page does not show them. It asks for every
//! name that it draws, so it has the same steps in `sftp.js` (`sftpFits`). The cases in
//! `leave_out_cases.json` hold the two equal.

use serde::Deserialize;
use tauri::Manager;

/// The key of the setting. Its value is the JSON of [`Setting`].
pub(crate) const KEY: &str = "sftpLeaveOut";
const MAX_NAMES: usize = 100;
const MAX_BYTES: usize = 4096;

#[derive(Deserialize)]
struct Setting {
    on: bool,
    names: Vec<String>,
}

/// The names as they are when a walk begins. None while the switch is off.
#[derive(Debug, Default)]
pub(crate) struct LeaveOut {
    names: Vec<Vec<char>>,
}

impl LeaveOut {
    /// Nothing is left out when it was never set, or cannot be read.
    pub(crate) fn in_settings<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Self {
        let db = &app.state::<crate::AppState>().db;
        let stored = db.get_config(&format!("setting.{KEY}")).ok().flatten();
        stored
            .and_then(|value| Self::read(&value).ok())
            .unwrap_or_default()
    }

    /// The error is a sentence for the dialog.
    pub(crate) fn read(value: &str) -> Result<Self, String> {
        if value.len() > MAX_BYTES {
            return Err(format!(
                "The list is too long: at most {MAX_BYTES} bytes in all."
            ));
        }
        let Setting { on, names } = serde_json::from_str(value)
            .map_err(|_| "The names to leave out could not be read.".to_string())?;
        if names.len() > MAX_NAMES {
            return Err(format!("At most {MAX_NAMES} names can be left out."));
        }
        let is_name = |n: &String| {
            !n.is_empty() && !n.contains(['/', '\\']) && !n.contains(|c: char| c.is_control())
        };
        if let Some(wrong) = names.iter().find(|n| !is_name(n)) {
            return Err(format!(
                "\"{wrong}\" is not a name. Only names can be left out, not paths."
            ));
        }
        // "a, b" can be a name, but as one it would leave out neither. "*,v" is one name.
        let is_list = |n: &&String| {
            let mut after = n.split([',', ';']).skip(1);
            after.any(|rest| rest.is_empty() || rest.starts_with([' ', '*', '.']))
        };
        if let Some(list) = names.iter().find(is_list) {
            return Err(format!(
                "\"{list}\" looks like more than one name. Type one on each line, and \"?\" for a \
                 comma or a semicolon in a name."
            ));
        }
        let names = if on { names } else { Vec::new() };
        Ok(Self {
            names: names.iter().map(|n| n.chars().collect()).collect(),
        })
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        if self.names.is_empty() {
            return false;
        }
        let name: Vec<char> = name.chars().collect();
        self.names.iter().any(|pattern| fits(pattern, &name))
    }
}

/// Whether the whole name fits: "*" is any text, or none, and "?" one character. Upper and lower
/// case are the same. Each character is compared by itself, because the lower case of a text can
/// depend on what is around it. After a "*" the ones before it are never tried again, so a pattern of
/// many takes no longer.
fn fits(pattern: &[char], name: &[char]) -> bool {
    let same = |a: char, b: char| a == b || a.to_lowercase().eq(b.to_lowercase());
    let (mut p, mut n) = (0, 0);
    let mut star = None; // what follows the last "*", and where in the name that is looked for
    while n < name.len() {
        match (pattern.get(p), star) {
            (Some('*'), _) => {
                p += 1;
                star = Some((p, n));
            }
            (Some(&c), _) if c == '?' || same(c, name[n]) => {
                p += 1;
                n += 1;
            }
            (_, Some((after, from))) => {
                p = after;
                n = from + 1;
                star = Some((after, n));
            }
            (_, None) => return false,
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(on: bool, names: &[String]) -> LeaveOut {
        let value = serde_json::json!({ "on": on, "names": names }).to_string();
        LeaveOut::read(&value).expect("a list")
    }

    #[test]
    fn a_name_fits_the_list_as_the_cases_say() {
        #[derive(Deserialize)]
        struct Case {
            names: Vec<String>,
            out: Vec<String>,
            kept: Vec<String>,
        }
        let cases: Vec<Case> = serde_json::from_str(include_str!("leave_out_cases.json")).unwrap();
        for Case { names, out, kept } in cases {
            let is_out = |name: &&String| list(true, &names).has(name);
            assert_eq!(out.iter().find(|n| !is_out(n)), None, "{names:?}");
            assert_eq!(kept.iter().find(is_out), None, "{names:?}");
            let off = list(false, &names);
            assert!(!out.iter().any(|name| off.has(name)), "{names:?}");
        }
    }

    #[test]
    fn a_list_has_limits_and_only_names() {
        let read = |names: &[&str]| {
            let value = serde_json::json!({ "on": true, "names": names }).to_string();
            LeaveOut::read(&value).map(|list| list.names.len())
        };
        assert_eq!(read(&["node_modules", "*.sw?", " a b "]), Ok(3));
        assert_eq!(read(&["a"; 100]), Ok(100));
        let why = read(&["a"; 101]).unwrap_err();
        assert_eq!(why, "At most 100 names can be left out.");
        let long = "a".repeat(4096);
        let why = read(&[&long]).unwrap_err();
        assert_eq!(why, "The list is too long: at most 4096 bytes in all.");
        for wrong in ["", "node_modules/", "src/a", "a\\b", "a\0", "a\nb"] {
            let why = read(&["ok", wrong]).unwrap_err();
            let want = "is not a name. Only names can be left out, not paths.";
            assert_eq!(why, format!("\"{wrong}\" {want}"));
        }
        assert_eq!(read(&["*,v", "a,b.txt", "a;b"]), Ok(3));
        for wrong in ["*.pem, .env", "a; b", "*.log,*.tmp", "dist,.git", "dist,"] {
            let why = read(&["ok", wrong]).unwrap_err();
            let want = "looks like more than one name. Type one on each line, and \"?\" for a \
                        comma or a semicolon in a name.";
            assert_eq!(why, format!("\"{wrong}\" {want}"));
        }
        for wrong in [
            "",
            "[]",
            "{}",
            r#"{"on":1,"names":[]}"#,
            r#"{"on":true,"names":"a"}"#,
        ] {
            let why = LeaveOut::read(wrong).unwrap_err();
            assert_eq!(why, "The names to leave out could not be read.");
        }
    }
}
