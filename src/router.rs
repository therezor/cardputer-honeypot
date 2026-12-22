//! The bait name in the router's list of devices. The router takes names
//! from DHCP, so NetworkManager sends it ours and asks for the address
//! again. The change is temporary: a restart of the device clears it.

/// What to run. `sh` gets the values as arguments, never in the script.
pub type Argv = Vec<String>;

/// Prints the profile and the name and switch it had, then sets ours.
const TELL: &str = r#"
nm=$1 dev=$2 name=$3
u=$($nm -g GENERAL.CON-UUID device show "$dev") && [ -n "$u" ] || exit 1
old=$($nm -g ipv4.dhcp-hostname connection show "$u") || exit 1
send=$($nm -g ipv4.dhcp-send-hostname connection show "$u") || exit 1
echo "profile=$u"; echo "name=$old"; echo "send=$send"
$nm connection modify --temporary "$u" ipv4.dhcp-hostname "$name" ipv4.dhcp-send-hostname yes &&
$nm --wait 15 device reapply "$dev"
"#;

const TAKE_BACK: &str = r#"
nm=$1 dev=$2 u=$3 name=$4 send=$5
$nm connection modify --temporary "$u" ipv4.dhcp-hostname "$name" ipv4.dhcp-send-hostname "$send" || exit 1
[ -z "$dev" ] || $nm --wait 15 device reapply "$dev"
"#;

fn sh(script: &str, args: &[&str]) -> Argv {
    ["sh", "-c", script, "honeypot"]
        .iter()
        .chain(args)
        .map(|s| s.to_string())
        .collect()
}

/// A name the router was told, and what the profile said before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub name: String,
    pub link: String,
    profile: String,
    old: String,
    send: String,
}

impl Told {
    /// From [`tell`]'s lines, whether or not the rest of it worked: a
    /// profile changed halfway is still put back.
    pub fn read(name: &str, link: &str, out: &str) -> Option<Told> {
        let value = |key: &str| {
            let at = |l: &'_ str| l.strip_prefix(key).map(|v| v.trim().to_string());
            out.lines().find_map(at)
        };
        let (profile, old, send) = (value("profile=")?, value("name=")?, value("send=")?);
        // nmcli says `1 (true)` or `yes` and `-1 (default)` or `default`,
        // by version. Only yes and no are the user's own.
        let send = match send.split(' ').next() {
            Some("yes" | "true" | "1") => "yes",
            Some("no" | "false" | "0") => "no",
            _ => "default",
        };
        // Our own name there is left from a run that was cut short.
        let ours = old == name;
        Some(Told {
            name: name.into(),
            link: link.into(),
            profile,
            old: if ours || old == "--" {
                String::new()
            } else {
                old
            },
            send: if ours { "default" } else { send }.into(),
        })
    }

    /// With `now`, the router hears of it at once. Otherwise with the next
    /// connection.
    pub fn take_back(&self, nmcli: &str, now: bool) -> Argv {
        let link = if now { self.link.as_str() } else { "" };
        sh(
            TAKE_BACK,
            &[nmcli, link, &self.profile, &self.old, &self.send],
        )
    }
}

pub fn tell(nmcli: &str, link: &str, name: &str) -> Argv {
    sh(TELL, &[nmcli, link, name])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_there_is_kept_whatever_it_said() {
        let t = |out| Told::read("NAS", "wlan0", out).map(|t| (t.old, t.send));
        assert_eq!(
            t("profile=u\nname=\nsend=yes\n"),
            Some(("".into(), "yes".into()))
        );
        assert_eq!(
            t("profile=u\nname=--\nsend=-1 (default)\n"),
            Some(("".into(), "default".into()))
        );
        assert_eq!(
            t("profile=u\nname=mine\nsend=0 (false)\nok\n"),
            Some(("mine".into(), "no".into()))
        );
        assert_eq!(t("profile=u\n"), None);
        assert_eq!(
            t("profile=u\nname=NAS\nsend=yes\n"),
            Some(("".into(), "default".into()))
        );
    }
}
