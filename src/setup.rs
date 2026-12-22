//! What the user chose: the disguise, the bait name and two switches.

use crate::bait::name_ok;
use crate::decoy::{Host, Kind, Look};
use gh0st_app::Cx;

/// A set of decoys that one real machine could run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disguise {
    HomeServer,
    Database,
    Router,
    Everything,
    Custom,
}

impl Disguise {
    pub const ALL: [Disguise; 5] = [
        Disguise::HomeServer,
        Disguise::Database,
        Disguise::Router,
        Disguise::Everything,
        Disguise::Custom,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Disguise::HomeServer => "Home server",
            Disguise::Database => "Database server",
            Disguise::Router => "Router or camera",
            Disguise::Everything => "Everything",
            Disguise::Custom => "Custom",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Disguise::HomeServer => "hard-drive",
            Disguise::Database => "server",
            Disguise::Router => "camera",
            Disguise::Everything => "layout-grid",
            Disguise::Custom => "sliders-horizontal",
        }
    }

    pub fn about(self) -> &'static str {
        match self {
            Disguise::HomeServer => "Files, backups, web login",
            Disguise::Database => "SQL and other databases",
            Disguise::Router => "What botnets look for",
            Disguise::Everything => "All 17. Looks less real",
            Disguise::Custom => "Pick your own decoys",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Disguise::HomeServer => "home_server",
            Disguise::Database => "database",
            Disguise::Router => "router",
            Disguise::Everything => "everything",
            Disguise::Custom => "custom",
        }
    }

    pub fn names(self) -> &'static [&'static str] {
        match self {
            Disguise::HomeServer | Disguise::Everything | Disguise::Custom => {
                &["NAS-BACKUP", "FAMILY-NAS", "FILESERVER"]
            }
            Disguise::Database => &["FINANCE-DB", "SQL-PROD-01", "PAYROLL-DB"],
            Disguise::Router => &["CCTV-NVR", "OFFICE-CAM", "GUEST-ROUTER"],
        }
    }

    pub fn look(self) -> Look {
        match self {
            Disguise::Database => Look::Server,
            Disguise::Router => Look::Camera,
            _ => Look::Nas,
        }
    }

    fn decoys(self) -> &'static [Kind] {
        match self {
            Disguise::HomeServer | Disguise::Custom => &[
                Kind::Ftp,
                Kind::Ssh,
                Kind::Telnet,
                Kind::Web,
                Kind::Smb,
                Kind::Docker,
                Kind::Mysql,
            ],
            Disguise::Database => &[
                Kind::Ssh,
                Kind::Mssql,
                Kind::Mysql,
                Kind::Postgres,
                Kind::Redis,
                Kind::Elastic,
                Kind::Memcached,
                Kind::Mongo,
            ],
            Disguise::Router => &[
                Kind::Ftp,
                Kind::Ssh,
                Kind::Telnet,
                Kind::Web,
                Kind::Mqtt,
                Kind::WebAlt,
            ],
            Disguise::Everything => &Kind::ALL,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    pub disguise: Disguise,
    pub custom: Vec<Kind>,
    pub name: String,
    /// The router lists the bait name too, for a short reconnect.
    pub tell_router: bool,
    /// The device's own SSH stops while the honeypot runs.
    pub replace_ssh: bool,
}

impl Default for Setup {
    fn default() -> Setup {
        let d = Disguise::HomeServer;
        Setup {
            disguise: d,
            custom: d.decoys().to_vec(),
            name: d.names()[0].into(),
            tell_router: true,
            replace_ssh: false,
        }
    }
}

const DISGUISE: &str = "honeypot.disguise";
const CUSTOM: &str = "honeypot.custom";
const NAME: &str = "honeypot.name";
const ROUTER: &str = "honeypot.tell_router";
const SSH: &str = "honeypot.replace_ssh";

impl Setup {
    /// Reads the shared settings. Other programs write that file too, so
    /// anything odd falls back to the default.
    pub fn load(cx: &mut Cx) -> Setup {
        let d = Setup::default();
        let s = cx.settings();
        let disguise = s
            .get_str(DISGUISE)
            .and_then(|k| Disguise::ALL.into_iter().find(|d| d.key() == k))
            .unwrap_or(d.disguise);
        let custom = s.get_str(CUSTOM).map_or(d.custom, |list| {
            let on: Vec<&str> = list.split(',').collect();
            Kind::ALL
                .into_iter()
                .filter(|k| on.contains(&k.key()))
                .collect()
        });
        let name = s.get_str(NAME).filter(|n| name_ok(n));
        Setup {
            disguise,
            custom,
            name: name.unwrap_or(disguise.names()[0]).to_string(),
            tell_router: s.get_bool(ROUTER).unwrap_or(d.tell_router),
            replace_ssh: s.get_bool(SSH).unwrap_or(d.replace_ssh),
        }
    }

    pub fn save(&self, cx: &mut Cx) {
        let custom: Vec<&str> = self.custom.iter().map(|k| k.key()).collect();
        let s = cx.settings();
        s.set_str(DISGUISE, self.disguise.key());
        s.set_str(CUSTOM, &custom.join(","));
        s.set_str(NAME, &self.name);
        s.set_bool(ROUTER, self.tell_router);
        s.set_bool(SSH, self.replace_ssh);
    }

    pub fn decoys(&self) -> &[Kind] {
        match self.disguise {
            Disguise::Custom => &self.custom,
            d => d.decoys(),
        }
    }

    pub fn host(&self) -> Host {
        Host {
            name: self.name.clone(),
            look: self.disguise.look(),
        }
    }

    /// Takes a disguise, with its own first name unless the user typed one.
    pub fn wear(&mut self, d: Disguise) {
        let suggested = Disguise::ALL
            .iter()
            .any(|d| d.names().contains(&self.name.as_str()));
        if suggested && !d.names().contains(&self.name.as_str()) {
            self.name = d.names()[0].into();
        }
        self.disguise = d;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_name_outlasts_a_new_disguise() {
        let mut s = Setup::default();
        s.wear(Disguise::Database);
        assert_eq!(s.name, "FINANCE-DB");
        s.name = "MY-PC".into();
        s.wear(Disguise::Router);
        assert_eq!(s.name, "MY-PC");
    }

    #[test]
    fn every_suggested_name_is_allowed() {
        for d in Disguise::ALL {
            assert!(d.names().iter().all(|n| name_ok(n)));
            assert!(!d.decoys().is_empty());
        }
    }
}
