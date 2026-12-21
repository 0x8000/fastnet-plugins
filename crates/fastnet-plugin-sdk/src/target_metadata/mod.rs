#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

/// Canonical label key naming the connector kind (for example `"mullvad"`, `"tailscale"`, `"clash"`).
pub const TARGET_LABEL_KIND: &str = "kind";
/// Canonical label key naming the target routing role (for example `"exit_only"`).
pub const TARGET_LABEL_ROLE: &str = "role";
/// Role value marking targets that only act as selectable exit nodes and never install `/32` peer routes.
pub const TARGET_ROLE_EXIT_ONLY: &str = "exit_only";
/// Canonical label key indicating online status (`"true"` or `"false"`).
pub const TARGET_LABEL_ONLINE: &str = "online";
/// Canonical label key marking whether a target can be selected as an exit node (`"true"`).
pub const TARGET_LABEL_EXIT_NODE_OPTION: &str = "exit_node_option";
/// Canonical label key carrying the human-readable peer or exit label.
pub const TARGET_LABEL_HOSTNAME: &str = "hostname";
/// Canonical label key carrying a generic non-geographic category heading (for example Clash groups).
pub const TARGET_LABEL_GROUP_NAME: &str = "group_name";
/// Canonical label key carrying a geographic country display name.
pub const TARGET_LABEL_COUNTRY_NAME: &str = "country_name";
/// Canonical label key carrying a short country code (for example `"se"`).
pub const TARGET_LABEL_COUNTRY: &str = "country";
/// Canonical label key carrying a short city code (for example `"sto"`).
pub const TARGET_LABEL_CITY: &str = "city";
/// Canonical label key carrying a composite location code (for example `"se-sto"`).
pub const TARGET_LABEL_LOCATION: &str = "location";
/// Canonical label key carrying the peer operating system name.
pub const TARGET_LABEL_OS: &str = "os";
/// Canonical label key carrying the peer account or owner label.
pub const TARGET_LABEL_OWNER: &str = "owner";
/// Canonical label key carrying the active relay or protocol hint.
pub const TARGET_LABEL_RELAY: &str = "relay";
/// Canonical label key carrying an advertised CIDR subnet route.
pub const TARGET_LABEL_SUBNET: &str = "subnet";
/// Alias label key recognized by permission filters for advertised CIDR subnet routes.
pub const TARGET_LABEL_ADVERTISED_ROUTE: &str = "advertised_route";
/// Canonical label key marking SSH availability (`"true"`).
pub const TARGET_LABEL_SSH_ENABLED: &str = "ssh_enabled";
/// Canonical label key carrying an expected SSH host key fingerprint.
pub const TARGET_LABEL_SSH_HOST_KEY_FP: &str = "ssh_host_key_fp";
/// Canonical label key carrying a peer key expiration Unix timestamp in seconds.
pub const TARGET_LABEL_KEY_EXPIRY_UNIX: &str = "key_expiry_unix";
/// Canonical label key carrying a free-form peer tag.
pub const TARGET_LABEL_TAG: &str = "tag";
/// Tag value marking exit-only targets.
pub const TARGET_TAG_EXIT_ONLY: &str = "exit-only";
/// Canonical lowercase boolean true representation inside target labels.
pub const TARGET_LABEL_TRUE: &str = "true";
/// Canonical lowercase boolean false representation inside target labels.
pub const TARGET_LABEL_FALSE: &str = "false";

/// Typed domain metadata serialized onto gateway `TargetRecord.labels` for connector peers and exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorTargetMeta {
    /// Connector kind identifier (for example `"mullvad"`, `"tailscale"`, `"clash"`).
    pub kind: Option<String>,
    /// Marks this target as exit-only (never installs peer `/32` routes or port backends).
    pub exit_only: bool,
    /// Whether the target is currently reachable/online.
    pub online: bool,
    /// Whether this target may be chosen as an exit node.
    pub exit_node_option: bool,
    /// Human-readable display hostname or exit label.
    pub hostname: Option<String>,
    /// Non-geographic UI category heading (preferred over `country_name` for non-country groupings).
    pub group_name: Option<String>,
    /// Geographic country display name.
    pub country_name: Option<String>,
    /// Short ISO country code.
    pub country_code: Option<String>,
    /// Short city code.
    pub city_code: Option<String>,
    /// Composite location code.
    pub location_code: Option<String>,
    /// Peer operating system name.
    pub os: Option<String>,
    /// Peer owner or login name.
    pub owner: Option<String>,
    /// Active relay hostname or protocol hint.
    pub relay: Option<String>,
    /// Whether SSH access is enabled on this peer.
    pub ssh_enabled: bool,
    /// Expected SSH host key fingerprints pinned for this peer.
    pub ssh_host_key_fps: Vec<String>,
    /// Optional peer key expiry Unix timestamp in seconds.
    pub key_expires_at_unix: Option<i64>,
    /// Advertised CIDR routes attached to this peer.
    pub advertised_routes: Vec<String>,
    /// Free-form peer tags.
    pub tags: Vec<String>,
}

impl Default for ConnectorTargetMeta {
    fn default() -> Self {
        Self {
            kind: None,
            exit_only: false,
            online: true,
            exit_node_option: false,
            hostname: None,
            group_name: None,
            country_name: None,
            country_code: None,
            city_code: None,
            location_code: None,
            os: None,
            owner: None,
            relay: None,
            ssh_enabled: false,
            ssh_host_key_fps: Vec::new(),
            key_expires_at_unix: None,
            advertised_routes: Vec::new(),
            tags: Vec::new(),
        }
    }
}

impl ConnectorTargetMeta {
    /// Returns the preferred UI grouping label (`group_name` if present, otherwise `country_name`).
    pub fn exit_group(&self) -> Option<&str> {
        self.group_name.as_deref().or(self.country_name.as_deref())
    }

    /// Returns whether `key` identifies a subnet route metadata label.
    pub fn is_subnet_label_key(key: &str) -> bool {
        key == TARGET_LABEL_SUBNET || key == TARGET_LABEL_ADVERTISED_ROUTE
    }

    /// Returns whether `labels` identify an exit-only target.
    pub fn is_exit_only_labels<'a>(labels: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
        labels.into_iter().any(|(k, v)| {
            (k == TARGET_LABEL_ROLE && v == TARGET_ROLE_EXIT_ONLY)
                || (k == TARGET_LABEL_TAG && v == TARGET_TAG_EXIT_ONLY)
        })
    }

    /// Returns whether `labels` advertise an exit node option.
    pub fn is_exit_option_labels<'a>(labels: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
        labels
            .into_iter()
            .any(|(k, v)| k == TARGET_LABEL_EXIT_NODE_OPTION && v == TARGET_LABEL_TRUE)
    }

    /// Parses canonical connector metadata from raw `(key, value)` target label pairs.
    pub fn from_label_pairs<'a>(labels: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut out = Self::default();
        for (raw_key, raw_val) in labels {
            let key = raw_key.trim();
            let val = raw_val.trim();
            if key.is_empty() || val.is_empty() {
                continue;
            }
            match key {
                TARGET_LABEL_KIND => out.kind = Some(val.to_string()),
                TARGET_LABEL_ROLE if val == TARGET_ROLE_EXIT_ONLY => out.exit_only = true,
                TARGET_LABEL_ONLINE => out.online = val == TARGET_LABEL_TRUE,
                TARGET_LABEL_EXIT_NODE_OPTION => out.exit_node_option = val == TARGET_LABEL_TRUE,
                TARGET_LABEL_HOSTNAME => out.hostname = Some(val.to_string()),
                TARGET_LABEL_GROUP_NAME => out.group_name = Some(val.to_string()),
                TARGET_LABEL_COUNTRY_NAME => out.country_name = Some(val.to_string()),
                TARGET_LABEL_COUNTRY => out.country_code = Some(val.to_string()),
                TARGET_LABEL_CITY => out.city_code = Some(val.to_string()),
                TARGET_LABEL_LOCATION => out.location_code = Some(val.to_string()),
                TARGET_LABEL_OS => out.os = Some(val.to_string()),
                TARGET_LABEL_OWNER => out.owner = Some(val.to_string()),
                TARGET_LABEL_RELAY => out.relay = Some(val.to_string()),
                TARGET_LABEL_SSH_ENABLED => out.ssh_enabled |= val == TARGET_LABEL_TRUE,
                TARGET_LABEL_SSH_HOST_KEY_FP => {
                    if !out.ssh_host_key_fps.iter().any(|existing| existing == val) {
                        out.ssh_host_key_fps.push(val.to_string());
                    }
                }
                TARGET_LABEL_SUBNET | TARGET_LABEL_ADVERTISED_ROUTE => {
                    if !out.advertised_routes.iter().any(|existing| existing == val) {
                        out.advertised_routes.push(val.to_string());
                    }
                }
                TARGET_LABEL_KEY_EXPIRY_UNIX => {
                    if let Ok(sec) = val.parse::<i64>()
                        && sec > 0
                    {
                        out.key_expires_at_unix = Some(sec);
                    }
                }
                TARGET_LABEL_TAG => {
                    if val == TARGET_TAG_EXIT_ONLY {
                        out.exit_only = true;
                    } else if !out.tags.iter().any(|existing| existing == val) {
                        out.tags.push(val.to_string());
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Serializes this metadata into a deterministic, deduplicated list of `(key, value)` pairs.
    pub fn to_label_pairs(&self) -> Vec<(String, String)> {
        fn insert_opt(out: &mut BTreeSet<(String, String)>, key: &str, value: Option<&str>) {
            if let Some(trimmed) = value.map(str::trim).filter(|val| !val.is_empty()) {
                out.insert((key.to_string(), trimmed.to_string()));
            }
        }

        let mut out = BTreeSet::new();
        insert_opt(&mut out, TARGET_LABEL_KIND, self.kind.as_deref());
        if self.exit_only {
            out.insert((
                TARGET_LABEL_ROLE.to_string(),
                TARGET_ROLE_EXIT_ONLY.to_string(),
            ));
        }
        out.insert((
            TARGET_LABEL_ONLINE.to_string(),
            if self.online {
                TARGET_LABEL_TRUE
            } else {
                TARGET_LABEL_FALSE
            }
            .to_string(),
        ));
        if self.exit_node_option {
            out.insert((
                TARGET_LABEL_EXIT_NODE_OPTION.to_string(),
                TARGET_LABEL_TRUE.to_string(),
            ));
        }
        insert_opt(&mut out, TARGET_LABEL_HOSTNAME, self.hostname.as_deref());
        insert_opt(
            &mut out,
            TARGET_LABEL_GROUP_NAME,
            self.group_name.as_deref(),
        );
        insert_opt(
            &mut out,
            TARGET_LABEL_COUNTRY_NAME,
            self.country_name.as_deref(),
        );
        insert_opt(&mut out, TARGET_LABEL_COUNTRY, self.country_code.as_deref());
        insert_opt(&mut out, TARGET_LABEL_CITY, self.city_code.as_deref());
        insert_opt(
            &mut out,
            TARGET_LABEL_LOCATION,
            self.location_code.as_deref(),
        );
        insert_opt(&mut out, TARGET_LABEL_OS, self.os.as_deref());
        insert_opt(&mut out, TARGET_LABEL_OWNER, self.owner.as_deref());
        insert_opt(&mut out, TARGET_LABEL_RELAY, self.relay.as_deref());
        if self.ssh_enabled {
            out.insert((
                TARGET_LABEL_SSH_ENABLED.to_string(),
                TARGET_LABEL_TRUE.to_string(),
            ));
        }
        for fp in &self.ssh_host_key_fps {
            insert_opt(&mut out, TARGET_LABEL_SSH_HOST_KEY_FP, Some(fp.as_str()));
        }
        if let Some(expiry) = self.key_expires_at_unix
            && expiry > 0
        {
            out.insert((TARGET_LABEL_KEY_EXPIRY_UNIX.to_string(), expiry.to_string()));
        }
        for route in &self.advertised_routes {
            insert_opt(&mut out, TARGET_LABEL_SUBNET, Some(route.as_str()));
        }
        for tag in &self.tags {
            insert_opt(&mut out, TARGET_LABEL_TAG, Some(tag.as_str()));
        }
        out.into_iter().collect()
    }
}
