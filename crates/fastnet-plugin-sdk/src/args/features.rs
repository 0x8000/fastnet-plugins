use std::collections::BTreeMap;

use crate::utils::is_valid_feature_id;

/// Environment variable carrying initial generic connector feature states
/// (encoded as `id=true,other=false` or a JSON object `{"id":true}`).
pub const FASTNET_PLUGIN_FEATURES_ENV: &str = "FASTNET_PLUGIN_FEATURES";

/// Encodes and decodes generic connector feature toggles for `FASTNET_PLUGIN_FEATURES`.
pub struct ConnectorFeatureEnv;

impl ConnectorFeatureEnv {
    /// Serializes `features` into canonical comma-separated `id=true,other=false` form.
    pub fn encode(features: &BTreeMap<String, bool>) -> anyhow::Result<String> {
        let mut parts = Vec::with_capacity(features.len());
        for (id, enabled) in features {
            if !is_valid_feature_id(id) {
                anyhow::bail!(
                    "invalid feature id {id:?} for {FASTNET_PLUGIN_FEATURES_ENV}: \
                     expected lowercase ASCII alphanumeric with `_` or `-`"
                );
            }
            parts.push(format!("{id}={enabled}"));
        }
        Ok(parts.join(","))
    }

    /// Parses `raw` from either comma-separated `id=bool` pairs or a JSON object.
    pub fn decode(raw: &str) -> anyhow::Result<BTreeMap<String, bool>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(BTreeMap::new());
        }

        // Matches JSON object syntax such as `{"daita":true,"foo":false}` spanning one or more lines.
        if lazy_regex::regex_is_match!(r"^\{[\s\S]*\}$", trimmed) {
            let parsed: BTreeMap<String, bool> =
                serde_json::from_str(trimmed).map_err(|error| {
                    anyhow::anyhow!("parse {FASTNET_PLUGIN_FEATURES_ENV} JSON object: {error}")
                })?;
            for id in parsed.keys() {
                if !is_valid_feature_id(id) {
                    anyhow::bail!(
                        "invalid feature id {id:?} in {FASTNET_PLUGIN_FEATURES_ENV} JSON"
                    );
                }
            }
            return Ok(parsed);
        }

        let mut features = BTreeMap::new();
        // Matches comma delimiters between `feature_id=bool` entries such as `daita=true,foo=false`.
        for entry in lazy_regex::regex!(r",").split(trimmed) {
            let item = entry.trim();
            if item.is_empty() {
                anyhow::bail!(
                    "invalid {FASTNET_PLUGIN_FEATURES_ENV} entry: empty segment in {trimmed:?}"
                );
            }
            // Matches `<feature-id>=<bool>` pairs such as `daita=true`, `foo_bar=false`,
            // `split-tunnel=1`, or `guard=0` (boolean values are matched case-insensitively).
            let Some((_, id, raw_val)) = lazy_regex::regex_captures!(
                r"(?-u)^([a-z\d][a-z\d_-]{0,63})\s*=\s*((?i:true|false|1|0))$",
                item
            ) else {
                anyhow::bail!(
                    "invalid {FASTNET_PLUGIN_FEATURES_ENV} entry {item:?}: \
                     expected <feature_id>=<true|false>"
                );
            };
            let enabled = raw_val.eq_ignore_ascii_case("true") || raw_val == "1";
            features.insert(id.to_string(), enabled);
        }
        Ok(features)
    }

    /// Reads and parses [`FASTNET_PLUGIN_FEATURES_ENV`] from the current process environment.
    pub fn from_env() -> anyhow::Result<BTreeMap<String, bool>> {
        match std::env::var(FASTNET_PLUGIN_FEATURES_ENV) {
            Ok(raw) => Self::decode(&raw),
            Err(std::env::VarError::NotPresent) => Ok(BTreeMap::new()),
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("{FASTNET_PLUGIN_FEATURES_ENV} contains invalid UTF-8")
            }
        }
    }
}
