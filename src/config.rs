use anyhow::{Context, Result};
use config::{Config as ConfigTree, ConfigError, Environment, File};
use nostr_sdk::prelude::*;
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;
use tracing::info;

const ENVIRONMENT_PREFIX: &str = "NIP29";
const CONFIG_SEPARATOR: &str = "__";

#[derive(Debug, Deserialize)]
pub struct RelaySettings {
    pub relay_secret_key: String,
    pub local_addr: String,
    pub relay_url: String,
    pub db_path: String,
    #[serde(default)]
    pub websocket: WebSocketSettings,
    #[serde(default = "default_max_limit")]
    pub max_limit: usize,
    #[serde(default = "default_max_subscriptions")]
    pub max_subscriptions: usize,
    #[serde(default)]
    pub private_events: PrivateEventsSettings,
}

/// Kind 4 direct messages and kind 1059 gift wraps.
#[derive(Debug, Deserialize, Clone)]
pub struct PrivateEventsSettings {
    /// Pubkeys (hex or npub) that may read every private event, such as the
    /// push notification service's key.
    #[serde(default)]
    pub trusted_readers: Vec<String>,
    #[serde(with = "humantime_serde", default = "default_expiry_sweep_interval")]
    pub expiry_sweep_interval: Duration,
}

impl Default for PrivateEventsSettings {
    fn default() -> Self {
        Self {
            trusted_readers: Vec::new(),
            expiry_sweep_interval: default_expiry_sweep_interval(),
        }
    }
}

impl PrivateEventsSettings {
    /// # Errors
    ///
    /// Returns an error naming the first entry that is not a public key. Blank
    /// entries are skipped.
    pub fn trusted_reader_keys(&self) -> Result<Vec<PublicKey>> {
        self.trusted_readers
            .iter()
            .map(|key| key.trim())
            // An empty variable, or a trailing comma, leaves a blank entry.
            .filter(|key| !key.is_empty())
            .map(|key| {
                PublicKey::parse(key).with_context(|| {
                    format!("invalid private_events.trusted_readers entry {key:?}")
                })
            })
            .collect()
    }
}

fn default_expiry_sweep_interval() -> Duration {
    Duration::from_secs(10 * 60)
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct WebSocketSettings {
    #[serde(with = "humantime_serde", default = "default_max_connection_duration")]
    pub max_connection_duration: Option<Duration>,
    #[serde(with = "humantime_serde", default = "default_idle_timeout")]
    pub idle_timeout: Option<Duration>,
    #[serde(default = "default_max_connections")]
    pub max_connections: Option<usize>,
}

fn default_max_connection_duration() -> Option<Duration> {
    Some(Duration::from_secs(10 * 60)) // 10 minutes default
}

fn default_idle_timeout() -> Option<Duration> {
    Some(Duration::from_secs(10 * 60)) // 10 minutes default, same as max_connection_duration
}

fn default_max_connections() -> Option<usize> {
    Some(1000) // Default max connections
}

fn default_max_limit() -> usize {
    500 // Default/maximum limit for queries
}

fn default_max_subscriptions() -> usize {
    50 // Default max subscriptions per connection
}

impl RelaySettings {
    pub fn relay_keys(&self) -> Result<Keys, anyhow::Error> {
        let secret_key = SecretKey::from_hex(&self.relay_secret_key)?;
        Ok(Keys::new(secret_key))
    }

    pub fn relay_url(&self) -> Result<RelayUrl, anyhow::Error> {
        Ok(RelayUrl::parse(&self.relay_url)?)
    }
}

impl WebSocketSettings {
    pub fn max_connection_duration(&self) -> Option<Duration> {
        self.max_connection_duration
            .or_else(default_max_connection_duration)
    }

    pub fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout.or_else(default_idle_timeout)
    }

    pub fn max_connections(&self) -> Option<usize> {
        self.max_connections.or_else(default_max_connections)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    config: ConfigTree,
}

/// `NIP29__RELAY__RELAY_URL` overrides `relay.relay_url`, and so on. Only
/// `trusted_readers` is split into a list, at commas.
fn environment_variables() -> Environment {
    Environment::with_prefix(ENVIRONMENT_PREFIX)
        .separator(CONFIG_SEPARATOR)
        .try_parsing(true)
        .list_separator(",")
        .with_list_parse_key("relay.private_events.trusted_readers")
}

impl Config {
    pub fn new<P: AsRef<Path>>(config_dir: P) -> Result<Self, ConfigError> {
        let environment =
            std::env::var(format!("{ENVIRONMENT_PREFIX}{CONFIG_SEPARATOR}ENVIRONMENT"))
                .unwrap_or_else(|_| "development".into());

        let config_dir = config_dir.as_ref();
        let default_config = config_dir.join("settings.yml");
        let env_config = config_dir.join(format!("settings.{environment}.yml"));
        let local_config = config_dir.join("settings.local.yml");

        let config = ConfigTree::builder()
            .add_source(File::from(default_config))
            .add_source(File::from(env_config).required(false))
            .add_source(File::from(local_config).required(false))
            .add_source(environment_variables())
            .build()?;

        Ok(Config { config })
    }

    pub fn get_settings(&self) -> Result<RelaySettings, ConfigError> {
        let settings: RelaySettings = self.config.get("relay")?;
        // Only log non-sensitive WebSocket settings
        info!(
            "WebSocket settings: max_connections={:?}, max_connection_duration={:?}, idle_timeout={:?}",
            settings.websocket.max_connections,
            settings.websocket.max_connection_duration,
            settings.websocket.idle_timeout,
        );
        Ok(settings)
    }
}

pub struct Settings {
    pub relay_url: String,
    pub local_addr: String,
    pub admin_keys: Vec<String>,
    pub websocket: WebSocketSettings,
    pub db_path: String,
    pub max_limit: usize,
    pub max_subscriptions: usize,
    pub private_events: PrivateEventsSettings,
}

pub use nostr_sdk::Keys;

#[cfg(test)]
mod tests {
    use super::*;
    use config::FileFormat;

    fn relay_settings(yaml: &str) -> RelaySettings {
        ConfigTree::builder()
            .add_source(File::from_str(yaml, FileFormat::Yaml))
            .build()
            .unwrap()
            .get("relay")
            .unwrap()
    }

    const REQUIRED: &str = "
relay:
  relay_secret_key: \"6b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e\"
  local_addr: \"0.0.0.0:8080\"
  relay_url: \"ws://localhost:8080\"
  db_path: \"/app/db\"
";

    #[test]
    fn private_events_section_is_optional() {
        let settings = relay_settings(REQUIRED);
        assert!(settings.private_events.trusted_readers.is_empty());
        assert_eq!(
            settings.private_events.expiry_sweep_interval,
            Duration::from_secs(600)
        );
    }

    #[test]
    fn trusted_readers_are_hex_or_npub_keys() {
        let (a, b) = (Keys::generate().public_key(), Keys::generate().public_key());
        let yaml = format!(
            "{REQUIRED}  private_events:\n    trusted_readers: [\"{}\", \"{}\"]\n    expiry_sweep_interval: \"30s\"\n",
            a.to_hex(),
            b.to_bech32().unwrap()
        );
        let settings = relay_settings(&yaml).private_events;
        assert_eq!(settings.trusted_reader_keys().unwrap(), vec![a, b]);
        assert_eq!(settings.expiry_sweep_interval, Duration::from_secs(30));

        let typo = PrivateEventsSettings {
            trusted_readers: vec![a.to_hex(), "npub1typo".to_string()],
            ..Default::default()
        };
        let err = typo.trusted_reader_keys().unwrap_err().to_string();
        assert!(err.contains("npub1typo"), "{err}");
    }

    fn relay_settings_with_variables(variables: &[(&str, &str)]) -> RelaySettings {
        let variables = variables
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        ConfigTree::builder()
            .add_source(File::from_str(REQUIRED, FileFormat::Yaml))
            .add_source(environment_variables().source(Some(variables)))
            .build()
            .unwrap()
            .get("relay")
            .unwrap()
    }

    const TRUSTED_READERS: &str = "NIP29__RELAY__PRIVATE_EVENTS__TRUSTED_READERS";

    #[test]
    fn trusted_readers_can_be_set_as_a_comma_separated_variable() {
        let (a, b) = (Keys::generate().public_key(), Keys::generate().public_key());
        let npub = b.to_bech32().unwrap();

        let one = relay_settings_with_variables(&[(TRUSTED_READERS, &npub)]);
        assert_eq!(one.private_events.trusted_reader_keys().unwrap(), vec![b]);

        let both = format!("{}, {npub}", a.to_hex());
        let two = relay_settings_with_variables(&[(TRUSTED_READERS, &both)]);
        assert_eq!(
            two.private_events.trusted_reader_keys().unwrap(),
            vec![a, b]
        );

        // Every other variable is still a plain string, commas included.
        let url = relay_settings_with_variables(&[("NIP29__RELAY__RELAY_URL", "ws://a,b")]);
        assert_eq!(url.relay_url, "ws://a,b");
    }

    /// Compose writes `${VAR:-}` as an empty variable: that means nobody, not
    /// a startup error.
    #[test]
    fn blank_trusted_readers_are_ignored() {
        let key = Keys::generate().public_key();

        let empty = relay_settings_with_variables(&[(TRUSTED_READERS, "")]);
        assert!(empty
            .private_events
            .trusted_reader_keys()
            .unwrap()
            .is_empty());

        let trailing_comma = format!("{},", key.to_bech32().unwrap());
        let one = relay_settings_with_variables(&[(TRUSTED_READERS, &trailing_comma)]);
        assert_eq!(one.private_events.trusted_reader_keys().unwrap(), vec![key]);
    }
}
