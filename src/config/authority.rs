use super::{
    keys, Config, Config2, KeyPair, APP_NAME, BUILTIN_SETTINGS, CONFIG, CONFIG2, DEFAULT_SETTINGS,
    HARD_SETTINGS, KEY_PAIR, OVERWRITE_SETTINGS,
};
use crate::{
    base64::{engine::general_purpose::STANDARD, Engine as _},
    transport_v1::control::Trust,
};
use rustls_pki_types::ServerName;
use sodiumoxide::crypto::sign;
use std::{
    collections::HashMap,
    convert::TryFrom,
    sync::{Mutex, MutexGuard},
};
use tungstenite::http::Uri;
use url::Url;

pub const MAX_PUBLIC_VALUE_BYTES: usize = 256 * 1024;
const PUBLIC_OPTIONS: &[&str] = &[
    "transport-v1-control-url",
    "transport-v1-authority-id",
    "transport-v1-ca-pem",
    "key",
    keys::OPTION_ALLOW_WEBSOCKET,
    "whitelist",
    "id-whitelist",
    "stop-service",
    "allow-only-conn-window-open",
    "access-mode",
    "enable-keyboard",
    "enable-clipboard",
    "enable-file-transfer",
    "enable-audio",
    "enable-camera",
    "enable-terminal",
    "enable-tunnel",
    "enable-remote-printer",
    "enable-remote-restart",
    "enable-record-session",
    "enable-block-input",
    "enable-privacy-mode",
    "allow-auto-record-incoming",
    "allow-auto-disconnect",
    "auto-disconnect-timeout",
];

type Wake = Box<dyn FnOnce() + Send>;

/// Declare before the outer writer guard so terminal wakes run after the write unlocks.
#[derive(Default)]
pub struct DeferredWake(Option<Wake>);

impl Drop for DeferredWake {
    fn drop(&mut self) {
        if let Some(wake) = self.0.take() {
            wake();
        }
    }
}

#[derive(Default, Eq, PartialEq)]
pub struct PublicOptions {
    values: Vec<(&'static str, Option<String>)>,
    pub proxy_required: bool,
}

impl PublicOptions {
    fn read(options: &HashMap<String, String>, proxy_required: bool) -> Self {
        let values = PUBLIC_OPTIONS
            .iter()
            .filter_map(|&key| {
                options
                    .get(key)
                    .map(|value| (key, public_value(key, value)))
            })
            .collect();
        Self {
            values,
            proxy_required,
        }
    }

    fn stored(config: &Config2) -> Self {
        Self::read(&config.options, config.socks.is_some())
    }

    // A present inner None marks a rejected public setting.
    pub fn get(&self, key: &str) -> Option<Option<&str>> {
        self.values
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value.as_deref())
    }
}

fn public_value(key: &str, value: &str) -> Option<String> {
    if value.len() > MAX_PUBLIC_VALUE_BYTES {
        return None;
    }
    let public = match key {
        "transport-v1-control-url" => public_control_url(value).is_some(),
        "transport-v1-ca-pem" => Trust::ProvisionedPem(value.as_bytes().to_vec())
            .validate()
            .is_ok(),
        "key" => STANDARD.decode(value).is_ok_and(|bytes| {
            sign::PublicKey::from_slice(&bytes).is_some_and(|key| {
                STANDARD.encode(bytes) == value && sign::to_curve25519_pk(&key).is_ok()
            })
        }),
        _ => true,
    };
    public.then(|| value.to_owned())
}

/// Parse the public identity of the control endpoint without building a WebSocket request.
pub fn public_control_url(value: &str) -> Option<Url> {
    let (authority, path) = value.strip_prefix("wss://")?.split_once('/')?;
    if path != "ws/transport-v1"
        || authority.contains(['@', '\\'])
        || authority
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let url = Url::parse(value).ok()?;
    if url.scheme() != "wss"
        || url.path() != "/ws/transport-v1"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default()? == 0
    {
        return None;
    }
    ServerName::try_from(url.host_str()?.trim_matches(['[', ']'])).ok()?;
    url.as_str().parse::<Uri>().ok()?;
    Some(url)
}

#[derive(Eq, PartialEq)]
pub struct HostIdentity {
    pub id: Option<String>,
    pub key: Option<[u8; sign::PUBLICKEYBYTES]>,
}

impl HostIdentity {
    fn read(config: &Config) -> Self {
        Self {
            id: (config.id.len() <= 256).then(|| config.id.clone()),
            key: valid_public_key(&config.key_pair),
        }
    }
}

fn valid_public_key(pair: &KeyPair) -> Option<[u8; sign::PUBLICKEYBYTES]> {
    let (secret, public) = pair;
    let seed = sign::Seed::from_slice(secret.get(..sign::SEEDBYTES)?)?;
    let (pk, sk) = sign::keypair_from_seed(&seed);
    (public.as_slice() == pk.0.as_slice() && secret.as_slice() == sk.0.as_slice()).then_some(pk.0)
}

#[derive(Eq, PartialEq)]
pub struct CustomSettings {
    pub defaults: PublicOptions,
    pub overwrites: PublicOptions,
    pub incoming_only: bool,
    pub outgoing_only: bool,
    pub one_way_clipboard: Option<bool>,
    pub one_way_file: Option<bool>,
    app_name: Option<String>,
}

impl CustomSettings {
    fn read() -> Self {
        let from_custom = |options: &HashMap<String, String>| {
            PublicOptions::read(options, options.contains_key(keys::OPTION_PROXY_URL))
        };
        let app_name = {
            let name = APP_NAME.read().unwrap();
            (name.len() <= MAX_PUBLIC_VALUE_BYTES).then(|| name.clone())
        };
        let defaults = from_custom(&DEFAULT_SETTINGS.read().unwrap());
        let overwrites = from_custom(&OVERWRITE_SETTINGS.read().unwrap());
        let (incoming_only, outgoing_only) = {
            let settings = HARD_SETTINGS.read().unwrap();
            let connection_type = settings.get("conn-type").map(String::as_str);
            (
                connection_type == Some("incoming"),
                connection_type == Some("outgoing"),
            )
        };
        let builtins = BUILTIN_SETTINGS.read().unwrap();
        let enabled = |key| builtins.get(key).map(|value| value == "Y");
        Self {
            defaults,
            overwrites,
            incoming_only,
            outgoing_only,
            one_way_clipboard: enabled("one-way-clipboard-redirection"),
            one_way_file: enabled("one-way-file-transfer"),
            app_name,
        }
    }
}

pub struct Snapshot {
    pub stored: PublicOptions,
    pub custom: CustomSettings,
    pub host: HostIdentity,
    pub cached_key: Option<[u8; sign::PUBLICKEYBYTES]>,
}

#[derive(Eq, PartialEq)]
pub enum Change {
    Stored(PublicOptions),
    Custom(CustomSettings),
    Host(HostIdentity),
    CachedKey(Option<[u8; sign::PUBLICKEYBYTES]>),
    Gap,
}

type Consumer = fn(Change) -> Option<Wake>;

struct Source {
    epoch: Option<u64>,
    consumer: Option<Consumer>,
}

static SOURCE: Mutex<Source> = Mutex::new(Source {
    epoch: Some(0),
    consumer: None,
});

/// Register the settings owner's single, synchronous public-contribution receiver.
pub fn register(consumer: Consumer) -> bool {
    let mut source = SOURCE.lock().unwrap();
    if source.consumer.is_some() {
        return false;
    }
    source.consumer = Some(consumer);
    true
}

pub struct Baseline {
    epoch: u64,
    snapshot: Snapshot,
}

pub fn capture() -> Option<Baseline> {
    let epoch = {
        let source = SOURCE.lock().unwrap();
        source.consumer.and(source.epoch)?
    };
    let stored = PublicOptions::stored(&CONFIG2.read().unwrap());
    let host = HostIdentity::read(&CONFIG.read().unwrap());
    let cached_key = KEY_PAIR.lock().unwrap().as_ref().and_then(valid_public_key);
    let custom = capture_custom(epoch)?;
    Some(Baseline {
        epoch,
        snapshot: Snapshot {
            stored,
            custom,
            host,
            cached_key,
        },
    })
}

fn capture_custom(epoch: u64) -> Option<CustomSettings> {
    // An equal before-and-after batch can contain transient values without advancing the epoch.
    let source = SOURCE.try_lock().ok()?;
    if source.epoch != Some(epoch) {
        return None;
    }
    let custom = CustomSettings::read();
    custom.app_name.as_ref()?;
    Some(custom)
}

/// Order an issuer decision with the installed settings writer.
pub fn with_source_order<T>(decide: impl FnOnce() -> T) -> Option<T> {
    let source = SOURCE.lock().unwrap();
    source.consumer.and(source.epoch)?;
    Some(decide())
}

impl Baseline {
    /// Run the baseline install in source order. The receiver only uses the supplied facts.
    pub fn install<T>(self, receive: impl FnOnce(Snapshot) -> T) -> Option<T> {
        let source = SOURCE.lock().unwrap();
        if source.epoch == Some(self.epoch) {
            Some(receive(self.snapshot))
        } else {
            None
        }
    }
}

pub struct Mutation {
    source: Option<MutexGuard<'static, Source>>,
    previous: Option<Change>,
}

impl Mutation {
    fn begin(relevant: bool, read: impl FnOnce() -> Change) -> Self {
        let source = relevant.then(|| SOURCE.lock().unwrap());
        let previous = source
            .as_ref()
            .filter(|source| source.consumer.is_some() && source.epoch.is_some())
            .map(|_| read());
        Self { source, previous }
    }

    fn finish(self, read: impl FnOnce() -> Change) -> DeferredWake {
        let (Some(mut source), Some(previous)) = (self.source, self.previous) else {
            return DeferredWake::default();
        };
        let current = read();
        if previous == current {
            return DeferredWake::default();
        }
        let namespace_changed = match (&previous, &current) {
            (Change::Custom(a), Change::Custom(b)) => a.app_name != b.app_name,
            _ => false,
        };
        source.epoch = source
            .epoch
            .filter(|_| !namespace_changed)
            .and_then(|epoch| epoch.checked_add(1));
        let change = if source.epoch.is_some() {
            current
        } else {
            Change::Gap
        };
        DeferredWake(source.consumer.and_then(|consume| consume(change)))
    }

    pub(super) fn stored(config: &Config2, key: Option<&str>) -> Self {
        Self::begin(key.is_none_or(|key| PUBLIC_OPTIONS.contains(&key)), || {
            Change::Stored(PublicOptions::stored(config))
        })
    }

    pub(super) fn finish_stored(self, config: &Config2) -> DeferredWake {
        self.finish(|| Change::Stored(PublicOptions::stored(config)))
    }

    pub(super) fn host(config: &Config) -> Self {
        Self::begin(true, || Change::Host(HostIdentity::read(config)))
    }

    pub(super) fn finish_host(self, config: &Config) -> DeferredWake {
        self.finish(|| Change::Host(HostIdentity::read(config)))
    }

    pub(super) fn cached(pair: Option<&KeyPair>) -> Self {
        Self::begin(true, || Change::CachedKey(pair.and_then(valid_public_key)))
    }

    pub(super) fn finish_cached(self, pair: Option<&KeyPair>) -> DeferredWake {
        self.finish(|| Change::CachedKey(pair.and_then(valid_public_key)))
    }

    pub fn custom() -> Self {
        Self::begin(true, || Change::Custom(CustomSettings::read()))
    }

    pub fn finish_custom(self) -> DeferredWake {
        self.finish(|| Change::Custom(CustomSettings::read()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_refuses_the_transient_values_of_an_equal_custom_batch() {
        let _test = super::super::tests::CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let (epoch, old_consumer) = {
            let mut source = SOURCE.lock().unwrap();
            (source.epoch.unwrap(), source.consumer.replace(|_| None))
        };
        let key = keys::OPTION_ALLOW_WEBSOCKET;
        let custom = Mutation::custom();
        let old_default = DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert(key.to_owned(), "N".to_owned());
        let old_fixed = OVERWRITE_SETTINGS.write().unwrap().remove(key);

        let transient = capture_custom(epoch);
        for (settings, prior) in [
            (&*DEFAULT_SETTINGS, old_default),
            (&*OVERWRITE_SETTINGS, old_fixed),
        ] {
            let mut settings = settings.write().unwrap();
            match prior {
                Some(value) => settings.insert(key.to_owned(), value),
                None => settings.remove(key),
            };
        }
        drop(custom.finish_custom());
        let stable = capture_custom(epoch);
        SOURCE.lock().unwrap().consumer = old_consumer;

        assert!(transient.is_none());
        assert!(stable.is_some());
    }
}
