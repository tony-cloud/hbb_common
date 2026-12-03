use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{anyhow, Result};
use rand::Rng;
use regex::Regex;
use serde as de;
use serde_derive::{Deserialize, Serialize};
use serde_json;
use sodiumoxide::base64;
use sodiumoxide::crypto::sign;

mod permanent_password;
#[cfg(feature = "transport-v1")]
pub mod authority;

pub use permanent_password::{
    compute_permanent_password_h1, decode_permanent_password_h1_from_storage,
    decode_preset_password_h1_from_storage, local_permanent_password_storage_is_usable_for_auth,
    preset_permanent_password_storage_is_usable_for_auth, ENCRYPT_MAX_LEN,
};
use permanent_password::{
    decode_permanent_password_h1_from_hashed_storage, decrypt_permanent_password_str_or_original,
    encode_permanent_password_encrypted_storage_from_h1, password_is_empty_or_not_hashed,
    preset_permanent_password_storage_matches_plain, DEFAULT_SALT_LEN, PASSWORD_ENC_VERSION,
};

use crate::{
    compress::{compress, decompress},
    log,
    password_security::{
        decrypt_str_or_original, decrypt_vec_or_original, encrypt_str_or_original,
        encrypt_vec_or_original, symmetric_crypt,
    },
};

pub const RENDEZVOUS_TIMEOUT: u64 = 12_000;
pub const CONNECT_TIMEOUT: u64 = 18_000;
pub const READ_TIMEOUT: u64 = 18_000;
// https://github.com/quic-go/quic-go/issues/525#issuecomment-294531351
// https://datatracker.ietf.org/doc/html/draft-hamilton-early-deployment-quic-00#section-6.10
// 15 seconds is recommended by quic, though oneSIP recommend 25 seconds,
// https://www.onsip.com/voip-resources/voip-fundamentals/what-is-nat-keepalive
pub const REG_INTERVAL: i64 = 15_000;
pub const COMPRESS_LEVEL: i32 = 3;
pub const DEFAULT_APP_NAME: &str = "TcDesk";
const SERIAL: i32 = 3;
const CONFIG_STORE_LOG_INTERVAL: Duration = Duration::from_secs(30);

#[cfg(target_os = "macos")]
lazy_static::lazy_static! {
    pub static ref ORG: RwLock<String> = RwLock::new("org.tonycloud".to_owned());
}

type Size = (i32, i32, i32, i32);
type KeyPair = (Vec<u8>, Vec<u8>);

lazy_static::lazy_static! {
    static ref CONFIG: RwLock<Config> = RwLock::new(Config::load());
    static ref CONFIG2: RwLock<Config2> = RwLock::new(Config2::load());
    static ref LOCAL_CONFIG: RwLock<LocalConfig> = RwLock::new(LocalConfig::load());
    static ref STATUS: RwLock<Status> = RwLock::new(Status::load());
    static ref ONLINE: Mutex<HashMap<String, i64>> = Default::default();
    pub static ref PROD_RENDEZVOUS_SERVER: RwLock<String> = RwLock::new(match option_env!("RENDEZVOUS_SERVER") {
        Some(key) if !key.is_empty() => key,
        _ => "",
    }.to_owned());
    pub static ref EXE_RENDEZVOUS_SERVER: RwLock<String> = Default::default();
    pub static ref APP_NAME: RwLock<String> = RwLock::new(DEFAULT_APP_NAME.to_owned());
    static ref KEY_PAIR: Mutex<Option<KeyPair>> = Default::default();
    static ref USER_DEFAULT_CONFIG: RwLock<(UserDefaultConfig, Instant)> = RwLock::new((UserDefaultConfig::load(), Instant::now()));
    pub static ref NEW_STORED_PEER_CONFIG: Mutex<HashSet<String>> = Default::default();
    pub static ref DEFAULT_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref DEFAULT_DISPLAY_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_DISPLAY_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref DEFAULT_LOCAL_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_LOCAL_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref HARD_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref BUILTIN_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
}

#[cfg(target_os = "android")]
lazy_static::lazy_static! {
    pub static ref ANDROID_RUSTLS_PLATFORM_VERIFIER_INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
}

lazy_static::lazy_static! {
    pub static ref APP_DIR: RwLock<String> = Default::default();
}

#[cfg(any(target_os = "android", target_os = "ios"))]
lazy_static::lazy_static! {
    pub static ref APP_HOME_DIR: RwLock<String> = Default::default();
}

pub const LINK_DOCS_HOME: &str = "https://rustdesk.com/docs/en/";
pub const LINK_DOCS_X11_REQUIRED: &str = "https://rustdesk.com/docs/en/manual/linux/#x11-required";

lazy_static::lazy_static! {
    pub static ref HELPER_URL: HashMap<&'static str, &'static str> = HashMap::from([
        ("rustdesk docs home", LINK_DOCS_HOME),
        ("rustdesk docs x11-required", LINK_DOCS_X11_REQUIRED),
        ]);
}

const NUM_CHARS: &[char] = &['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

const CHARS: &[char] = &[
    '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k',
    'm', 'n', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
];

pub const RENDEZVOUS_SERVERS: &[&str] = &["rs-ny.rustdesk.com"];
pub const PUBLIC_RS_PUB_KEY: &str = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=";

pub const RS_PUB_KEY: &str = match option_env!("RS_PUB_KEY") {
    Some(key) if !key.is_empty() => key,
    _ => PUBLIC_RS_PUB_KEY,
};

pub const RENDEZVOUS_PORT: i32 = 21116;
pub const RELAY_PORT: i32 = 21117;
pub const WS_RENDEZVOUS_PORT: i32 = 21118;
pub const WS_RELAY_PORT: i32 = 21119;

#[inline]
pub fn is_service_ipc_postfix(postfix: &str) -> bool {
    // `_service` is a protected cross-user IPC channel used by the root service.
    //
    // On Linux Wayland, input injection is implemented via uinput in the root service process.
    // The user `--server` process must be able to connect to these uinput IPC channels, so they
    // must share the same IPC parent directory as `_service`.
    postfix == "_service" || postfix.starts_with("_uinput_")
}

// Keep Linux/macOS IPC parent directory rules in one place to avoid drift between
// `ipc_path()` and Unix `ipc_path_for_uid()`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn ipc_parent_dir_for_uid(uid: u32, postfix: &str) -> String {
    let app_name = APP_NAME.read().unwrap().clone();
    if is_service_ipc_postfix(postfix) {
        format!("/tmp/{app_name}-service")
    } else {
        format!("/tmp/{app_name}-{uid}")
    }
}

macro_rules! serde_field_string {
    ($default_func:ident, $de_func:ident, $default_expr:expr) => {
        fn $default_func() -> String {
            $default_expr
        }

        fn $de_func<'de, D>(deserializer: D) -> Result<String, D::Error>
        where
            D: de::Deserializer<'de>,
        {
            let s: String =
                de::Deserialize::deserialize(deserializer).unwrap_or(Self::$default_func());
            if s.is_empty() {
                return Ok(Self::$default_func());
            }
            Ok(s)
        }
    };
}

macro_rules! serde_field_bool {
    ($struct_name: ident, $field_name: literal, $func: ident, $default: literal) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        pub struct $struct_name {
            #[serde(default = $default, rename = $field_name, deserialize_with = "deserialize_bool")]
            pub v: bool,
        }
        impl Default for $struct_name {
            fn default() -> Self {
                Self { v: Self::$func() }
            }
        }
        impl $struct_name {
            pub fn $func() -> bool {
                UserDefaultConfig::read($field_name) == "Y"
            }
        }
        impl Deref for $struct_name {
            type Target = bool;

            fn deref(&self) -> &Self::Target {
                &self.v
            }
        }
        impl DerefMut for $struct_name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.v
            }
        }
    };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetworkType {
    Direct,
    ProxySocks,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Config {
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "deserialize_string"
    )]
    pub id: String, // use
    #[serde(default, deserialize_with = "deserialize_string")]
    enc_id: String, // store
    #[serde(default, deserialize_with = "deserialize_string")]
    password: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    salt: String,
    #[serde(default, deserialize_with = "deserialize_keypair")]
    key_pair: KeyPair, // sk, pk
    #[serde(default, deserialize_with = "deserialize_bool")]
    key_confirmed: bool,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_bool")]
    keys_confirmed: HashMap<String, bool>,
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize, Clone)]
pub struct Socks5Server {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub proxy: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub password: String,
}

// more variable configs
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Config2 {
    #[serde(default, deserialize_with = "deserialize_string")]
    rendezvous_server: String,
    #[serde(default, deserialize_with = "deserialize_i32")]
    nat_type: i32,
    #[serde(default, deserialize_with = "deserialize_i32")]
    serial: i32,
    #[serde(default, deserialize_with = "deserialize_string")]
    unlock_pin: String,
    // Imported by clients that support legacy trusted-device compatibility.
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    trusted_devices: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trusted_devices_v2: Option<toml::Value>,

    #[serde(default)]
    socks: Option<Socks5Server>,

    // the other scalar value must before this
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub options: HashMap<String, String>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Resolution {
    pub w: i32,
    pub h: i32,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PeerConfig {
    #[serde(default, deserialize_with = "deserialize_vec_u8")]
    pub password: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trusted_device_v2: String,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size: Size,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size_ft: Size,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size_pf: Size,
    #[serde(
        default = "PeerConfig::default_view_style",
        deserialize_with = "PeerConfig::deserialize_view_style",
        skip_serializing_if = "String::is_empty"
    )]
    pub view_style: String,
    // Image scroll style, scrolledge, scrollbar or scroll auto
    #[serde(
        default = "PeerConfig::default_scroll_style",
        deserialize_with = "PeerConfig::deserialize_scroll_style",
        skip_serializing_if = "String::is_empty"
    )]
    pub scroll_style: String,
    #[serde(
        default = "PeerConfig::default_edge_scroll_edge_thickness",
        deserialize_with = "PeerConfig::deserialize_edge_scroll_edge_thickness"
    )]
    pub edge_scroll_edge_thickness: i32,
    #[serde(
        default = "PeerConfig::default_image_quality",
        deserialize_with = "PeerConfig::deserialize_image_quality",
        skip_serializing_if = "String::is_empty"
    )]
    pub image_quality: String,
    #[serde(
        default = "PeerConfig::default_custom_image_quality",
        deserialize_with = "PeerConfig::deserialize_custom_image_quality",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub custom_image_quality: Vec<i32>,
    #[serde(flatten)]
    pub show_remote_cursor: ShowRemoteCursor,
    #[serde(flatten)]
    pub lock_after_session_end: LockAfterSessionEnd,
    #[serde(flatten)]
    pub terminal_persistent: TerminalPersistent,
    #[serde(flatten)]
    pub privacy_mode: PrivacyMode,
    #[serde(flatten)]
    pub allow_swap_key: AllowSwapKey,
    #[serde(default, deserialize_with = "deserialize_vec_i32_string_i32")]
    pub port_forwards: Vec<(i32, String, i32)>,
    #[serde(default, deserialize_with = "deserialize_i32")]
    pub direct_failures: i32,
    #[serde(flatten)]
    pub disable_audio: DisableAudio,
    #[serde(flatten)]
    pub disable_clipboard: DisableClipboard,
    #[serde(flatten)]
    pub enable_file_copy_paste: EnableFileCopyPaste,
    #[serde(flatten)]
    pub show_quality_monitor: ShowQualityMonitor,
    #[serde(flatten)]
    pub follow_remote_cursor: FollowRemoteCursor,
    #[serde(flatten)]
    pub follow_remote_window: FollowRemoteWindow,
    #[serde(
        default = "PeerConfig::default_keyboard_mode",
        deserialize_with = "PeerConfig::deserialize_keyboard_mode",
        skip_serializing_if = "String::is_empty"
    )]
    pub keyboard_mode: String,
    #[serde(flatten)]
    pub view_only: ViewOnly,
    #[serde(flatten)]
    pub show_my_cursor: ShowMyCursor,
    #[serde(flatten)]
    pub sync_init_clipboard: SyncInitClipboard,
    // Mouse wheel or touchpad scroll mode
    #[serde(
        default = "PeerConfig::default_reverse_mouse_wheel",
        deserialize_with = "PeerConfig::deserialize_reverse_mouse_wheel",
        skip_serializing_if = "String::is_empty"
    )]
    pub reverse_mouse_wheel: String,
    #[serde(
        default = "PeerConfig::default_displays_as_individual_windows",
        deserialize_with = "PeerConfig::deserialize_displays_as_individual_windows",
        skip_serializing_if = "String::is_empty"
    )]
    pub displays_as_individual_windows: String,
    #[serde(
        default = "PeerConfig::default_use_all_my_displays_for_the_remote_session",
        deserialize_with = "PeerConfig::deserialize_use_all_my_displays_for_the_remote_session",
        skip_serializing_if = "String::is_empty"
    )]
    pub use_all_my_displays_for_the_remote_session: String,
    #[serde(
        rename = "trackpad-speed",
        default = "PeerConfig::default_trackpad_speed",
        deserialize_with = "PeerConfig::deserialize_trackpad_speed"
    )]
    pub trackpad_speed: i32,

    #[serde(
        default,
        deserialize_with = "deserialize_hashmap_resolutions",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub custom_resolutions: HashMap<String, Resolution>,

    // The other scalar value must before this
    #[serde(
        default,
        deserialize_with = "deserialize_hashmap_string_string",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub options: HashMap<String, String>, // not use delete to represent default values
    // Various data for flutter ui
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub ui_flutter: HashMap<String, String>,
    #[serde(default)]
    pub info: PeerInfoSerde,
    #[serde(default)]
    pub transfer: TransferSerde,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            password: Default::default(),
            trusted_device_v2: Default::default(),
            size: Default::default(),
            size_ft: Default::default(),
            size_pf: Default::default(),
            view_style: Self::default_view_style(),
            scroll_style: Self::default_scroll_style(),
            edge_scroll_edge_thickness: Self::default_edge_scroll_edge_thickness(),
            image_quality: Self::default_image_quality(),
            custom_image_quality: Self::default_custom_image_quality(),
            show_remote_cursor: Default::default(),
            lock_after_session_end: Default::default(),
            terminal_persistent: Default::default(),
            privacy_mode: Default::default(),
            allow_swap_key: Default::default(),
            port_forwards: Default::default(),
            direct_failures: Default::default(),
            disable_audio: Default::default(),
            disable_clipboard: Default::default(),
            enable_file_copy_paste: Default::default(),
            show_quality_monitor: Default::default(),
            follow_remote_cursor: Default::default(),
            follow_remote_window: Default::default(),
            keyboard_mode: Self::default_keyboard_mode(),
            view_only: Default::default(),
            show_my_cursor: Default::default(),
            reverse_mouse_wheel: Self::default_reverse_mouse_wheel(),
            displays_as_individual_windows: Self::default_displays_as_individual_windows(),
            use_all_my_displays_for_the_remote_session:
                Self::default_use_all_my_displays_for_the_remote_session(),
            trackpad_speed: Self::default_trackpad_speed(),
            custom_resolutions: Default::default(),
            options: Self::default_options(),
            ui_flutter: Default::default(),
            info: Default::default(),
            transfer: Default::default(),
            sync_init_clipboard: Default::default(),
        }
    }
}

#[derive(Debug, PartialEq, Default, Serialize, Deserialize, Clone)]
pub struct PeerInfoSerde {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub platform: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct TransferSerde {
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub write_jobs: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub read_jobs: Vec<String>,
}

#[inline]
pub fn get_online_state() -> i64 {
    *ONLINE.lock().unwrap().values().max().unwrap_or(&0)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn patch(path: PathBuf) -> PathBuf {
    if let Some(_tmp) = path.to_str() {
        #[cfg(windows)]
        return _tmp
            .replace(
                "system32\\config\\systemprofile",
                "ServiceProfiles\\LocalService",
            )
            .into();
        #[cfg(target_os = "macos")]
        return _tmp.replace("Application Support", "Preferences").into();
        #[cfg(target_os = "linux")]
        {
            if _tmp == "/root" {
                if let Ok(user) = crate::sh::run_cmds_trim_newline("whoami") {
                    if user != "root" {
                        let cmd = format!("getent passwd '{}' | awk -F':' '{{print $6}}'", user);
                        if let Ok(output) = crate::sh::run_cmds_trim_newline(&cmd) {
                            return output.into();
                        }
                        return format!("/home/{user}").into();
                    }
                }
            }
        }
    }
    path
}

impl Config2 {
    fn load() -> Config2 {
        let mut config = Config::load_::<Config2>("2");
        let mut store = false;
        if let Some(mut socks) = config.socks {
            let (password, _, store2) =
                decrypt_str_or_original(&socks.password, PASSWORD_ENC_VERSION);
            socks.password = password;
            config.socks = Some(socks);
            store |= store2;
        }
        let (unlock_pin, _, store2) =
            decrypt_str_or_original(&config.unlock_pin, PASSWORD_ENC_VERSION);
        config.unlock_pin = unlock_pin;
        store |= store2;
        if store {
            config.store();
        }
        config
    }

    pub fn file() -> PathBuf {
        Config::file_("2")
    }

    fn store(&self) {
        let path = Self::file();
        let stored = match try_load_path_for_store::<Self>(path.clone()) {
            Ok(stored) => stored,
            Err(err) => {
                crate::throttled_log!(
                    CONFIG_STORE_LOG_INTERVAL,
                    error,
                    "Failed to read config2; skipping save: {}",
                    err
                );
                return;
            }
        };
        if let Err(err) = self.store_with_existing(path, stored) {
            log::error!("Failed to store 2 config: {err}");
        }
    }

    fn store_with_existing(&self, path: PathBuf, mut stored: Self) -> crate::ResultType<()> {
        let mut config = self.clone();
        if stored.trusted_devices_v2().is_err() {
            crate::throttled_log!(
                CONFIG_STORE_LOG_INTERVAL,
                warn,
                "Invalid trusted-device grants field; saving settings without V2 trust credentials"
            );
            stored.trusted_devices_v2 = None;
        }
        // Ordinary settings must not restore grants from a stale snapshot.
        config.trusted_devices_v2 = stored.trusted_devices_v2;
        config.trusted_devices = stored.trusted_devices;
        if let Some(mut socks) = config.socks {
            let stored_password = stored
                .socks
                .as_ref()
                .map(|socks| socks.password.as_str())
                .unwrap_or_default();
            socks.password =
                keep_encrypted_storage_if_plaintext_unchanged(&socks.password, stored_password);
            config.socks = Some(socks);
        }
        config.unlock_pin =
            keep_encrypted_storage_if_plaintext_unchanged(&config.unlock_pin, &stored.unlock_pin);
        store_path(path, config)
    }

    pub fn get_trusted_devices_v2() -> crate::ResultType<String> {
        Self::get_trusted_device_stores().map(|(current, _)| current)
    }

    pub fn get_trusted_device_stores() -> crate::ResultType<(String, String)> {
        let _lock = CONFIG2.read().unwrap();
        let config: Self = try_load_path(Self::file())?;
        Ok((config.trusted_devices_v2()?.to_owned(), config.trusted_devices))
    }

    pub fn has_trusted_devices_v2() -> crate::ResultType<bool> {
        let _lock = CONFIG2.read().unwrap();
        let config: Self = try_load_path(Self::file())?;
        // Explicit revocation must also replace malformed grant fields.
        Ok(config
            .trusted_devices_v2
            .as_ref()
            .is_some_and(|value| value.as_str() != Some("")))
    }

    fn trusted_devices_v2(&self) -> crate::ResultType<&str> {
        match &self.trusted_devices_v2 {
            None => Ok(""),
            Some(toml::Value::String(value)) => Ok(value),
            Some(_) => Err(anyhow!("Invalid trusted-device grants field")),
        }
    }

    pub fn set_trusted_devices_v2(value: String) -> crate::ResultType<()> {
        Self {
            trusted_devices_v2: (!value.is_empty()).then(|| toml::Value::String(value)),
            ..Default::default()
        }
        .sync_trusted_devices()
    }

    pub fn sync_trusted_devices(&self) -> crate::ResultType<()> {
        self.trusted_devices_v2()?;
        let mut current = CONFIG2.write().unwrap();
        let mut stored: Self = try_load_path(Self::file())?;
        if stored.trusted_devices != self.trusted_devices
            || stored.trusted_devices_v2 != self.trusted_devices_v2
        {
            stored.trusted_devices.clone_from(&self.trusted_devices);
            stored
                .trusted_devices_v2
                .clone_from(&self.trusted_devices_v2);
            store_path(Self::file(), &stored)?;
        }
        current.trusted_devices = stored.trusted_devices;
        current.trusted_devices_v2 = stored.trusted_devices_v2;
        Ok(())
    }

    pub fn get_for_sync() -> crate::ResultType<Self> {
        let current = CONFIG2.read().unwrap();
        // The login-screen server can share this file with the system service.
        let stored: Self = try_load_path(Self::file())?;
        Ok(Self {
            trusted_devices: stored.trusted_devices,
            trusted_devices_v2: stored.trusted_devices_v2,
            ..current.clone()
        })
    }

    pub fn get() -> Config2 {
        return CONFIG2.read().unwrap().clone();
    }

    pub fn set(cfg: Config2) -> bool {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut lock = CONFIG2.write().unwrap();
        if *lock == cfg {
            return false;
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::stored(&lock, None);
        *lock = cfg;
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_stored(&lock);
        }
        lock.store();
        true
    }

    /// Replaces the configuration while keeping each preserved key's stored value or absence.
    pub fn set_preserving_keys(mut incoming: Self, preserved_keys: &[&str]) -> bool {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut current = CONFIG2.write().unwrap();
        current.preserve_keys(&mut incoming.options, preserved_keys);
        if *current == incoming {
            return false;
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::stored(&current, None);
        *current = incoming;
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_stored(&current);
        }
        current.store();
        true
    }

    pub fn set_preserving_stored_keys(
        mut incoming: Self,
        preserved_keys: &[&str],
        stored_keys: &[&str],
    ) -> crate::ResultType<bool> {
        Self::update_with_stored_keys(stored_keys, |current| {
            current.preserve_keys(&mut incoming.options, preserved_keys);
            current.preserve_keys(&mut incoming.options, stored_keys);
            incoming
        })
    }

    fn update_with_stored_keys(
        keys: &[&str],
        update: impl FnOnce(&Self) -> Self,
    ) -> crate::ResultType<bool> {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut current = CONFIG2.write().unwrap();
        let path = Self::file();
        // Another process may have saved a preference since this process loaded Config2.
        let mut raw: toml::Table = try_load_path(path.clone())?;
        let options = raw
            .remove("options")
            .map(|value| value.try_into::<HashMap<String, String>>())
            .transpose()
            .map_err(|_| anyhow!("Invalid Config2 options"))?
            .unwrap_or_default();
        let stored = Self {
            options,
            ..toml::Value::Table(raw).try_into()?
        };
        let mut latest = current.clone();
        stored.preserve_keys(&mut latest.options, keys);
        let updated = update(&latest);
        let changed = latest != updated;
        if changed {
            updated.store_with_existing(path, stored)?;
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::stored(&current, None);
        *current = updated;
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_stored(&current);
        }
        Ok(changed)
    }

    fn preserve_keys(&self, options: &mut HashMap<String, String>, preserved_keys: &[&str]) {
        for &key in preserved_keys {
            if let Some(value) = self.options.get(key) {
                options.insert(key.to_owned(), value.clone());
            } else {
                options.remove(key);
            }
        }
    }
}

fn keep_encrypted_storage_if_plaintext_unchanged(plain: &str, stored: &str) -> String {
    let (stored_plain, encrypted, _) = decrypt_str_or_original(stored, PASSWORD_ENC_VERSION);
    if encrypted && stored_plain == plain {
        return stored.to_owned();
    }
    encrypt_str_or_original(plain, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN)
}

fn try_load_path<T: serde::Serialize + serde::de::DeserializeOwned + Default>(
    path: PathBuf,
) -> crate::ResultType<T> {
    match confy::load_path(path) {
        Ok(config) => Ok(config),
        Err(confy::ConfyError::GeneralLoadError(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(T::default())
        }
        Err(confy::ConfyError::BadTomlData(_)) => Err(anyhow!("Invalid configuration file")),
        Err(error) => Err(error.into()),
    }
}

fn try_load_path_for_store<T: serde::Serialize + serde::de::DeserializeOwned + Default>(
    path: PathBuf,
) -> crate::ResultType<T> {
    match confy::load_path(path) {
        Ok(config) => Ok(config),
        Err(error)
            if matches!(&error, confy::ConfyError::BadTomlData(_))
                || matches!(&error, confy::ConfyError::ReadConfigurationFileError(error)
                    if error.kind() == std::io::ErrorKind::InvalidData) =>
        {
            crate::throttled_log!(
                CONFIG_STORE_LOG_INTERVAL,
                warn,
                "Invalid configuration file; saving settings without trust credentials"
            );
            Ok(T::default())
        }
        Err(confy::ConfyError::GeneralLoadError(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(T::default())
        }
        Err(error) => Err(error.into()),
    }
}

pub fn load_path<T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug>(
    file: PathBuf,
) -> T {
    let cfg = match confy::load_path(&file) {
        Ok(config) => config,
        Err(err) => {
            if let confy::ConfyError::GeneralLoadError(err) = &err {
                if err.kind() == std::io::ErrorKind::NotFound {
                    return T::default();
                }
            }
            log::error!("Failed to load config '{}': {}", file.display(), err);
            T::default()
        }
    };
    cfg
}

#[inline]
pub fn store_path<T: serde::Serialize>(path: PathBuf, cfg: T) -> crate::ResultType<()> {
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(confy::store_path_perms(
            path,
            cfg,
            fs::Permissions::from_mode(0o600),
        )?)
    }
    #[cfg(windows)]
    {
        Ok(confy::store_path(path, cfg)?)
    }
}

fn store_config2_table(path: &Path, table: &toml::Table) -> crate::ResultType<()> {
    // confy's TOML serializer requires scalar values before tables. The raw
    // Config2 map includes fields from other versions in arbitrary order.
    let data = toml::to_string_pretty(table)?;
    let parent = path.parent().ok_or_else(|| anyhow!("Invalid Config2 file path"))?;
    fs::create_dir_all(parent)?;
    let temporary = path.with_extension(format!("{}.tmp", crate::uuid::Uuid::new_v4().simple()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let written = file.write_all(data.as_bytes()).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written.and_then(|()| fs::rename(&temporary, path)) {
        if let Err(cleanup) = fs::remove_file(&temporary) {
            log::warn!("Could not remove incomplete Config2 file: {cleanup}");
        }
        return Err(error.into());
    }
    Ok(())
}

impl Config {
    fn load_<T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug>(
        suffix: &str,
    ) -> T {
        let file = Self::file_(suffix);
        let cfg = load_path(file);
        if suffix.is_empty() {
            log::trace!("{:?}", cfg);
        }
        cfg
    }

    fn store_<T: serde::Serialize>(config: &T, suffix: &str) {
        let file = Self::file_(suffix);
        if let Err(err) = store_path(file, config) {
            log::error!("Failed to store {suffix} config: {err}");
        }
    }

    fn load() -> Config {
        let mut config = Config::load_::<Config>("");
        let mut store = false;
        if let Err(err) = Self::validate_or_decrypt_permanent_password_storage(&mut config) {
            log::error!("Failed to validate or decrypt permanent password storage: {err}");
        }
        let mut id_valid = false;
        let (id, encrypted, store2) = decrypt_str_or_original(&config.enc_id, PASSWORD_ENC_VERSION);
        if encrypted {
            config.id = id;
            id_valid = true;
            store |= store2;
        } else if
        // Comment out for forward compatible
        // crate::get_modified_time(&Self::file_(""))
        // .checked_sub(std::time::Duration::from_secs(30)) // allow modification during installation
        // .unwrap_or_else(crate::get_exe_time)
        // < crate::get_exe_time()
        // &&
        !config.id.is_empty()
            && config.enc_id.is_empty()
            && !decrypt_str_or_original(&config.id, PASSWORD_ENC_VERSION).1
        {
            id_valid = true;
            store = true;
        }
        if !id_valid {
            log::warn!("ID is invalid, generating new one");
            for _ in 0..3 {
                if let Some(id) = Config::gen_id() {
                    config.id = id;
                    store = true;
                    break;
                } else {
                    log::error!("Failed to generate new id");
                }
            }
        }
        if store {
            config.store();
        }
        config
    }

    fn validate_or_decrypt_permanent_password_storage(config: &mut Config) -> Result<()> {
        if config.password.is_empty() {
            return Ok(());
        }

        if config.password.starts_with(PASSWORD_ENC_VERSION) {
            let (plain, decrypted, should_store) =
                decrypt_str_or_original(&config.password, PASSWORD_ENC_VERSION);
            if decrypted {
                config.password = plain;
                return Ok(());
            }
            if !should_store {
                return Err(anyhow!("Invalid permanent password encrypted hash storage"));
            }
            return Ok(());
        }

        let (decrypted_storage, decrypted, _) =
            decrypt_permanent_password_str_or_original(&config.password);
        if decrypted {
            Self::ensure_permanent_password_hash_salt(config)?;
            if decode_permanent_password_h1_from_hashed_storage(&decrypted_storage).is_some() {
                return Ok(());
            }
            return Err(anyhow!("Invalid permanent password encrypted hash storage"));
        }

        Ok(())
    }

    fn ensure_permanent_password_hash_salt(config: &Config) -> Result<()> {
        if config.salt.is_empty() {
            return Err(anyhow!(
                "Permanent password hash storage requires a non-empty salt"
            ));
        }
        Ok(())
    }

    fn ensure_permanent_password_salt(config: &mut Config) {
        if config.salt.is_empty() {
            config.salt = Config::get_auto_password(DEFAULT_SALT_LEN);
        }
    }

    fn prepare_config_for_store(config: &mut Config) {
        match Self::validate_or_decrypt_permanent_password_storage(config) {
            Ok(_) => {}
            Err(err) => {
                // This path is for unrecoverable permanent-password storage, such as
                // hashed storage without its salt. Keep unrelated config writes working,
                // but handle future transient migration errors separately.
                log::error!(
                    "Clearing invalid permanent password storage before storing config: {err}"
                );
                config.password.clear();
                config.salt.clear();
            }
        }
    }

    fn store(&self) {
        let mut config = self.clone();
        Self::prepare_config_for_store(&mut config);
        if !config.password.is_empty()
            && decode_permanent_password_h1_from_storage(&config.password).is_none()
        {
            let stored = Config::load_::<Config>("");
            config.password =
                keep_encrypted_storage_if_plaintext_unchanged(&config.password, &stored.password);
        }
        let (stored_id, encrypted, _) =
            decrypt_str_or_original(&config.enc_id, PASSWORD_ENC_VERSION);
        if !encrypted || stored_id != config.id {
            config.enc_id =
                encrypt_str_or_original(&config.id, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        }
        config.id = "".to_owned();
        Config::store_(&config, "");
    }

    pub fn file() -> PathBuf {
        Self::file_("")
    }

    fn file_(suffix: &str) -> PathBuf {
        let name = format!("{}{}", *APP_NAME.read().unwrap(), suffix);
        Config::with_extension(Self::path(name))
    }

    pub fn is_empty(&self) -> bool {
        (self.id.is_empty() && self.enc_id.is_empty()) || self.key_pair.0.is_empty()
    }

    /// Get the user's home directory for configuration purposes.
    ///
    /// # Security Note
    /// This function uses `dirs_next::home_dir()` which reads the `$HOME` environment
    /// variable on Unix systems. This is acceptable for user-space operations (config
    /// file storage, logging) where the user may intentionally redirect their home
    /// directory.
    ///
    /// **DO NOT use this function in privileged contexts** (e.g., code executed via
    /// `gtk_sudo` or system services running as root). For privileged operations on
    /// Linux, use `get_home_dir_trusted()` -- a `getpwuid`-based lookup that
    /// bypasses the `$HOME` environment variable and queries the system password
    /// database directly. It lives with the platform code in the client tree.
    ///
    /// Using `$HOME` in privileged contexts creates a confused-deputy vulnerability
    /// where an attacker can manipulate the environment variable to inject malicious
    /// paths into privileged operations.
    pub fn get_home() -> PathBuf {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        return PathBuf::from(APP_HOME_DIR.read().unwrap().as_str());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            if let Some(path) = dirs_next::home_dir() {
                patch(path)
            } else if let Ok(path) = std::env::current_dir() {
                path
            } else {
                std::env::temp_dir()
            }
        }
    }

    pub fn path<P: AsRef<Path>>(p: P) -> PathBuf {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let mut path: PathBuf = APP_DIR.read().unwrap().clone().into();
            path.push(p);
            return path;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            #[cfg(not(target_os = "macos"))]
            let org = "".to_owned();
            #[cfg(target_os = "macos")]
            let org = ORG.read().unwrap().clone();
            // /var/root for root
            if let Some(project) =
                directories_next::ProjectDirs::from("", &org, &APP_NAME.read().unwrap())
            {
                let mut path = patch(project.config_dir().to_path_buf());
                path.push(p);
                return path;
            }
            "".into()
        }
    }

    /// Get the log directory path.
    ///
    /// # Security Note
    /// On macOS, this function uses `dirs_next::home_dir()` which reads the `$HOME`
    /// environment variable. On Linux/Android, it uses `Self::get_home()`.
    /// See [`Self::get_home()`] for security considerations regarding `$HOME` usage.
    #[allow(unreachable_code)]
    pub fn log_path() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            if let Some(path) = dirs_next::home_dir().as_mut() {
                path.push(format!("Library/Logs/{}", *APP_NAME.read().unwrap()));
                return path.clone();
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mut path = Self::get_home();
            path.push(format!(".local/share/logs/{}", *APP_NAME.read().unwrap()));
            std::fs::create_dir_all(&path).ok();
            return path;
        }
        #[cfg(target_os = "android")]
        {
            let mut path = Self::get_home();
            path.push(format!("{}/Logs", *APP_NAME.read().unwrap()));
            std::fs::create_dir_all(&path).ok();
            return path;
        }
        if let Some(path) = Self::path("").parent() {
            let mut path: PathBuf = path.into();
            path.push("log");
            return path;
        }
        "".into()
    }

    pub fn ipc_path(postfix: &str) -> String {
        #[cfg(windows)]
        {
            // \\ServerName\pipe\PipeName
            // where ServerName is either the name of a remote computer or a period, to specify the local computer.
            // https://docs.microsoft.com/en-us/windows/win32/ipc/pipe-names
            format!(
                "\\\\.\\pipe\\{}\\query{}",
                *APP_NAME.read().unwrap(),
                postfix
            )
        }
        #[cfg(not(windows))]
        {
            #[cfg(target_os = "android")]
            use std::os::unix::fs::PermissionsExt;
            #[cfg(target_os = "android")]
            let mut path: PathBuf =
                format!("{}/{}", *APP_DIR.read().unwrap(), *APP_NAME.read().unwrap()).into();
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let mut path: PathBuf = {
                let uid = unsafe { libc::geteuid() as u32 };
                ipc_parent_dir_for_uid(uid, postfix).into()
            };
            #[cfg(not(any(target_os = "android", target_os = "linux", target_os = "macos")))]
            let mut path: PathBuf = format!("/tmp/{}", *APP_NAME.read().unwrap()).into();
            // Android stores IPC sockets under app-controlled directories. Create the IPC parent
            // dir and enforce the expected mode here. On other Unix platforms, `ipc_path()` is
            // intentionally side-effect free (no mkdir/chmod); callers should enforce directory and
            // socket permissions at the IPC server boundary.
            #[cfg(target_os = "android")]
            {
                fs::create_dir_all(&path).ok();
                let path_mode = if is_service_ipc_postfix(postfix) {
                    0o0711
                } else {
                    0o0700
                };
                fs::set_permissions(&path, fs::Permissions::from_mode(path_mode)).ok();
            }
            path.push(format!("ipc{postfix}"));
            path.to_str().unwrap_or("").to_owned()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn ipc_path_for_uid(uid: u32, postfix: &str) -> String {
        let parent = ipc_parent_dir_for_uid(uid, postfix);
        format!("{parent}/ipc{postfix}")
    }

    pub fn icon_path() -> PathBuf {
        let mut path = Self::path("icons");
        if fs::create_dir_all(&path).is_err() {
            path = std::env::temp_dir();
        }
        path
    }

    #[inline]
    pub fn get_any_listen_addr(is_ipv4: bool) -> SocketAddr {
        if is_ipv4 {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        }
    }

    pub fn get_rendezvous_server() -> String {
        let mut rendezvous_server = EXE_RENDEZVOUS_SERVER.read().unwrap().clone();
        if rendezvous_server.is_empty() {
            rendezvous_server = Self::get_option("custom-rendezvous-server");
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = PROD_RENDEZVOUS_SERVER.read().unwrap().clone();
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = CONFIG2.read().unwrap().rendezvous_server.clone();
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = Self::get_rendezvous_servers()
                .drain(..)
                .next()
                .unwrap_or_default();
        }
        if !rendezvous_server.contains(':') {
            rendezvous_server = format!("{rendezvous_server}:{RENDEZVOUS_PORT}");
        }
        rendezvous_server
    }

    pub fn get_rendezvous_servers() -> Vec<String> {
        let s = EXE_RENDEZVOUS_SERVER.read().unwrap().clone();
        if !s.is_empty() {
            return vec![s];
        }
        let s = Self::get_option("custom-rendezvous-server");
        if !s.is_empty() {
            return vec![s];
        }
        let s = PROD_RENDEZVOUS_SERVER.read().unwrap().clone();
        if !s.is_empty() {
            return vec![s];
        }
        let serial_obsolute = CONFIG2.read().unwrap().serial > SERIAL;
        if serial_obsolute {
            let ss: Vec<String> = Self::get_option("rendezvous-servers")
                .split(',')
                .filter(|x| x.contains('.'))
                .map(|x| x.to_owned())
                .collect();
            if !ss.is_empty() {
                return ss;
            }
        }
        return RENDEZVOUS_SERVERS.iter().map(|x| x.to_string()).collect();
    }

    pub fn reset_online() {
        *ONLINE.lock().unwrap() = Default::default();
    }

    pub fn update_latency(host: &str, latency: i64) {
        ONLINE.lock().unwrap().insert(host.to_owned(), latency);
        let mut host = "".to_owned();
        let mut delay = i64::MAX;
        for (tmp_host, tmp_delay) in ONLINE.lock().unwrap().iter() {
            if tmp_delay > &0 && tmp_delay < &delay {
                delay = *tmp_delay;
                host = tmp_host.to_string();
            }
        }
        if !host.is_empty() {
            let mut config = CONFIG2.write().unwrap();
            if host != config.rendezvous_server {
                log::debug!("Update rendezvous_server in config to {}", host);
                log::debug!("{:?}", *ONLINE.lock().unwrap());
                config.rendezvous_server = host;
                config.store();
            }
        }
    }

    pub fn set_id(id: &str) {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut config = CONFIG.write().unwrap();
        if id == config.id {
            return;
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::host(&config);
        config.id = id.into();
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_host(&config);
        }
        config.store();
    }

    pub fn set_nat_type(nat_type: i32) {
        let mut config = CONFIG2.write().unwrap();
        if nat_type == config.nat_type {
            return;
        }
        config.nat_type = nat_type;
        config.store();
    }

    pub fn get_nat_type() -> i32 {
        CONFIG2.read().unwrap().nat_type
    }

    pub fn set_serial(serial: i32) {
        let mut config = CONFIG2.write().unwrap();
        if serial == config.serial {
            return;
        }
        config.serial = serial;
        config.store();
    }

    pub fn get_serial() -> i32 {
        std::cmp::max(CONFIG2.read().unwrap().serial, SERIAL)
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn gen_id() -> Option<String> {
        Self::get_auto_id()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn gen_id() -> Option<String> {
        let hostname_as_id = BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_ALLOW_HOSTNAME_AS_ID)
            .map(|v| option2bool(keys::OPTION_ALLOW_HOSTNAME_AS_ID, v))
            .unwrap_or(false);
        if hostname_as_id {
            match whoami::fallible::hostname() {
                Ok(h) => Some(h.replace(" ", "-")),
                Err(e) => {
                    log::warn!("Failed to get hostname, \"{}\", fallback to auto id", e);
                    Self::get_auto_id()
                }
            }
        } else {
            Self::get_auto_id()
        }
    }

    fn get_auto_id() -> Option<String> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            return Some(
                rand::thread_rng()
                    .gen_range(1_000_000_000..2_000_000_000)
                    .to_string(),
            );
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let mut id = 0u32;
            if let Ok(Some(ma)) = mac_address::get_mac_address() {
                for x in &ma.bytes()[2..] {
                    id = (id << 8) | (*x as u32);
                }
                id &= 0x1FFFFFFF;
                log::info!("Generated id {}", id);
                Some(id.to_string())
            } else {
                None
            }
        }
    }

    pub fn get_auto_password(length: usize) -> String {
        Self::get_auto_password_with_chars(length, CHARS)
    }

    pub fn get_auto_numeric_password(length: usize) -> String {
        Self::get_auto_password_with_chars(length, NUM_CHARS)
    }

    fn get_auto_password_with_chars(length: usize, chars: &[char]) -> String {
        let mut rng = rand::thread_rng();
        (0..length)
            .map(|_| chars[rng.gen::<usize>() % chars.len()])
            .collect()
    }

    pub fn get_key_confirmed() -> bool {
        CONFIG.read().unwrap().key_confirmed
    }

    pub fn set_key_confirmed(v: bool) {
        let mut config = CONFIG.write().unwrap();
        if config.key_confirmed == v {
            return;
        }
        config.key_confirmed = v;
        if !v {
            config.keys_confirmed = Default::default();
        }
        config.store();
    }

    pub fn get_host_key_confirmed(host: &str) -> bool {
        matches!(CONFIG.read().unwrap().keys_confirmed.get(host), Some(true))
    }

    pub fn set_host_key_confirmed(host: &str, v: bool) {
        if Self::get_host_key_confirmed(host) == v {
            return;
        }
        let mut config = CONFIG.write().unwrap();
        config.keys_confirmed.insert(host.to_owned(), v);
        config.store();
    }

    pub fn get_key_pair() -> KeyPair {
        // lock here to make sure no gen_keypair more than once
        // no use of CONFIG directly here to ensure no recursive calling in Config::load because of password dec which calling this function
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut lock = KEY_PAIR.lock().unwrap();
        if let Some(p) = lock.as_ref() {
            return p.clone();
        }
        let mut config = Config::load_::<Config>("");
        if config.key_pair.0.is_empty() {
            log::info!("Generated new keypair for id: {}", config.id);
            let (pk, sk) = sign::gen_keypair();
            let key_pair = (sk.0.to_vec(), pk.0.into());
            config.key_pair = key_pair.clone();
            std::thread::spawn(|| {
                #[cfg(feature = "transport-v1")]
                let _authority_wake;
                let mut config = CONFIG.write().unwrap();
                #[cfg(feature = "transport-v1")]
                let authority = authority::Mutation::host(&config);
                config.key_pair = key_pair;
                #[cfg(feature = "transport-v1")]
                {
                    _authority_wake = authority.finish_host(&config);
                }
                config.store();
            });
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::cached(lock.as_ref());
        *lock = Some(config.key_pair.clone());
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_cached(lock.as_ref());
        }
        config.key_pair
    }

    pub fn get_cached_pk() -> Option<Vec<u8>> {
        KEY_PAIR.lock().unwrap().clone().map(|k| k.1)
    }

    /// Get existing key pair without generating a new one.
    /// Returns None if no key pair exists in cache or config file.
    pub fn get_existing_key_pair() -> Option<KeyPair> {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut lock = KEY_PAIR.lock().unwrap();
        if let Some(p) = lock.as_ref() {
            return Some(p.clone());
        }

        // IMPORTANT: this path is called while holding KEY_PAIR lock.
        // Config::load_ must remain a raw conf load/deserialize path and must never
        // call decrypt_* / symmetric_crypt (directly or indirectly), otherwise this
        // can re-enter key loading and deadlock.
        let config = Config::load_::<Config>("");
        if !config.key_pair.0.is_empty() {
            #[cfg(feature = "transport-v1")]
            let authority = authority::Mutation::cached(lock.as_ref());
            *lock = Some(config.key_pair.clone());
            #[cfg(feature = "transport-v1")]
            {
                _authority_wake = authority.finish_cached(lock.as_ref());
            }
            Some(config.key_pair)
        } else {
            None
        }
    }

    pub fn no_register_device() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_REGISTER_DEVICE)
            .map(|v| v == "N")
            .unwrap_or(false)
    }

    pub fn is_disable_change_permanent_password() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn is_disable_change_id() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_CHANGE_ID)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn is_disable_unlock_pin() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_UNLOCK_PIN)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn get_id() -> String {
        let mut id = CONFIG.read().unwrap().id.clone();
        if id.is_empty() {
            if let Some(tmp) = Config::gen_id() {
                id = tmp;
                Config::set_id(&id);
            }
        }
        id
    }

    pub fn get_id_or(b: String) -> String {
        let a = CONFIG.read().unwrap().id.clone();
        if a.is_empty() {
            b
        } else {
            a
        }
    }

    pub fn get_options() -> HashMap<String, String> {
        let mut res = DEFAULT_SETTINGS.read().unwrap().clone();
        res.extend(CONFIG2.read().unwrap().options.clone());
        res.extend(OVERWRITE_SETTINGS.read().unwrap().clone());
        res
    }

    /// Reads selected public options and the proxy requirement from one stored configuration.
    pub fn get_options_with_proxy(keys: &[&str]) -> (HashMap<String, String>, bool) {
        Self::snapshot_options_with_proxy(keys, &CONFIG2, &DEFAULT_SETTINGS, &OVERWRITE_SETTINGS)
    }

    fn snapshot_options_with_proxy(
        keys: &[&str],
        config: &RwLock<Config2>,
        defaults: &RwLock<HashMap<String, String>>,
        overwrites: &RwLock<HashMap<String, String>>,
    ) -> (HashMap<String, String>, bool) {
        let mut selected = HashMap::new();
        let mut extend_selected = |options: &HashMap<String, String>| {
            selected.extend(keys.iter().filter_map(|&key| {
                if matches!(
                    key,
                    keys::OPTION_PROXY_URL
                        | keys::OPTION_PROXY_USERNAME
                        | keys::OPTION_PROXY_PASSWORD
                ) {
                    return None;
                }
                options
                    .get(key)
                    .map(|value| (key.to_owned(), value.clone()))
            }));
        };
        let default_proxy = {
            let defaults = defaults.read().unwrap();
            extend_selected(&defaults);
            defaults.contains_key(keys::OPTION_PROXY_URL)
        };
        let stored_proxy = {
            let config = config.read().unwrap();
            extend_selected(&config.options);
            config.socks.is_some()
        };
        let overwrite_proxy = {
            let overwrites = overwrites.read().unwrap();
            extend_selected(&overwrites);
            overwrites.contains_key(keys::OPTION_PROXY_URL)
        };
        (selected, default_proxy || stored_proxy || overwrite_proxy)
    }

    /// Keep selected keys explicit in the writable map, including their absence.
    pub fn get_options_with_explicit_keys(keys: &[&str]) -> HashMap<String, String> {
        let mut options = DEFAULT_SETTINGS.read().unwrap().clone();
        let current = CONFIG2.read().unwrap();
        options.extend(current.options.clone());
        options.extend(OVERWRITE_SETTINGS.read().unwrap().clone());
        current.preserve_keys(&mut options, keys);
        options
    }

    #[inline]
    fn purify_options(v: &mut HashMap<String, String>) {
        v.retain(|k, v| is_option_can_save(&OVERWRITE_SETTINGS, k, &DEFAULT_SETTINGS, v));
    }

    pub fn set_options(mut v: HashMap<String, String>) {
        Self::purify_options(&mut v);
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut config = CONFIG2.write().unwrap();
        if config.options == v {
            return;
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::stored(&config, None);
        config.options = v;
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_stored(&config);
        }
        config.store();
    }

    /// Replaces the options while keeping each preserved key's stored value or absence.
    pub fn set_options_preserving_keys(
        mut options: HashMap<String, String>,
        preserved_keys: &[&str],
    ) {
        Self::purify_options(&mut options);
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut current = CONFIG2.write().unwrap();
        current.preserve_keys(&mut options, preserved_keys);
        if current.options != options {
            #[cfg(feature = "transport-v1")]
            let authority = authority::Mutation::stored(&current, None);
            current.options = options;
            #[cfg(feature = "transport-v1")]
            {
                _authority_wake = authority.finish_stored(&current);
            }
            current.store();
        }
    }

    pub fn set_options_preserving_stored_keys(
        mut options: HashMap<String, String>,
        preserved_keys: &[&str],
        stored_keys: &[&str],
    ) -> crate::ResultType<()> {
        Self::purify_options(&mut options);
        Config2::update_with_stored_keys(stored_keys, |current| {
            current.preserve_keys(&mut options, preserved_keys);
            current.preserve_keys(&mut options, stored_keys);
            Config2 { options, ..current.clone() }
        })?;
        Ok(())
    }

    pub fn get_option(k: &str) -> String {
        get_or(
            &OVERWRITE_SETTINGS,
            &CONFIG2.read().unwrap().options,
            &DEFAULT_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    pub fn get_explicit_option(key: &str) -> Option<String> {
        CONFIG2.read().unwrap().options.get(key).cloned()
    }

    /// Refresh a cached option or its absence from disk using the usual Config2 initialization.
    pub fn reload_explicit_option(key: &str) -> crate::ResultType<()> {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut current = CONFIG2.write().unwrap();
        let mut raw: toml::Table = try_load_path(Config2::file())?;
        let value = match raw.remove("options") {
            Some(toml::Value::Table(mut options)) => options.remove(key),
            Some(_) => return Err(anyhow!("Invalid Config2 options")),
            None => None,
        };
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::stored(&current, Some(key));
        match value {
            Some(toml::Value::String(value)) => {
                current.options.insert(key.to_owned(), value);
            }
            Some(_) => return Err(anyhow!("Invalid Config2 option value")),
            None => {
                current.options.remove(key);
            }
        }
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_stored(&current);
        }
        Ok(())
    }

    /// Save an explicit option, including a value equal to a shipped default.
    pub fn set_explicit_option(
        key: &str,
        value: Option<String>,
        stored_keys: &[&str],
    ) -> crate::ResultType<()> {
        if OVERWRITE_SETTINGS.read().unwrap().contains_key(key) {
            return Ok(());
        }
        Config2::update_with_stored_keys(stored_keys, |current| {
            let mut updated = current.clone();
            if let Some(value) = value {
                updated.options.insert(key.to_owned(), value);
            } else {
                updated.options.remove(key);
            }
            updated
        })?;
        Ok(())
    }

    /// Update one Config2 option without serializing the other cached settings.
    pub fn write_explicit_option_leaf(key: &str, value: Option<&str>) -> crate::ResultType<()> {
        if OVERWRITE_SETTINGS.read().unwrap().contains_key(key) {
            return Err(anyhow!("Configuration option is fixed"));
        }
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut current = CONFIG2.write().unwrap();
        let path = Config2::file();
        let mut saved: toml::Table = try_load_path(path.clone())?;
        let changed = match (saved.get_mut("options"), value) {
            (Some(options), value) => {
                let options = options
                    .as_table_mut()
                    .ok_or_else(|| anyhow!("Invalid Config2 options"))?;
                match value {
                    Some(value) => {
                        if options.get(key).and_then(toml::Value::as_str) == Some(value) {
                            false
                        } else {
                            options.insert(key.to_owned(), toml::Value::String(value.to_owned()));
                            true
                        }
                    }
                    None => options.remove(key).is_some(),
                }
            }
            (None, Some(value)) => {
                let mut options = toml::Table::new();
                options.insert(key.to_owned(), toml::Value::String(value.to_owned()));
                saved.insert("options".into(), toml::Value::Table(options));
                true
            }
            (None, None) => false,
        };
        if changed {
            store_config2_table(&path, &saved)?;
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::stored(&current, Some(key));
        if let Some(value) = value {
            current.options.insert(key.to_owned(), value.to_owned());
        } else {
            current.options.remove(key);
        }
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_stored(&current);
        }
        Ok(())
    }

    pub fn get_bool_option(k: &str) -> bool {
        option2bool(k, &Self::get_option(k))
    }

    pub fn set_option(k: String, v: String) {
        if !is_option_can_save(&OVERWRITE_SETTINGS, &k, &DEFAULT_SETTINGS, &v) {
            #[cfg(feature = "transport-v1")]
            let _authority_wake;
            let mut config = CONFIG2.write().unwrap();
            #[cfg(feature = "transport-v1")]
            let authority = authority::Mutation::stored(&config, Some(&k));
            if config.options.remove(&k).is_some() {
                #[cfg(feature = "transport-v1")]
                {
                    _authority_wake = authority.finish_stored(&config);
                }
                config.store();
            }
            return;
        }
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut config = CONFIG2.write().unwrap();
        let v2 = if v.is_empty() { None } else { Some(&v) };
        if v2 != config.options.get(&k) {
            #[cfg(feature = "transport-v1")]
            let authority = authority::Mutation::stored(&config, Some(&k));
            if v2.is_none() {
                config.options.remove(&k);
            } else {
                config.options.insert(k, v);
            }
            #[cfg(feature = "transport-v1")]
            {
                _authority_wake = authority.finish_stored(&config);
            }
            config.store();
        }
    }

    pub fn update_id() {
        // to-do: how about if one ip register a lot of ids?
        let id = Self::get_id();
        let mut rng = rand::thread_rng();
        let new_id = rng.gen_range(1_000_000_000..2_000_000_000).to_string();
        Config::set_id(&new_id);
        log::info!("id updated from {} to {}", id, new_id);
    }

    /// Sets the local permanent password.
    ///
    /// Returns `true` when the password is accepted or already matches the effective
    /// preset password. Returns `false` when changing the password is disabled or
    /// the new password cannot be prepared for storage.
    pub fn set_permanent_password(password: &str) -> bool {
        if Self::is_disable_change_permanent_password() {
            return false;
        }
        let (preset_storage, preset_salt) = Self::get_preset_password_storage_and_salt();
        if preset_permanent_password_storage_matches_plain(&preset_storage, &preset_salt, password)
        {
            if CONFIG.read().unwrap().password.is_empty() {
                return true;
            }
        }

        let mut config = CONFIG.write().unwrap();

        let stored = if password.is_empty() {
            Some(String::new())
        } else {
            Self::compute_permanent_password_storage_for_update(&mut config, password)
        };
        let Some(stored) = stored else {
            log::error!("Failed to compute permanent password storage; refusing update");
            return false;
        };
        if stored == config.password {
            return true;
        }
        config.password = stored;
        config.store();
        true
    }

    fn compute_permanent_password_storage_for_update(
        config: &mut Config,
        password: &str,
    ) -> Option<String> {
        // Keep salt stable for user-initiated permanent password updates.
        // Salt should only change when service->user sync updates storage and salt as a pair.
        Self::ensure_permanent_password_salt(config);
        let h1 = compute_permanent_password_h1(password, &config.salt);
        encode_permanent_password_encrypted_storage_from_h1(&h1)
    }

    /// Returns the locally persisted permanent password storage and salt (NOT the hard/preset one).
    ///
    /// This function is side-effect free:
    /// - It does NOT call `get_salt()` (which may auto-generate salt).
    /// - It returns a consistent snapshot under a single lock.
    pub fn get_local_permanent_password_storage_and_salt() -> (String, String) {
        let config = CONFIG.read().unwrap();
        (config.password.clone(), config.salt.clone())
    }

    /// Persist permanent password storage and salt from service->user config sync.
    pub fn set_permanent_password_storage_for_sync(
        storage: &str,
        salt: &str,
    ) -> crate::ResultType<bool> {
        let mut config = CONFIG.write().unwrap();
        if !Self::apply_permanent_password_storage_for_sync(&mut config, storage, salt)? {
            return Ok(false);
        }

        config.store();
        Ok(true)
    }

    fn apply_permanent_password_storage_for_sync(
        config: &mut Config,
        storage: &str,
        salt: &str,
    ) -> Result<bool> {
        if storage.is_empty() {
            if config.password.is_empty() && (salt.is_empty() || config.salt == salt) {
                return Ok(false);
            }
            config.password.clear();
            if !salt.is_empty() {
                config.salt = salt.to_owned();
            }
            return Ok(true);
        }
        if salt.is_empty() {
            return Err(anyhow!(
                "Refusing to persist permanent password storage without salt"
            ));
        }
        if decode_permanent_password_h1_from_storage(storage).is_none() {
            log::error!("Rejecting non-current permanent password storage sync payload");
            return Err(anyhow!("Invalid permanent password storage sync payload"));
        }
        if config.password == storage && config.salt == salt {
            return Ok(false);
        }

        config.password = storage.to_owned();
        config.salt = salt.to_owned();
        Ok(true)
    }

    pub fn has_permanent_password() -> bool {
        let (local_storage, local_salt) = Self::get_local_permanent_password_storage_and_salt();
        if !local_storage.is_empty() {
            return local_permanent_password_storage_is_usable_for_auth(
                &local_storage,
                &local_salt,
            );
        }
        Self::has_usable_preset_password()
    }

    fn has_usable_preset_password() -> bool {
        let (preset_storage, preset_salt) = Self::get_preset_password_storage_and_salt();
        preset_permanent_password_storage_is_usable_for_auth(&preset_storage, &preset_salt)
    }

    pub fn is_using_preset_password() -> bool {
        let (local_storage, _) = Self::get_local_permanent_password_storage_and_salt();
        local_storage.is_empty() && Self::has_usable_preset_password()
    }

    pub fn get_preset_password_storage_and_salt() -> (String, String) {
        let hard_settings = HARD_SETTINGS.read().unwrap();
        let storage = hard_settings.get("password").cloned().unwrap_or_default();
        let salt = hard_settings.get("salt").cloned().unwrap_or_default();
        (storage, salt)
    }

    pub fn get_effective_permanent_password_salt() -> String {
        let (local_storage, local_salt) = Self::get_local_permanent_password_storage_and_salt();
        if !local_storage.is_empty() {
            if local_permanent_password_storage_is_usable_for_auth(&local_storage, &local_salt) {
                return Self::get_salt();
            }
            return String::new();
        }
        let (preset_storage, preset_salt) = Self::get_preset_password_storage_and_salt();
        if !preset_salt.is_empty() {
            if preset_permanent_password_storage_is_usable_for_auth(&preset_storage, &preset_salt) {
                return preset_salt;
            }
            return String::new();
        }
        Self::get_salt()
    }

    pub fn has_local_permanent_password() -> bool {
        let (local_storage, local_salt) = Self::get_local_permanent_password_storage_and_salt();
        local_permanent_password_storage_is_usable_for_auth(&local_storage, &local_salt)
    }

    // This shouldn't happen under normal circumstances because the salt
    // should be automatically generated when migrating to hash storage.
    // Actually, it is better to avoid calling set_salt at all.
    pub fn set_salt(salt: &str) {
        let mut config = CONFIG.write().unwrap();
        if salt == config.salt {
            return;
        }
        if !password_is_empty_or_not_hashed(&config.password) {
            if config.salt.is_empty() {
                log::warn!("Salt is empty but permanent password is hashed and salt is empty");
            } else {
                log::error!("Refusing to set salt because permanent password is hashed");
                return;
            }
        }
        config.salt = salt.into();
        config.store();
    }

    pub fn get_salt() -> String {
        let config = CONFIG.read().unwrap();
        let mut salt = config.salt.clone();
        if salt.is_empty() {
            drop(config);
            salt = Config::get_auto_password(DEFAULT_SALT_LEN);
            Config::set_salt(&salt);
        }
        salt
    }

    pub fn set_socks(socks: Option<Socks5Server>) {
        if OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .contains_key(keys::OPTION_PROXY_URL)
        {
            return;
        }

        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut config = CONFIG2.write().unwrap();
        if config.socks == socks {
            return;
        }
        if config.socks.is_none() {
            let equal_to_default = |key: &str, value: &str| {
                DEFAULT_SETTINGS
                    .read()
                    .unwrap()
                    .get(key)
                    .map_or(false, |x| *x == value)
            };
            let contains_url = DEFAULT_SETTINGS
                .read()
                .unwrap()
                .get(keys::OPTION_PROXY_URL)
                .is_some();
            let url = equal_to_default(
                keys::OPTION_PROXY_URL,
                &socks.clone().unwrap_or_default().proxy,
            );
            let username = equal_to_default(
                keys::OPTION_PROXY_USERNAME,
                &socks.clone().unwrap_or_default().username,
            );
            let password = equal_to_default(
                keys::OPTION_PROXY_PASSWORD,
                &socks.clone().unwrap_or_default().password,
            );
            if contains_url && url && username && password {
                return;
            }
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::stored(&config, None);
        config.socks = socks;
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_stored(&config);
        }
        config.store();
    }

    #[inline]
    fn get_socks_from_custom_client_advanced_settings(
        settings: &HashMap<String, String>,
    ) -> Option<Socks5Server> {
        let url = settings.get(keys::OPTION_PROXY_URL)?;
        Some(Socks5Server {
            proxy: url.to_owned(),
            username: settings
                .get(keys::OPTION_PROXY_USERNAME)
                .map(|x| x.to_string())
                .unwrap_or_default(),
            password: settings
                .get(keys::OPTION_PROXY_PASSWORD)
                .map(|x| x.to_string())
                .unwrap_or_default(),
        })
    }

    pub fn get_socks() -> Option<Socks5Server> {
        Self::get_socks_from_custom_client_advanced_settings(&OVERWRITE_SETTINGS.read().unwrap())
            .or(CONFIG2.read().unwrap().socks.clone())
            .or(Self::get_socks_from_custom_client_advanced_settings(
                &DEFAULT_SETTINGS.read().unwrap(),
            ))
    }

    #[inline]
    pub fn is_proxy() -> bool {
        Self::get_network_type() != NetworkType::Direct
    }

    pub fn get_network_type() -> NetworkType {
        if OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_PROXY_URL)
            .is_some()
        {
            return NetworkType::ProxySocks;
        }
        if CONFIG2.read().unwrap().socks.is_some() {
            return NetworkType::ProxySocks;
        }
        if DEFAULT_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_PROXY_URL)
            .is_some()
        {
            return NetworkType::ProxySocks;
        }
        NetworkType::Direct
    }

    pub fn get_unlock_pin() -> String {
        if Self::is_disable_unlock_pin() {
            return String::new();
        }
        CONFIG2.read().unwrap().unlock_pin.clone()
    }

    pub fn set_unlock_pin(pin: &str) {
        if Self::is_disable_unlock_pin() {
            return;
        }
        let mut config = CONFIG2.write().unwrap();
        if pin == config.unlock_pin {
            return;
        }
        config.unlock_pin = pin.to_string();
        config.store();
    }

    pub fn get() -> Config {
        return CONFIG.read().unwrap().clone();
    }

    pub fn set(cfg: Config) -> bool {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut lock = CONFIG.write().unwrap();
        if *lock == cfg {
            return false;
        }
        #[cfg(feature = "transport-v1")]
        let authority = authority::Mutation::host(&lock);
        *lock = cfg;
        #[cfg(feature = "transport-v1")]
        {
            _authority_wake = authority.finish_host(&lock);
        }
        lock.store();
        // Drop CONFIG lock before acquiring KEY_PAIR lock to avoid potential deadlock.
        #[cfg(target_os = "macos")]
        let new_key_pair = lock.key_pair.clone();
        drop(lock);
        #[cfg(target_os = "macos")]
        Self::invalidate_key_pair_cache_if_changed(&new_key_pair);
        true
    }

    /// Invalidate KEY_PAIR cache if it differs from the new key_pair.
    /// Use None to invalidate the cache instead of Some(key_pair).
    /// If we use Some with an empty key_pair, get_key_pair() would always return
    /// the empty key_pair from cache without regenerating.
    /// By clearing the cache, get_key_pair() will reload and regenerate if needed.
    #[cfg(target_os = "macos")]
    fn invalidate_key_pair_cache_if_changed(new_key_pair: &KeyPair) {
        #[cfg(feature = "transport-v1")]
        let _authority_wake;
        let mut key_pair_cache = KEY_PAIR.lock().unwrap();
        if let Some(cached) = key_pair_cache.as_ref() {
            if cached != new_key_pair {
                #[cfg(feature = "transport-v1")]
                let authority = authority::Mutation::cached(key_pair_cache.as_ref());
                *key_pair_cache = None;
                #[cfg(feature = "transport-v1")]
                {
                    _authority_wake = authority.finish_cached(key_pair_cache.as_ref());
                }
                log::info!("key pair cache invalidated");
            }
        }
    }

    fn with_extension(path: PathBuf) -> PathBuf {
        let ext = path.extension();
        if let Some(ext) = ext {
            let ext = format!("{}.toml", ext.to_string_lossy());
            path.with_extension(ext)
        } else {
            path.with_extension("toml")
        }
    }
}

const PEERS: &str = "peers";
static PEER_CONFIG_WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerDisplayOption {
    ViewStyle,
    ImageQuality,
    ShowRemoteCursor,
    CollapseToolbar,
    FollowRemoteCursor,
    FollowRemoteWindow,
    ZoomCursor,
    ShowQualityMonitor,
    ReverseMouseWheel,
    SwapLeftRightMouse,
    DisplaysAsIndividualWindows,
    UseAllMyDisplaysForTheRemoteSession,
    ScrollStyle,
    EdgeScrollEdgeThickness,
    TrackpadSpeed,
    CustomImageQuality,
    CustomFps,
    CodecPreference,
    I444,
    ViewOnly,
    DisableAudio,
    DisableClipboard,
    EnableFileCopyPaste,
    SyncInitClipboard,
    LockAfterSessionEnd,
    PrivacyMode,
    TerminalPersistent,
}

impl PeerDisplayOption {
    pub const ALL: [Self; 27] = [
        Self::ViewStyle,
        Self::ImageQuality,
        Self::ShowRemoteCursor,
        Self::CollapseToolbar,
        Self::FollowRemoteCursor,
        Self::FollowRemoteWindow,
        Self::ZoomCursor,
        Self::ShowQualityMonitor,
        Self::ReverseMouseWheel,
        Self::SwapLeftRightMouse,
        Self::DisplaysAsIndividualWindows,
        Self::UseAllMyDisplaysForTheRemoteSession,
        Self::ScrollStyle,
        Self::EdgeScrollEdgeThickness,
        Self::TrackpadSpeed,
        Self::CustomImageQuality,
        Self::CustomFps,
        Self::CodecPreference,
        Self::I444,
        Self::ViewOnly,
        Self::DisableAudio,
        Self::DisableClipboard,
        Self::EnableFileCopyPaste,
        Self::SyncInitClipboard,
        Self::LockAfterSessionEnd,
        Self::PrivacyMode,
        Self::TerminalPersistent,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::ViewStyle => keys::OPTION_VIEW_STYLE,
            Self::ImageQuality => keys::OPTION_IMAGE_QUALITY,
            Self::ShowRemoteCursor => "show_remote_cursor",
            Self::CollapseToolbar => keys::OPTION_COLLAPSE_TOOLBAR,
            Self::FollowRemoteCursor => "follow_remote_cursor",
            Self::FollowRemoteWindow => "follow_remote_window",
            Self::ZoomCursor => keys::OPTION_ZOOM_CURSOR,
            Self::ShowQualityMonitor => "show_quality_monitor",
            Self::ReverseMouseWheel => keys::OPTION_REVERSE_MOUSE_WHEEL,
            Self::SwapLeftRightMouse => keys::OPTION_SWAP_LEFT_RIGHT_MOUSE,
            Self::DisplaysAsIndividualWindows => keys::OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS,
            Self::UseAllMyDisplaysForTheRemoteSession => {
                keys::OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION
            }
            Self::ScrollStyle => keys::OPTION_SCROLL_STYLE,
            Self::EdgeScrollEdgeThickness => keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS,
            Self::TrackpadSpeed => keys::OPTION_TRACKPAD_SPEED,
            Self::CustomImageQuality => keys::OPTION_CUSTOM_IMAGE_QUALITY,
            Self::CustomFps => keys::OPTION_CUSTOM_FPS,
            Self::CodecPreference => keys::OPTION_CODEC_PREFERENCE,
            Self::I444 => keys::OPTION_I444,
            Self::ViewOnly => "view_only",
            Self::DisableAudio => "disable_audio",
            Self::DisableClipboard => "disable_clipboard",
            Self::EnableFileCopyPaste => keys::OPTION_ENABLE_FILE_COPY_PASTE,
            Self::SyncInitClipboard => "sync-init-clipboard",
            Self::LockAfterSessionEnd => "lock_after_session_end",
            Self::PrivacyMode => "privacy_mode",
            Self::TerminalPersistent => "terminal-persistent",
        }
    }

    pub fn is_session_restriction(self) -> bool {
        matches!(
            self,
            Self::ViewOnly
                | Self::DisableAudio
                | Self::DisableClipboard
                | Self::EnableFileCopyPaste
                | Self::SyncInitClipboard
                | Self::LockAfterSessionEnd
                | Self::PrivacyMode
                | Self::TerminalPersistent
        )
    }

    pub fn is_nested(self) -> bool {
        self.is_nested_toggle() || matches!(self, Self::CustomFps | Self::CodecPreference)
    }

    pub fn is_nested_toggle(self) -> bool {
        matches!(
            self,
            Self::CollapseToolbar | Self::ZoomCursor | Self::SwapLeftRightMouse | Self::I444
        )
    }

    pub fn video_number(self, value: &str) -> Option<i32> {
        let range = match self {
            Self::CustomImageQuality => 10.0..=4095.0,
            Self::CustomFps => 5.0..=120.0,
            _ => return None,
        };
        let number: f64 = value.parse().ok()?;
        (range.contains(&number) && number.fract() == 0.0).then_some(number as i32)
    }

    fn peer_key(self) -> &'static str {
        match self {
            Self::EdgeScrollEdgeThickness => "edge_scroll_edge_thickness",
            _ => self.key(),
        }
    }

    fn peer_value(self, table: &toml::Table) -> Result<Option<&toml::Value>> {
        let value = if self.is_nested() {
            match table.get("options") {
                Some(toml::Value::Table(options)) => options.get(self.peer_key()),
                Some(_) => return Err(anyhow!("Invalid stored peer options")),
                None => None,
            }
        } else {
            table.get(self.peer_key())
        };
        if value.is_some_and(|value| match self {
            Self::ShowRemoteCursor
            | Self::FollowRemoteCursor
            | Self::FollowRemoteWindow
            | Self::ShowQualityMonitor => !value.is_bool(),
            Self::EdgeScrollEdgeThickness | Self::TrackpadSpeed => !value.is_integer(),
            Self::CustomImageQuality => !value.is_array(),
            option if option.is_session_restriction() => !value.is_bool(),
            _ => !value.is_str(),
        }) {
            return Err(anyhow!("Invalid stored display option {}", self.key()));
        }
        Ok(value)
    }

    fn explicit_seed(self) -> Option<toml::Value> {
        let fixed = OVERWRITE_DISPLAY_SETTINGS
            .read()
            .unwrap()
            .get(self.key())
            .cloned();
        let is_fixed = fixed.is_some();
        let value = match fixed {
            Some(value) => Some(value),
            None => match UserDefaultConfig::explicit_user_default_option(self.key()) {
                Ok(value) => value,
                Err(err) => {
                    crate::throttled_log!(
                        CONFIG_STORE_LOG_INTERVAL,
                        warn,
                        "Failed to read initial peer display preference {}: {err}",
                        self.key()
                    );
                    None
                }
            },
        };
        let value = value?;
        match self {
            // Generic defaults use Y/N, while a peer's nested toggles use presence.
            Self::CollapseToolbar | Self::ZoomCursor | Self::SwapLeftRightMouse => {
                match value.as_str() {
                    "Y" => Some("Y".into()),
                    "N" | "" => Some("".into()),
                    _ => None,
                }
            }
            Self::FollowRemoteCursor | Self::FollowRemoteWindow | Self::ShowQualityMonitor => {
                match value.as_str() {
                    "Y" => Some(true.into()),
                    "N" => Some(false.into()),
                    "" if is_fixed => Some(false.into()),
                    _ => None,
                }
            }
            Self::ReverseMouseWheel
            | Self::DisplaysAsIndividualWindows
            | Self::UseAllMyDisplaysForTheRemoteSession => {
                if is_fixed && value.is_empty() {
                    Some("N".into())
                } else {
                    matches!(value.as_str(), "Y" | "N").then(|| value.into())
                }
            }
            Self::ScrollStyle => matches!(value.as_str(), "scrollauto" | "scrollbar" | "scrolledge")
                .then(|| value.into()),
            Self::EdgeScrollEdgeThickness => value
                .parse::<i64>()
                .ok()
                .filter(|v| (20..=150).contains(v))
                .map(toml::Value::Integer),
            Self::TrackpadSpeed => value
                .parse::<i64>()
                .ok()
                .filter(|v| (10..=1000).contains(v))
                .map(toml::Value::Integer),
            Self::CustomImageQuality => self
                .video_number(&value)
                .map(|number| toml::Value::Array(vec![i64::from(number).into()])),
            Self::CustomFps => self.video_number(&value).map(|number| number.to_string().into()),
            Self::CodecPreference => matches!(
                value.as_str(), "auto" | "vp8" | "vp9" | "av1" | "h264" | "h265"
            )
            .then(|| value.into()),
            Self::I444 => matches!(value.as_str(), "Y" | "N" | "").then(|| value.into()),
            Self::ViewStyle | Self::ImageQuality | Self::ShowRemoteCursor => None,
            _ => match value.as_str() {
                "Y" => Some(true.into()),
                "N" | "" => Some(false.into()),
                _ if is_fixed => Some(false.into()),
                _ => None,
            },
        }
    }
}

struct PeerDisplaySave<'a> {
    preserve: &'a [PeerDisplayOption],
    explicit_seeds: &'a [PeerDisplayOption],
}

#[cfg(feature = "transport-v1")]
#[must_use]
pub struct PreparedPeerReplace {
    _writer: std::sync::MutexGuard<'static, ()>,
    staged: Option<PathBuf>,
    rename: Option<(PathBuf, PathBuf)>,
    receipt: Option<blocking::Task<std::io::Result<()>>>,
}

#[cfg(feature = "transport-v1")]
impl PreparedPeerReplace {
    fn stage(
        writer: std::sync::MutexGuard<'static, ()>,
        target: PathBuf,
        config: impl serde::Serialize,
    ) -> Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let data = toml::to_string_pretty(&config)?;
        let parent = target.parent().ok_or_else(|| anyhow!("Invalid peer config path"))?;
        fs::create_dir_all(parent)?;
        let staged = target.with_extension(format!("{}.tmp", crate::uuid::Uuid::new_v4().simple()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&staged)?;
        let prepared = Self {
            _writer: writer,
            staged: Some(staged.clone()),
            rename: Some((staged, target)),
            receipt: None,
        };
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let written = file.write_all(data.as_bytes()).and_then(|()| file.sync_all());
        drop(file);
        written?;
        Ok(prepared)
    }

    pub fn submit_replace(&mut self) {
        if let Some((staged, target)) = self.rename.take() {
            self.receipt = Some(blocking::unblock(move || fs::rename(staged, target)));
        }
    }

    pub fn finish(mut self) -> Result<()> {
        let receipt = self.receipt.take().ok_or_else(|| anyhow!("Peer replacement was not submitted"))?;
        self.wait_for_replace(receipt)?;
        Ok(())
    }

    fn wait_for_replace(&mut self, receipt: blocking::Task<std::io::Result<()>>) -> std::io::Result<()> {
        // Keep the shared writer until the independent filesystem executor completes.
        futures::executor::block_on(receipt)?;
        self.staged = None;
        Ok(())
    }
}

#[cfg(feature = "transport-v1")]
impl Drop for PreparedPeerReplace {
    fn drop(&mut self) {
        if let Some(receipt) = self.receipt.take() {
            if let Err(error) = self.wait_for_replace(receipt) {
                log::warn!("Could not finish peer config replacement: {error}");
            }
        }
        if let Some(staged) = self.staged.take() {
            if let Err(error) = fs::remove_file(staged) {
                log::warn!("Could not remove staged peer config: {error}");
            }
        }
    }
}

impl PeerConfig {
    pub fn load(id: &str) -> PeerConfig {
        let _lock = CONFIG.read().unwrap();
        match confy::load_path(Self::path(id)) {
            Ok(config) => {
                let mut config: PeerConfig = config;
                let mut store = false;
                let (password, _, store2) =
                    decrypt_vec_or_original(&config.password, PASSWORD_ENC_VERSION);
                config.password = password;
                store = store || store2;
                for opt in ["rdp_password", "os-username", "os-password"] {
                    if let Some(v) = config.options.get_mut(opt) {
                        let (encrypted, _, store2) =
                            decrypt_str_or_original(v, PASSWORD_ENC_VERSION);
                        *v = encrypted;
                        store = store || store2;
                    }
                }
                if store {
                    if let Err(err) = config.store_(id, Some(PeerDisplaySave {
                        preserve: &PeerDisplayOption::ALL,
                        explicit_seeds: &[],
                    })) {
                        crate::throttled_log!(
                            CONFIG_STORE_LOG_INTERVAL,
                            error,
                            "Failed to repair peer config '{}': {}",
                            id,
                            err
                        );
                    }
                }
                // Credentials must not reach general-purpose peer settings or UI data.
                config.trusted_device_v2.clear();
                config
            }
            Err(err) => {
                if let confy::ConfyError::GeneralLoadError(err) = &err {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        return Default::default();
                    }
                }
                log::error!("Failed to load peer config '{}': {}", id, err);
                Default::default()
            }
        }
    }

    pub fn store(&self, id: &str) {
        let _lock = CONFIG.read().unwrap();
        if let Err(err) = self.store_(id, None) {
            crate::throttled_log!(
                CONFIG_STORE_LOG_INTERVAL,
                error,
                "Failed to read peer config '{}'; skipping save: {}",
                id,
                err
            );
        }
    }

    pub fn explicit_display_option(id: &str, option: PeerDisplayOption) -> Result<Option<String>> {
        let _lock = PEER_CONFIG_WRITE_LOCK.lock().unwrap();
        let stored = try_load_path(Self::path(id))?;
        Ok(match option.peer_value(&stored)? {
            Some(toml::Value::String(value)) if option == PeerDisplayOption::I444 => {
                match value.as_str() {
                    "Y" => Some("Y".to_owned()),
                    "N" | "" => Some("N".to_owned()),
                    _ => None,
                }
            }
            Some(toml::Value::String(value)) if option.is_nested_toggle() => {
                Some(if value.is_empty() { "N" } else { "Y" }.to_owned())
            }
            Some(toml::Value::String(value)) if !value.is_empty() => Some(value.clone()),
            Some(toml::Value::Boolean(value)) => Some(if *value { "Y" } else { "N" }.to_owned()),
            Some(toml::Value::Integer(value)) => Some(value.to_string()),
            Some(toml::Value::Array(values)) if option == PeerDisplayOption::CustomImageQuality => {
                match values.as_slice() {
                    [value] => value
                        .as_integer()
                        .filter(|value| (10..=0xFFF).contains(value))
                        .map(|value| value.to_string()),
                    _ => None,
                }
            }
            _ => None,
        })
    }

    pub fn store_preserving_display(&self, id: &str, preserve: &[PeerDisplayOption]) -> Result<()> {
        self.store_preserving_display_with_explicit_seeds(id, preserve, &[])
    }

    pub fn store_preserving_display_with_explicit_seeds(
        &self,
        id: &str,
        preserve: &[PeerDisplayOption],
        explicit_seeds: &[PeerDisplayOption],
    ) -> Result<()> {
        let _lock = CONFIG.read().unwrap();
        self.store_(id, Some(PeerDisplaySave { preserve, explicit_seeds }))
    }

    fn store_(&self, id: &str, display: Option<PeerDisplaySave<'_>>) -> Result<()> {
        let mut config = self.clone();
        config.password =
            encrypt_vec_or_original(&config.password, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        for opt in ["rdp_password", "os-username", "os-password"] {
            if let Some(v) = config.options.get_mut(opt) {
                *v = encrypt_str_or_original(v, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN)
            }
        }
        let _lock = PEER_CONFIG_WRITE_LOCK.lock().unwrap();
        let path = Self::path(id);
        // A stale settings snapshot must not overwrite a newly issued credential.
        if let Some(display) = display {
            let stored = Self::read_display_config(&path)?;
            config.trusted_device_v2 = match stored.as_ref().and_then(|table| table.get("trusted_device_v2")) {
                Some(toml::Value::String(value)) => value.clone(),
                Some(_) => return Err(anyhow!("Invalid stored peer credential")),
                None => String::new(),
            };
            Self::store_display_config(path, config, stored.as_ref(), display)?;
        } else {
            config.trusted_device_v2 =
                try_load_path_for_store::<Self>(path.clone())?.trusted_device_v2;
            if let Err(err) = store_path(path, config) {
                log::error!("Failed to store config: {}", err);
            }
        }
        NEW_STORED_PEER_CONFIG.lock().unwrap().insert(id.to_owned());
        Ok(())
    }

    fn read_display_config(path: &std::path::Path) -> Result<Option<toml::Table>> {
        match confy::load_path(path) {
            Ok(table) => Ok(Some(table)),
            Err(confy::ConfyError::GeneralLoadError(err))
                if err.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(confy::ConfyError::BadTomlData(_)) => Err(anyhow!("Invalid peer configuration file")),
            Err(err) => Err(err.into()),
        }
    }

    fn store_display_config(
        path: PathBuf,
        config: Self,
        stored: Option<&toml::Table>,
        display: PeerDisplaySave<'_>,
    ) -> Result<()> {
        store_path(path, Self::display_config_value(config, stored, display)?)
    }

    fn display_config_value(
        config: Self,
        stored: Option<&toml::Table>,
        display: PeerDisplaySave<'_>,
    ) -> Result<toml::Value> {
        let mut outgoing = toml::Value::try_from(config)?;
        let table = outgoing
            .as_table_mut()
            .ok_or_else(|| anyhow!("Invalid serialized peer configuration"))?;
        if let Some(stored) =
            stored.filter(|_| display.preserve.contains(&PeerDisplayOption::PrivacyMode))
        {
            const IMPL_KEY: &str = "privacy-mode-impl-key";
            let implementation = stored
                .get("options")
                .and_then(toml::Value::as_table)
                .and_then(|options| options.get(IMPL_KEY));
            if let Some(value) = implementation {
                table
                    .entry("options")
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                    .as_table_mut()
                    .ok_or_else(|| anyhow!("Invalid serialized peer options"))?
                    .insert(IMPL_KEY.to_owned(), value.clone());
            } else if let Some(options) = table.get_mut("options").and_then(toml::Value::as_table_mut) {
                options.remove(IMPL_KEY);
            }
        }
        for &option in display.preserve {
            let value = match stored {
                Some(stored) => option.peer_value(stored)?.cloned(),
                None if option.is_nested() => match option.explicit_seed() {
                    Some(seed) => Some(seed),
                    // A shipped fallback must still yield to a managed default.
                    None if display.explicit_seeds.contains(&option) => None,
                    None => option
                        .peer_value(table)?
                        .filter(|value| value.as_str().is_some_and(|value| !value.is_empty()))
                        .cloned(),
                },
                None => match option {
                    PeerDisplayOption::ViewStyle
                    | PeerDisplayOption::ImageQuality
                    | PeerDisplayOption::ShowRemoteCursor => None,
                    _ if display.explicit_seeds.contains(&option) => option.explicit_seed(),
                    _ => option.peer_value(table)?.cloned(),
                },
            };
            let destination = if option.is_nested() {
                if value.is_none() && !table.contains_key("options") {
                    continue;
                }
                table
                    .entry("options")
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                    .as_table_mut()
                    .ok_or_else(|| anyhow!("Invalid serialized peer options"))?
            } else {
                &mut *table
            };
            match value {
                Some(value) => {
                    destination.insert(option.peer_key().to_owned(), value);
                }
                None => {
                    destination.remove(option.peer_key());
                }
            }
        }
        Ok(outgoing)
    }

    #[cfg(feature = "transport-v1")]
    pub fn prepare_recent_update(
        id: &str,
        display_plan: Option<(&[PeerDisplayOption], &[PeerDisplayOption])>,
        edit: impl FnOnce(&mut Self),
    ) -> Result<(PreparedPeerReplace, Self)> {
        let _config = CONFIG.read().unwrap();
        let writer = PEER_CONFIG_WRITE_LOCK.lock().unwrap();
        let path = Self::path(id);
        let stored = Self::read_display_config(&path)?;
        let mut config = Self::from_peer_table(stored.as_ref())?;
        let credential = std::mem::take(&mut config.trusted_device_v2);
        config.password = decrypt_vec_or_original(&config.password, PASSWORD_ENC_VERSION).0;
        for key in ["rdp_password", "os-username", "os-password"] {
            if let Some(value) = config.options.get_mut(key) {
                *value = decrypt_str_or_original(value, PASSWORD_ENC_VERSION).0;
            }
        }
        edit(&mut config);
        config.trusted_device_v2.clear();

        let mut outgoing = config.clone();
        outgoing.trusted_device_v2 = credential;
        outgoing.password =
            encrypt_vec_or_original(&outgoing.password, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        for key in ["rdp_password", "os-username", "os-password"] {
            if let Some(value) = outgoing.options.get_mut(key) {
                *value = encrypt_str_or_original(value, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
            }
        }
        let replacement = match display_plan {
            Some((preserve, explicit_seeds)) => PreparedPeerReplace::stage(
                writer,
                path,
                Self::display_config_value(
                    outgoing,
                    stored.as_ref(),
                    PeerDisplaySave { preserve, explicit_seeds },
                )?,
            )?,
            None => PreparedPeerReplace::stage(writer, path, outgoing)?,
        };
        Ok((replacement, config))
    }

    #[cfg(feature = "transport-v1")]
    pub fn prepare_trusted_device(
        id: &str,
        ciphertext: String,
        info: PeerInfoSerde,
        explicit_seeds: &[PeerDisplayOption],
    ) -> Result<PreparedPeerReplace> {
        let writer = PEER_CONFIG_WRITE_LOCK.lock().unwrap();
        let path = Self::path(id);
        let stored = Self::read_display_config(&path)?;
        let mut config = Self::from_peer_table(stored.as_ref())?;
        config.trusted_device_v2 = ciphertext;
        config.info = info;
        let outgoing = Self::display_config_value(config, stored.as_ref(), PeerDisplaySave {
            preserve: &PeerDisplayOption::ALL,
            explicit_seeds,
        })?;
        PreparedPeerReplace::stage(writer, path, outgoing)
    }

    #[cfg(feature = "transport-v1")]
    fn from_peer_table(stored: Option<&toml::Table>) -> Result<Self> {
        match stored {
            Some(table) => toml::Value::Table(table.clone())
                .try_into::<Self>()
                .map_err(|_| anyhow!("Invalid peer configuration file")),
            None => Ok(Self::default()),
        }
    }

    pub fn get_trusted_device_v2(id: &str) -> crate::ResultType<String> {
        let _lock = PEER_CONFIG_WRITE_LOCK.lock().unwrap();
        let config: Self = try_load_path(Self::path(id))?;
        Ok(config.trusted_device_v2)
    }

    pub fn set_trusted_device_v2(
        id: &str,
        value: String,
        info: PeerInfoSerde,
    ) -> crate::ResultType<()> {
        Self::set_trusted_device_v2_with_explicit_display_seeds(id, value, info, &[])
    }

    pub fn set_trusted_device_v2_with_explicit_display_seeds(
        id: &str,
        value: String,
        info: PeerInfoSerde,
        explicit_seeds: &[PeerDisplayOption],
    ) -> crate::ResultType<()> {
        let _lock = PEER_CONFIG_WRITE_LOCK.lock().unwrap();
        let path = Self::path(id);
        let stored = Self::read_display_config(&path)?;
        let mut config = match &stored {
            Some(table) => toml::Value::Table(table.clone())
                .try_into::<Self>()
                .map_err(|_| anyhow!("Invalid peer configuration file"))?,
            None => Self::default(),
        };
        config.trusted_device_v2 = value;
        config.info = info;
        Self::store_display_config(path, config, stored.as_ref(), PeerDisplaySave {
            preserve: &PeerDisplayOption::ALL,
            explicit_seeds,
        })
    }

    pub fn remove(id: &str) {
        let _lock = PEER_CONFIG_WRITE_LOCK.lock().unwrap();
        fs::remove_file(Self::path(id)).ok();
    }

    fn path(id: &str) -> PathBuf {
        //If the id contains invalid chars, encode it
        let forbidden_paths = Regex::new(r".*[<>:/\\|\?\*].*");
        let path: PathBuf;
        if let Ok(forbidden_paths) = forbidden_paths {
            let id_encoded = if forbidden_paths.is_match(id) {
                "base64_".to_string() + base64::encode(id, base64::Variant::Original).as_str()
            } else {
                id.to_string()
            };
            path = [PEERS, id_encoded.as_str()].iter().collect();
        } else {
            log::warn!("Regex create failed: {:?}", forbidden_paths.err());
            // fallback for failing to create this regex.
            path = [PEERS, id.replace(":", "_").as_str()].iter().collect();
        }
        Config::with_extension(Config::path(path))
    }

    // The number of peers to load in the first round when showing the peers card list in the main window.
    // When there're too many peers, loading all of them at once will take a long time.
    // We can load them in two rouds, the first round loads the first 100 peers, and the second round loads the rest.
    // Then the UI will show the first 100 peers first, and the rest will be loaded and shown later.
    pub const BATCH_LOADING_COUNT: usize = 100;

    pub fn get_vec_id_modified_time_path(
        id_filters: &Option<Vec<String>>,
    ) -> Vec<(String, SystemTime, PathBuf)> {
        if let Ok(peers) = Config::path(PEERS).read_dir() {
            let mut vec_id_modified_time_path = peers
                .into_iter()
                .filter_map(|res| match res {
                    Ok(res) => {
                        let p = res.path();
                        if p.is_file()
                            && p.extension().map(|p| p.to_str().unwrap_or("")) == Some("toml")
                        {
                            Some(p)
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .map(|p| {
                    let id = p
                        .file_stem()
                        .map(|p| p.to_str().unwrap_or(""))
                        .unwrap_or("")
                        .to_owned();

                    let id_decoded_string = if id.starts_with("base64_") && id.len() != 7 {
                        let id_decoded =
                            base64::decode(&id[7..], base64::Variant::Original).unwrap_or_default();
                        String::from_utf8_lossy(&id_decoded).as_ref().to_owned()
                    } else {
                        id
                    };
                    (id_decoded_string, p)
                })
                .filter(|(id, _)| {
                    let Some(filters) = id_filters else {
                        return true;
                    };
                    filters.contains(id)
                })
                .map(|(id, p)| {
                    let t = crate::get_modified_time(&p);
                    (id, t, p)
                })
                .collect::<Vec<_>>();
            vec_id_modified_time_path.sort_unstable_by(|a, b| b.1.cmp(&a.1));
            vec_id_modified_time_path
        } else {
            vec![]
        }
    }

    #[inline]
    async fn preload_file_async(path: PathBuf) {
        let _ = tokio::fs::File::open(path).await;
    }

    #[tokio::main(flavor = "current_thread")]
    async fn preload_peers_async() {
        let now = std::time::Instant::now();
        let vec_id_modified_time_path = Self::get_vec_id_modified_time_path(&None);
        let total_count = vec_id_modified_time_path.len();
        let mut futs = vec![];
        for (_, _, path) in vec_id_modified_time_path.into_iter() {
            futs.push(Self::preload_file_async(path));
            if futs.len() >= Self::BATCH_LOADING_COUNT {
                let first_load_start = std::time::Instant::now();
                futures::future::join_all(futs).await;
                if first_load_start.elapsed().as_millis() < 10 {
                    // No need to preload the rest if the first load is fast.
                    return;
                }
                futs = vec![];
            }
        }
        if !futs.is_empty() {
            futures::future::join_all(futs).await;
        }
        log::info!(
            "Preload peers done in {:?}, batch_count: {}, total: {}",
            now.elapsed(),
            Self::BATCH_LOADING_COUNT,
            total_count
        );
    }

    // We have to preload all peers in a background thread.
    // Because we find that opening files the first time after the system (Windows) booting will be very slow, up to 200~400ms.
    // The reason is that the Windows has "Microsoft Defender Antivirus Service" running in the background, which will scan the file when it's opened the first time.
    // So we have to preload all peers in a background thread to avoid the delay when opening the file the first time.
    // We can temporarily stop "Microsoft Defender Antivirus Service" or add the fold to the white list, to verify this. But don't do this in the release version.
    pub fn preload_peers() {
        std::thread::spawn(|| {
            Self::preload_peers_async();
        });
    }

    pub fn peers(id_filters: Option<Vec<String>>) -> Vec<(String, SystemTime, PeerConfig)> {
        let vec_id_modified_time_path = Self::get_vec_id_modified_time_path(&id_filters);
        Self::batch_peers(
            &vec_id_modified_time_path,
            0,
            Some(vec_id_modified_time_path.len()),
        )
        .0
    }

    pub fn batch_peers(
        all: &Vec<(String, SystemTime, PathBuf)>,
        from: usize,
        to: Option<usize>,
    ) -> (Vec<(String, SystemTime, PeerConfig)>, usize) {
        if from >= all.len() {
            return (vec![], 0);
        }

        let to = match to {
            Some(to) => to.min(all.len()),
            None => (from + Self::BATCH_LOADING_COUNT).min(all.len()),
        };

        // to <= from is unexpected, but we can just return an empty vec in this case.
        if to <= from {
            return (vec![], from);
        }

        let peers: Vec<_> = all[from..to]
            .iter()
            .map(|(id, t, p)| {
                let c = PeerConfig::load(&id);
                if c.info.platform.is_empty() {
                    fs::remove_file(p).ok();
                }
                (id.clone(), t.clone(), c)
            })
            .filter(|p| !p.2.info.platform.is_empty())
            .collect();
        (peers, to)
    }

    pub fn exists(id: &str) -> bool {
        Self::path(id).exists()
    }

    serde_field_string!(
        default_view_style,
        deserialize_view_style,
        UserDefaultConfig::read(keys::OPTION_VIEW_STYLE)
    );
    serde_field_string!(
        default_keyboard_mode,
        deserialize_keyboard_mode,
        if cfg!(any(target_os = "android", target_os = "ios")) {
            // Mobile clients cannot encode physical keyboard events in Legacy mode.
            // The `keyboard-mode` display setting is unsupported on mobile controllers.
            String::new()
        } else {
            UserDefaultConfig::read(keys::OPTION_KEYBOARD_MODE)
        }
    );
    serde_field_string!(
        default_scroll_style,
        deserialize_scroll_style,
        UserDefaultConfig::read(keys::OPTION_SCROLL_STYLE)
    );
    serde_field_string!(
        default_image_quality,
        deserialize_image_quality,
        UserDefaultConfig::read(keys::OPTION_IMAGE_QUALITY)
    );
    serde_field_string!(
        default_reverse_mouse_wheel,
        deserialize_reverse_mouse_wheel,
        UserDefaultConfig::read(keys::OPTION_REVERSE_MOUSE_WHEEL)
    );
    serde_field_string!(
        default_displays_as_individual_windows,
        deserialize_displays_as_individual_windows,
        UserDefaultConfig::read(keys::OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS)
    );
    serde_field_string!(
        default_use_all_my_displays_for_the_remote_session,
        deserialize_use_all_my_displays_for_the_remote_session,
        UserDefaultConfig::read(keys::OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION)
    );

    fn default_custom_image_quality() -> Vec<i32> {
        let f: f64 = UserDefaultConfig::read(keys::OPTION_CUSTOM_IMAGE_QUALITY)
            .parse()
            .unwrap_or(50.0);
        vec![f as _]
    }

    fn deserialize_custom_image_quality<'de, D>(deserializer: D) -> Result<Vec<i32>, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: Vec<i32> = de::Deserialize::deserialize(deserializer)?;
        if v.len() == 1 && v[0] >= 10 && v[0] <= 0xFFF {
            Ok(v)
        } else {
            Ok(Self::default_custom_image_quality())
        }
    }

    fn default_options() -> HashMap<String, String> {
        let mut mp: HashMap<String, String> = Default::default();
        let _ = [
            keys::OPTION_CODEC_PREFERENCE,
            keys::OPTION_CUSTOM_FPS,
            keys::OPTION_ZOOM_CURSOR,
            keys::OPTION_I444,
            keys::OPTION_SWAP_LEFT_RIGHT_MOUSE,
            keys::OPTION_COLLAPSE_TOOLBAR,
        ]
        .map(|key| {
            mp.insert(key.to_owned(), UserDefaultConfig::read(key));
        });
        mp
    }

    fn default_trackpad_speed() -> i32 {
        UserDefaultConfig::read(keys::OPTION_TRACKPAD_SPEED)
            .parse()
            .unwrap_or(100)
    }

    fn deserialize_trackpad_speed<'de, D>(deserializer: D) -> Result<i32, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: i32 = de::Deserialize::deserialize(deserializer)?;
        if v >= 10 && v <= 1000 {
            Ok(v)
        } else {
            Ok(Self::default_trackpad_speed())
        }
    }

    fn default_edge_scroll_edge_thickness() -> i32 {
        UserDefaultConfig::read(keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS)
            .parse()
            .unwrap_or(100)
    }

    fn deserialize_edge_scroll_edge_thickness<'de, D>(deserializer: D) -> Result<i32, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: i32 = de::Deserialize::deserialize(deserializer)?;
        if v >= 20 && v <= 150 {
            Ok(v)
        } else {
            Ok(Self::default_edge_scroll_edge_thickness())
        }
    }
}

serde_field_bool!(
    ShowRemoteCursor,
    "show_remote_cursor",
    default_show_remote_cursor,
    "ShowRemoteCursor::default_show_remote_cursor"
);
serde_field_bool!(
    FollowRemoteCursor,
    "follow_remote_cursor",
    default_follow_remote_cursor,
    "FollowRemoteCursor::default_follow_remote_cursor"
);

serde_field_bool!(
    FollowRemoteWindow,
    "follow_remote_window",
    default_follow_remote_window,
    "FollowRemoteWindow::default_follow_remote_window"
);
serde_field_bool!(
    ShowQualityMonitor,
    "show_quality_monitor",
    default_show_quality_monitor,
    "ShowQualityMonitor::default_show_quality_monitor"
);
serde_field_bool!(
    DisableAudio,
    "disable_audio",
    default_disable_audio,
    "DisableAudio::default_disable_audio"
);
serde_field_bool!(
    EnableFileCopyPaste,
    "enable-file-copy-paste",
    default_enable_file_copy_paste,
    "EnableFileCopyPaste::default_enable_file_copy_paste"
);
serde_field_bool!(
    DisableClipboard,
    "disable_clipboard",
    default_disable_clipboard,
    "DisableClipboard::default_disable_clipboard"
);
serde_field_bool!(
    LockAfterSessionEnd,
    "lock_after_session_end",
    default_lock_after_session_end,
    "LockAfterSessionEnd::default_lock_after_session_end"
);
serde_field_bool!(
    TerminalPersistent,
    "terminal-persistent",
    default_terminal_persistent,
    "TerminalPersistent::default_terminal_persistent"
);
serde_field_bool!(
    PrivacyMode,
    "privacy_mode",
    default_privacy_mode,
    "PrivacyMode::default_privacy_mode"
);

serde_field_bool!(
    AllowSwapKey,
    "allow_swap_key",
    default_allow_swap_key,
    "AllowSwapKey::default_allow_swap_key"
);

serde_field_bool!(
    ViewOnly,
    "view_only",
    default_view_only,
    "ViewOnly::default_view_only"
);

serde_field_bool!(
    ShowMyCursor,
    "show_my_cursor",
    default_show_my_cursor,
    "ShowMyCursor::default_show_my_cursor"
);

serde_field_bool!(
    SyncInitClipboard,
    "sync-init-clipboard",
    default_sync_init_clipboard,
    "SyncInitClipboard::default_sync_init_clipboard"
);

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct LocalConfig {
    #[serde(default, deserialize_with = "deserialize_string")]
    remote_id: String, // latest used one
    #[serde(default, deserialize_with = "deserialize_string")]
    kb_layout_type: String,
    #[serde(default, deserialize_with = "deserialize_size")]
    size: Size,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub fav: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    options: HashMap<String, String>,
    // Various data for flutter ui
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    ui_flutter: HashMap<String, String>,
}

impl LocalConfig {
    fn load() -> LocalConfig {
        Config::load_::<LocalConfig>("_local")
    }

    fn store(&self) {
        Config::store_(self, "_local");
    }

    pub fn get_kb_layout_type() -> String {
        LOCAL_CONFIG.read().unwrap().kb_layout_type.clone()
    }

    pub fn set_kb_layout_type(kb_layout_type: String) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        config.kb_layout_type = kb_layout_type;
        config.store();
    }

    pub fn get_size() -> Size {
        LOCAL_CONFIG.read().unwrap().size
    }

    pub fn set_size(x: i32, y: i32, w: i32, h: i32) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        let size = (x, y, w, h);
        if size == config.size || size.2 < 300 || size.3 < 300 {
            return;
        }
        config.size = size;
        config.store();
    }

    pub fn set_remote_id(remote_id: &str) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        if remote_id == config.remote_id {
            return;
        }
        config.remote_id = remote_id.into();
        config.store();
    }

    pub fn get_remote_id() -> String {
        LOCAL_CONFIG.read().unwrap().remote_id.clone()
    }

    pub fn set_fav(fav: Vec<String>) {
        let mut lock = LOCAL_CONFIG.write().unwrap();
        if lock.fav == fav {
            return;
        }
        lock.fav = fav;
        lock.store();
    }

    pub fn get_fav() -> Vec<String> {
        LOCAL_CONFIG.read().unwrap().fav.clone()
    }

    pub fn get_option(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &LOCAL_CONFIG.read().unwrap().options,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    // Usually get_option should be used.
    pub fn get_option_from_file(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &Self::load().options,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    /// Reads the stored preference so another desktop process sees the user's last saved choice.
    pub fn get_explicit_option(k: &str) -> Option<String> {
        Self::load().options.remove(k)
    }

    pub fn get_cached_explicit_option(k: &str) -> Option<String> {
        LOCAL_CONFIG.read().unwrap().options.get(k).cloned()
    }

    /// Refresh this process after another desktop window saved the preference.
    pub fn reload_explicit_option(k: &str) -> crate::ResultType<()> {
        let mut cached = LOCAL_CONFIG.write().unwrap();
        let mut stored: Self = try_load_path(Config::file_("_local"))?;
        if let Some(value) = stored.options.remove(k) {
            cached.options.insert(k.to_owned(), value);
        } else {
            cached.options.remove(k);
        }
        Ok(())
    }

    /// Preserve an explicit user choice even when it matches a shipped default.
    pub fn set_explicit_option(k: String, value: String) -> crate::ResultType<()> {
        if OVERWRITE_LOCAL_SETTINGS.read().unwrap().contains_key(&k) {
            return Ok(());
        }
        let mut cached = LOCAL_CONFIG.write().unwrap();
        let path = Config::file_("_local");
        let mut stored: Self = try_load_path(path.clone())?;
        if stored.options.get(&k) != Some(&value) {
            stored.options.insert(k, value);
            store_path(path, &stored)?;
        }
        *cached = stored;
        Ok(())
    }

    pub fn get_bool_option(k: &str) -> bool {
        option2bool(k, &Self::get_option(k))
    }

    pub fn set_option(k: String, v: String) {
        if !is_option_can_save(&OVERWRITE_LOCAL_SETTINGS, &k, &DEFAULT_LOCAL_SETTINGS, &v) {
            let mut config = LOCAL_CONFIG.write().unwrap();
            if config.options.remove(&k).is_some() {
                config.store();
            }
            return;
        }
        let mut config = LOCAL_CONFIG.write().unwrap();
        // The custom client will explictly set "default" as the default language.
        let is_custom_client_default_lang = k == keys::OPTION_LANGUAGE && v == "default";
        if is_custom_client_default_lang {
            config.options.insert(k, "".to_owned());
            config.store();
            return;
        }
        let v2 = if v.is_empty() { None } else { Some(&v) };
        if v2 != config.options.get(&k) {
            if v2.is_none() {
                config.options.remove(&k);
            } else {
                config.options.insert(k, v);
            }
            config.store();
        }
    }

    pub fn get_flutter_option(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &LOCAL_CONFIG.read().unwrap().ui_flutter,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    pub fn get_explicit_flutter_option(k: &str) -> Option<String> {
        Self::load().ui_flutter.remove(k)
    }

    pub fn set_flutter_option(k: String, v: String) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        let v2 = if v.is_empty() { None } else { Some(&v) };
        if v2 != config.ui_flutter.get(&k) {
            if v2.is_none() {
                config.ui_flutter.remove(&k);
            } else {
                config.ui_flutter.insert(k, v);
            }
            config.store();
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct DiscoveryPeer {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub platform: String,
    #[serde(default, deserialize_with = "deserialize_bool")]
    pub online: bool,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub ip_mac: HashMap<String, String>,
}

impl DiscoveryPeer {
    pub fn is_same_peer(&self, other: &DiscoveryPeer) -> bool {
        self.id == other.id && self.username == other.username
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct LanPeers {
    #[serde(default, deserialize_with = "deserialize_vec_discoverypeer")]
    pub peers: Vec<DiscoveryPeer>,
}

impl LanPeers {
    pub fn load() -> LanPeers {
        let _lock = CONFIG.read().unwrap();
        match confy::load_path(Config::file_("_lan_peers")) {
            Ok(peers) => peers,
            Err(err) => {
                log::error!("Failed to load lan peers: {}", err);
                Default::default()
            }
        }
    }

    pub fn store(peers: &[DiscoveryPeer]) {
        let f = LanPeers {
            peers: peers.to_owned(),
        };
        if let Err(err) = store_path(Config::file_("_lan_peers"), f) {
            log::error!("Failed to store lan peers: {}", err);
        }
    }

    pub fn modify_time() -> crate::ResultType<u64> {
        let p = Config::file_("_lan_peers");
        Ok(fs::metadata(p)?
            .modified()?
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_millis() as _)
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct UserDefaultConfig {
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    options: HashMap<String, String>,
}

impl UserDefaultConfig {
    fn read(key: &str) -> String {
        let mut cfg = USER_DEFAULT_CONFIG.write().unwrap();
        // we do so, because default config may changed in another process, but we don't sync it
        // but no need to read every time, give a small interval to avoid too many redundant read waste
        if cfg.1.elapsed() > Duration::from_secs(1) {
            *cfg = (Self::load(), Instant::now());
        }
        cfg.0.get(key)
    }

    pub fn load() -> UserDefaultConfig {
        Config::load_::<UserDefaultConfig>("_default")
    }

    pub fn explicit_user_default_option(key: &str) -> Result<Option<String>> {
        let stored: toml::Table = try_load_path(Config::file_("_default"))?;
        match stored.get("options") {
            Some(toml::Value::Table(options)) => match options.get(key) {
                Some(toml::Value::String(value)) => Ok(Some(value.clone())),
                Some(_) => Err(anyhow!("Invalid stored user default option {key}")),
                None => Ok(None),
            },
            Some(_) => Err(anyhow!("Invalid user default options")),
            None => Ok(None),
        }
    }

    pub fn set_explicit_user_default_option(key: &str, value: String) -> Result<()> {
        if OVERWRITE_DISPLAY_SETTINGS.read().unwrap().contains_key(key) {
            return Ok(());
        }
        let mut cache = USER_DEFAULT_CONFIG.write().unwrap();
        let path = Config::file_("_default");
        let mut stored: toml::Table = try_load_path(path.clone())?;
        let options = stored
            .entry("options")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .ok_or_else(|| anyhow!("Invalid user default options"))?;
        options.insert(key.to_owned(), value.into());
        store_path(path, toml::Value::Table(stored))?;
        *cache = (Self::load(), Instant::now());
        Ok(())
    }

    pub fn explicit_display_option(option: PeerDisplayOption) -> Result<Option<String>> {
        let stored: toml::Table = try_load_path(Config::file_("_default"))?;
        match stored.get("options") {
            Some(toml::Value::Table(options)) => Self::display_value(options, option),
            Some(_) => Err(anyhow!("Invalid user default options")),
            None => Ok(None),
        }
    }

    pub fn set_explicit_display_option(option: PeerDisplayOption, value: String) -> Result<()> {
        if OVERWRITE_DISPLAY_SETTINGS.read().unwrap().contains_key(option.key()) {
            return Ok(());
        }
        let mut cache = USER_DEFAULT_CONFIG.write().unwrap();
        let path = Config::file_("_default");
        let mut stored: toml::Table = try_load_path(path.clone())?;
        let options = stored
            .entry("options")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .ok_or_else(|| anyhow!("Invalid user default options"))?;
        Self::display_value(options, option)?;
        if value.is_empty() {
            options.remove(option.key());
        } else {
            options.insert(option.key().to_owned(), value.into());
        }
        store_path(path, toml::Value::Table(stored))?;
        *cache = (Self::load(), Instant::now());
        Ok(())
    }

    fn display_value(options: &toml::Table, option: PeerDisplayOption) -> Result<Option<String>> {
        match options.get(option.key()) {
            Some(toml::Value::String(value)) => Ok((!value.is_empty()).then(|| value.clone())),
            Some(_) => Err(anyhow!("Invalid stored display option {}", option.key())),
            None => Ok(None),
        }
    }

    #[inline]
    fn store(&self) {
        Config::store_(self, "_default");
    }

    pub fn get(&self, key: &str) -> String {
        match key {
            #[cfg(any(target_os = "android", target_os = "ios"))]
            keys::OPTION_VIEW_STYLE => self.get_string(key, "adaptive", vec!["original"]),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            keys::OPTION_VIEW_STYLE => self.get_string(key, "original", vec!["adaptive"]),
            keys::OPTION_KEYBOARD_MODE => {
                self.get_string(key, "map", vec!["legacy", "translate"])
            }
            keys::OPTION_SCROLL_STYLE => {
                self.get_string(key, "scrollauto", vec!["scrolledge", "scrollbar"])
            }
            keys::OPTION_IMAGE_QUALITY => {
                self.get_string(key, "balanced", vec!["best", "low", "custom"])
            }
            keys::OPTION_CODEC_PREFERENCE => {
                self.get_string(key, "auto", vec!["vp8", "vp9", "av1", "h264", "h265"])
            }
            keys::OPTION_CUSTOM_IMAGE_QUALITY => self.get_num_string(key, 50.0, 10.0, 0xFFF as f64),
            keys::OPTION_CUSTOM_FPS => self.get_num_string(key, 30.0, 5.0, 120.0),
            keys::OPTION_ENABLE_FILE_COPY_PASTE => self.get_string(key, "Y", vec!["", "N"]),
            keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS => self.get_num_string(key, 100, 20, 150),
            keys::OPTION_TRACKPAD_SPEED => self.get_num_string(key, 100, 10, 1000),
            _ => self
                .get_after(key)
                .map(|v| v.to_string())
                .unwrap_or_default(),
        }
    }

    pub fn set(&mut self, key: String, value: String) {
        if !is_option_can_save(
            &OVERWRITE_DISPLAY_SETTINGS,
            &key,
            &DEFAULT_DISPLAY_SETTINGS,
            &value,
        ) {
            if self.options.remove(&key).is_some() {
                self.store();
            }
            return;
        }
        if value.is_empty() {
            self.options.remove(&key);
        } else {
            self.options.insert(key, value);
        }
        self.store();
    }

    #[inline]
    fn get_string(&self, key: &str, default: &str, others: Vec<&str>) -> String {
        match self.get_after(key) {
            Some(option) => {
                if others.contains(&option.as_str()) {
                    option.to_owned()
                } else {
                    default.to_owned()
                }
            }
            None => default.to_owned(),
        }
    }

    #[inline]
    fn get_num_string<T>(&self, key: &str, default: T, min: T, max: T) -> String
    where
        T: ToString + std::str::FromStr + std::cmp::PartialOrd + std::marker::Copy,
    {
        match self.get_after(key) {
            Some(option) => {
                let v: T = option.parse().unwrap_or(default);
                if v >= min && v <= max {
                    v.to_string()
                } else {
                    default.to_string()
                }
            }
            None => default.to_string(),
        }
    }

    fn get_after(&self, k: &str) -> Option<String> {
        get_or(
            &OVERWRITE_DISPLAY_SETTINGS,
            &self.options,
            &DEFAULT_DISPLAY_SETTINGS,
            k,
        )
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AbPeer {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hash: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub username: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hostname: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub platform: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub alias: String,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AbEntry {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub guid: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_vec_abpeer")]
    pub peers: Vec<AbPeer>,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub tags: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub tag_colors: String,
}

impl AbEntry {
    pub fn personal(&self) -> bool {
        self.name == "My address book" || self.name == "Legacy address book"
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Ab {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub access_token: String,
    #[serde(default, deserialize_with = "deserialize_vec_abentry")]
    pub ab_entries: Vec<AbEntry>,
}

impl Ab {
    fn path() -> PathBuf {
        let filename = format!("{}_ab", APP_NAME.read().unwrap().clone());
        Config::path(filename)
    }

    pub fn store(json: String) {
        if let Ok(mut file) = std::fs::File::create(Self::path()) {
            let data = compress(json.as_bytes());
            let max_len = 64 * 1024 * 1024;
            if data.len() > max_len {
                // maxlen of function decompress
                log::error!("ab data too large, {} > {}", data.len(), max_len);
                return;
            }
            if let Ok(data) = symmetric_crypt(&data, true) {
                file.write_all(&data).ok();
            }
        };
    }

    pub fn load() -> Ab {
        if let Ok(mut file) = std::fs::File::open(Self::path()) {
            let mut data = vec![];
            if file.read_to_end(&mut data).is_ok() {
                if let Ok(data) = symmetric_crypt(&data, false) {
                    let data = decompress(&data);
                    if let Ok(ab) = serde_json::from_str::<Ab>(&String::from_utf8_lossy(&data)) {
                        return ab;
                    }
                }
            }
        };
        Self::remove();
        Ab::default()
    }

    pub fn remove() {
        std::fs::remove_file(Self::path()).ok();
    }
}

// use default value when field type is wrong
macro_rules! deserialize_default {
    ($func_name:ident, $return_type:ty) => {
        fn $func_name<'de, D>(deserializer: D) -> Result<$return_type, D::Error>
        where
            D: de::Deserializer<'de>,
        {
            Ok(de::Deserialize::deserialize(deserializer).unwrap_or_default())
        }
    };
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct GroupPeer {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub username: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hostname: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub platform: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub login_name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct GroupUser {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct DeviceGroup {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Group {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub access_token: String,
    #[serde(default, deserialize_with = "deserialize_vec_groupuser")]
    pub users: Vec<GroupUser>,
    #[serde(default, deserialize_with = "deserialize_vec_grouppeer")]
    pub peers: Vec<GroupPeer>,
    #[serde(default, deserialize_with = "deserialize_vec_devicegroup")]
    pub device_groups: Vec<DeviceGroup>,
}

impl Group {
    fn path() -> PathBuf {
        let filename = format!("{}_group", APP_NAME.read().unwrap().clone());
        Config::path(filename)
    }

    pub fn store(json: String) {
        if let Ok(mut file) = std::fs::File::create(Self::path()) {
            let data = compress(json.as_bytes());
            let max_len = 64 * 1024 * 1024;
            if data.len() > max_len {
                // maxlen of function decompress
                return;
            }
            if let Ok(data) = symmetric_crypt(&data, true) {
                file.write_all(&data).ok();
            }
        };
    }

    pub fn load() -> Self {
        if let Ok(mut file) = std::fs::File::open(Self::path()) {
            let mut data = vec![];
            if file.read_to_end(&mut data).is_ok() {
                if let Ok(data) = symmetric_crypt(&data, false) {
                    let data = decompress(&data);
                    if let Ok(group) = serde_json::from_str::<Self>(&String::from_utf8_lossy(&data))
                    {
                        return group;
                    }
                }
            }
        };
        Self::remove();
        Self::default()
    }

    pub fn remove() {
        std::fs::remove_file(Self::path()).ok();
    }
}

deserialize_default!(deserialize_string, String);
deserialize_default!(deserialize_bool, bool);
deserialize_default!(deserialize_i32, i32);
deserialize_default!(deserialize_vec_u8, Vec<u8>);
deserialize_default!(deserialize_vec_string, Vec<String>);
deserialize_default!(deserialize_vec_i32_string_i32, Vec<(i32, String, i32)>);
deserialize_default!(deserialize_vec_discoverypeer, Vec<DiscoveryPeer>);
deserialize_default!(deserialize_vec_abpeer, Vec<AbPeer>);
deserialize_default!(deserialize_vec_abentry, Vec<AbEntry>);
deserialize_default!(deserialize_vec_groupuser, Vec<GroupUser>);
deserialize_default!(deserialize_vec_grouppeer, Vec<GroupPeer>);
deserialize_default!(deserialize_vec_devicegroup, Vec<DeviceGroup>);
deserialize_default!(deserialize_keypair, KeyPair);
deserialize_default!(deserialize_size, Size);
deserialize_default!(deserialize_hashmap_string_string, HashMap<String, String>);
deserialize_default!(deserialize_hashmap_string_bool,  HashMap<String, bool>);
deserialize_default!(deserialize_hashmap_resolutions, HashMap<String, Resolution>);

#[inline]
fn get_or(
    a: &RwLock<HashMap<String, String>>,
    b: &HashMap<String, String>,
    c: &RwLock<HashMap<String, String>>,
    k: &str,
) -> Option<String> {
    a.read()
        .unwrap()
        .get(k)
        .or(b.get(k))
        .or(c.read().unwrap().get(k))
        .cloned()
}

#[inline]
fn is_option_can_save(
    overwrite: &RwLock<HashMap<String, String>>,
    k: &str,
    defaults: &RwLock<HashMap<String, String>>,
    v: &str,
) -> bool {
    if overwrite.read().unwrap().contains_key(k)
        || defaults.read().unwrap().get(k).map_or(false, |x| x == v)
    {
        return false;
    }
    true
}

#[inline]
pub fn is_incoming_only() -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get("conn-type")
        .map_or(false, |x| x == ("incoming"))
}

#[inline]
pub fn is_outgoing_only() -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get("conn-type")
        .map_or(false, |x| x == ("outgoing"))
}

#[inline]
fn is_some_hard_opton(name: &str) -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get(name)
        .map_or(false, |x| x == ("Y"))
}

#[inline]
pub fn is_disable_tcp_listen() -> bool {
    is_some_hard_opton("disable-tcp-listen")
}

#[inline]
pub fn is_disable_settings() -> bool {
    is_some_hard_opton("disable-settings")
}

#[inline]
pub fn is_disable_ab() -> bool {
    is_some_hard_opton("disable-ab")
}

#[inline]
pub fn is_disable_account() -> bool {
    is_some_hard_opton("disable-account")
}

#[inline]
pub fn is_disable_installation() -> bool {
    is_some_hard_opton("disable-installation")
}

// This function must be kept the same as the one in flutter and sciter code.
// flutter: flutter/lib/common.dart -> option2bool()
// sciter: Does not have the function, but it should be kept the same.
pub fn option2bool(option: &str, value: &str) -> bool {
    if option.starts_with("enable-") {
        value != "N"
    } else if option.starts_with("allow-")
        || option == "stop-service"
        || option == keys::OPTION_DIRECT_SERVER
        || option == "force-always-relay"
    {
        value == "Y"
    } else {
        value != "N"
    }
}

pub fn use_ws() -> bool {
    let option = keys::OPTION_ALLOW_WEBSOCKET;
    option2bool(option, &Config::get_option(option))
}

pub fn allow_insecure_tls_fallback() -> bool {
    let option = keys::OPTION_ALLOW_INSECURE_TLS_FALLBACK;
    option2bool(option, &Config::get_option(option))
}

pub mod keys {
    // Only the keys hbb_common itself references.
    pub const OPTION_COLLAPSE_TOOLBAR: &str = "collapse_toolbar";
    pub const OPTION_ZOOM_CURSOR: &str = "zoom-cursor";
    pub const OPTION_ENABLE_FILE_COPY_PASTE: &str = "enable-file-copy-paste";
    pub const OPTION_I444: &str = "i444";
    pub const OPTION_REVERSE_MOUSE_WHEEL: &str = "reverse_mouse_wheel";
    pub const OPTION_SWAP_LEFT_RIGHT_MOUSE: &str = "swap-left-right-mouse";
    pub const OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS: &str = "displays_as_individual_windows";
    pub const OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION: &str =
        "use_all_my_displays_for_the_remote_session";
    pub const OPTION_VIEW_STYLE: &str = "view_style";
    pub const OPTION_KEYBOARD_MODE: &str = "keyboard_mode";
    pub const OPTION_SCROLL_STYLE: &str = "scroll_style";
    pub const OPTION_EDGE_SCROLL_EDGE_THICKNESS: &str = "edge-scroll-edge-thickness";
    pub const OPTION_IMAGE_QUALITY: &str = "image_quality";
    pub const OPTION_CUSTOM_IMAGE_QUALITY: &str = "custom_image_quality";
    pub const OPTION_CUSTOM_FPS: &str = "custom-fps";
    pub const OPTION_CODEC_PREFERENCE: &str = "codec-preference";
    pub const OPTION_LANGUAGE: &str = "lang";
    pub const OPTION_ALLOW_NUMERNIC_ONE_TIME_PASSWORD: &str = "allow-numeric-one-time-password";
    pub const OPTION_DIRECT_SERVER: &str = "direct-server";
    pub const OPTION_ALLOW_WEBSOCKET: &str = "allow-websocket";
    pub const OPTION_WEBSOCKET_PORT: &str = "websocket-port";
    pub const OPTION_TRACKPAD_SPEED: &str = "trackpad-speed";
    pub const OPTION_REGISTER_DEVICE: &str = "register-device";
    pub const OPTION_RELAY_SERVER: &str = "relay-server";
    pub const OPTION_ICE_SERVERS: &str = "ice-servers";
    pub const OPTION_ALLOW_INSECURE_TLS_FALLBACK: &str = "allow-insecure-tls-fallback";
    pub const OPTION_ALLOW_WEBRTC_CC: &str = "allow-webrtc-congestion-control";
    pub const OPTION_ALLOW_HOSTNAME_AS_ID: &str = "allow-hostname-as-id";
    pub const OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD: &str = "disable-change-permanent-password";
    pub const OPTION_DISABLE_CHANGE_ID: &str = "disable-change-id";
    pub const OPTION_DISABLE_UNLOCK_PIN: &str = "disable-unlock-pin";

    // proxy settings
    // The following options are not real keys, they are just used for custom client advanced settings.
    // The real keys are in Config2::socks.
    pub const OPTION_PROXY_URL: &str = "proxy-url";
    pub const OPTION_PROXY_USERNAME: &str = "proxy-username";
    pub const OPTION_PROXY_PASSWORD: &str = "proxy-password";
}

pub fn common_load<
    T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug,
>(
    suffix: &str,
) -> T {
    Config::load_::<T>(suffix)
}

pub fn common_store<T: serde::Serialize>(config: &T, suffix: &str) {
    Config::store_(config, suffix);
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Status {
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    values: HashMap<String, String>,
}

impl Status {
    fn load() -> Status {
        Config::load_::<Status>("_status")
    }

    fn store(&self) {
        Config::store_(self, "_status");
    }

    pub fn get(k: &str) -> String {
        STATUS
            .read()
            .unwrap()
            .values
            .get(k)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set(k: &str, v: String) {
        if Self::get(k) == v {
            return;
        }

        let mut st = STATUS.write().unwrap();
        st.values.insert(k.to_owned(), v);
        st.store();
    }
}

#[cfg(test)]
mod tests {
    use super::{permanent_password::PERMANENT_PASSWORD_ENC_VERSION, *};

    pub(super) static CONFIG_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct ConfigStateTestGuard {
        original_config: Config,
        original_hard_settings: HashMap<String, String>,
    }

    struct ConfigFileRestoreGuard {
        path: PathBuf,
        original_content: Option<Vec<u8>>,
    }

    impl ConfigStateTestGuard {
        fn new(config: Config, hard_settings: HashMap<String, String>) -> Self {
            let original_config = Config::get();
            let original_hard_settings = HARD_SETTINGS.read().unwrap().clone();
            *CONFIG.write().unwrap() = config;
            *HARD_SETTINGS.write().unwrap() = hard_settings;
            Self {
                original_config,
                original_hard_settings,
            }
        }
    }

    impl Drop for ConfigStateTestGuard {
        fn drop(&mut self) {
            *CONFIG.write().unwrap() = self.original_config.clone();
            *HARD_SETTINGS.write().unwrap() = self.original_hard_settings.clone();
        }
    }

    impl ConfigFileRestoreGuard {
        fn new(path: PathBuf) -> Self {
            let original_content = fs::read(&path).ok();
            Self {
                path,
                original_content,
            }
        }
    }

    impl Drop for ConfigFileRestoreGuard {
        fn drop(&mut self) {
            if let Some(content) = &self.original_content {
                if let Some(parent) = self.path.parent() {
                    fs::create_dir_all(parent).ok();
                }
                fs::write(&self.path, content).ok();
            } else {
                fs::remove_file(&self.path).ok();
            }
        }
    }

    fn with_config_and_hard_settings<R>(
        config: Config,
        hard_settings: HashMap<String, String>,
        test: impl FnOnce() -> R,
    ) -> R {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let _state_guard = ConfigStateTestGuard::new(config, hard_settings);
        test()
    }

    #[test]
    fn test_serialize() {
        let cfg: Config = Default::default();
        let res = toml::to_string_pretty(&cfg);
        assert!(res.is_ok());
        let cfg: PeerConfig = Default::default();
        let res = toml::to_string_pretty(&cfg);
        assert!(res.is_ok());
    }

    #[test]
    fn test_hbbs_00_hashed_preset_password_storage_matches_plain_with_salt() {
        let salt = "salt123";
        let h1 = compute_permanent_password_h1("p@ssw0rd", salt);
        let storage = "00".to_owned() + &base64::encode(h1, base64::Variant::Original);
        let hard_settings = HashMap::from([
            ("password".to_owned(), storage),
            ("salt".to_owned(), salt.to_owned()),
        ]);

        with_config_and_hard_settings(Config::default(), hard_settings, || {
            assert!(Config::has_permanent_password());
            assert!(Config::has_usable_preset_password());
            assert!(Config::is_using_preset_password());
            assert_eq!(Config::get_effective_permanent_password_salt(), salt);
        });
    }

    #[test]
    fn test_legacy_plain_preset_password_with_00_hash_shape_without_salt_keeps_old_behavior() {
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let storage = "00".to_owned() + &base64::encode(h1, base64::Variant::Original);
        let hard_settings = HashMap::from([("password".to_owned(), storage.clone())]);

        let mut config = Config::default();
        config.salt = "local1".to_owned();

        with_config_and_hard_settings(config, hard_settings, || {
            assert!(Config::has_permanent_password());
            assert!(Config::has_usable_preset_password());
            assert!(Config::is_using_preset_password());
            assert_eq!(Config::get_effective_permanent_password_salt(), "local1");
        });
    }

    #[test]
    fn test_local_hashed_permanent_password_without_salt_is_not_reported_as_set() {
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let mut config = Config::default();
        config.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();

        with_config_and_hard_settings(config, HashMap::new(), || {
            assert!(!Config::has_permanent_password());
            assert!(!Config::has_local_permanent_password());
            assert!(!Config::is_using_preset_password());
        });
    }

    #[test]
    fn test_invalid_local_hashed_password_does_not_generate_effective_salt() {
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let mut config = Config::default();
        config.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();

        with_config_and_hard_settings(config, HashMap::new(), || {
            assert_eq!(Config::get_effective_permanent_password_salt(), "");
            assert_eq!(
                Config::get_local_permanent_password_storage_and_salt().1,
                ""
            );
        });
    }

    #[test]
    fn test_legacy_plain_preset_password_uses_local_salt_for_challenge() {
        let mut config = Config::default();
        config.salt = "local1".to_owned();
        let hard_settings = HashMap::from([("password".to_owned(), "legacy-password".to_owned())]);

        with_config_and_hard_settings(config, hard_settings, || {
            assert_eq!(Config::get_effective_permanent_password_salt(), "local1");
            assert!(Config::has_permanent_password());
            assert!(Config::is_using_preset_password());
        });
    }

    #[test]
    fn test_malformed_preset_password_with_salt_is_not_usable() {
        for storage in ["01secret", "00not-a-valid-hash"] {
            let hard_settings = HashMap::from([
                ("password".to_owned(), storage.to_owned()),
                ("salt".to_owned(), "preset-salt".to_owned()),
            ]);

            with_config_and_hard_settings(Config::default(), hard_settings, || {
                assert_eq!(Config::get_effective_permanent_password_salt(), "");
                assert_eq!(
                    Config::get_local_permanent_password_storage_and_salt().1,
                    ""
                );
                assert!(!Config::has_permanent_password());
                assert!(!Config::is_using_preset_password());
            });
        }
    }

    #[test]
    fn test_validate_or_decrypt_keeps_plaintext_permanent_password_unchanged() {
        let mut cfg = Config::default();
        cfg.password = "p@ssw0rd".to_owned();
        cfg.salt = "".to_owned();
        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();
        assert_eq!(cfg.password, "p@ssw0rd");
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_validate_or_decrypt_decrypts_00_permanent_password_without_forcing_store() {
        let mut cfg = Config::default();
        let legacy_storage =
            encrypt_str_or_original("legacy-secret", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        cfg.password = legacy_storage;
        cfg.salt = "".to_owned();
        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();
        assert_eq!(cfg.password, "legacy-secret");
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_validate_or_decrypt_rejects_corrupted_00_permanent_password_storage() {
        let legacy_storage =
            encrypt_str_or_original("legacy-secret", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        let mut invalid_payload = base64::decode(
            &legacy_storage.as_bytes()[PASSWORD_ENC_VERSION.len()..],
            base64::Variant::Original,
        )
        .unwrap();
        *invalid_payload.last_mut().unwrap() ^= 1;

        let mut cfg = Config::default();
        cfg.password = PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(invalid_payload, base64::Variant::Original);
        cfg.salt = "salt123".to_owned();

        assert!(Config::validate_or_decrypt_permanent_password_storage(&mut cfg).is_err());
    }

    #[test]
    fn test_validate_or_decrypt_rejects_encrypted_hashed_permanent_password_without_salt() {
        let mut cfg = Config::default();
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        cfg.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        let original_password = cfg.password.clone();

        assert!(Config::validate_or_decrypt_permanent_password_storage(&mut cfg).is_err());
        assert_eq!(cfg.password, original_password);
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_set_does_not_validate_or_decrypt_permanent_password_storage_in_memory() {
        let mut cfg = Config::default();
        let invalid_payload =
            crate::password_security::symmetric_crypt(b"not-a-hash", true).unwrap();
        let invalid_storage = PERMANENT_PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(invalid_payload, base64::Variant::Original);
        cfg.password = invalid_storage.clone();
        cfg.id = "123456789".to_owned();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let updated = Config::get();
            assert_eq!(updated.password, invalid_storage);
            assert!(updated.salt.is_empty());
            assert_eq!(updated.id, "123456789");
        });
    }

    #[test]
    fn test_store_keeps_existing_enc_id_when_id_is_unchanged() {
        let mut cfg = Config::default();
        cfg.id = "123456789".to_owned();
        cfg.enc_id = encrypt_str_or_original(&cfg.id, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        let original_enc_id = cfg.enc_id.clone();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            assert_eq!(Config::load().enc_id, original_enc_id);
            assert_eq!(Config::get().id, "123456789");
        });
    }

    #[test]
    fn test_store_rewrites_enc_id_when_id_changes() {
        let original_id = "123456789";
        let updated_id = "987654321";
        let mut cfg = Config::default();
        cfg.id = updated_id.to_owned();
        let original_enc_id =
            encrypt_str_or_original(original_id, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        cfg.enc_id = original_enc_id.clone();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let stored = Config::load().enc_id;
            let (stored_id, encrypted, _) = decrypt_str_or_original(&stored, PASSWORD_ENC_VERSION);
            assert_ne!(stored, original_enc_id);
            assert!(encrypted);
            assert_eq!(stored_id, updated_id);
            assert_eq!(Config::get().id, updated_id);
        });
    }

    #[test]
    fn test_config2_store_keeps_existing_unlock_pin_when_pin_is_unchanged() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file_("2"));
        let pin = "123456";
        let original_unlock_pin =
            encrypt_str_or_original(pin, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        let mut cfg = Config2 {
            unlock_pin: original_unlock_pin.clone(),
            ..Default::default()
        };
        Config::store_(&cfg, "2");
        let (unlock_pin, decrypted, _) =
            decrypt_str_or_original(&cfg.unlock_pin, PASSWORD_ENC_VERSION);
        assert!(decrypted);
        cfg.unlock_pin = unlock_pin;
        cfg.nat_type = 1;

        cfg.store();

        let stored = Config::load_::<Config2>("2");
        assert_eq!(stored.unlock_pin, original_unlock_pin);
    }

    #[test]
    fn test_set_does_not_convert_plaintext_permanent_password_to_storage_format_in_memory() {
        let mut cfg = Config::default();
        cfg.password = "legacy-secret".to_owned();
        cfg.salt = "".to_owned();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let updated = Config::get();
            assert!(!updated.password.starts_with(PASSWORD_ENC_VERSION));
            assert_eq!(updated.password, "legacy-secret");
            assert!(updated.salt.is_empty());
        });
    }

    #[test]
    fn test_set_keeps_plaintext_permanent_password_with_current_prefix_in_memory() {
        let mut cfg = Config::default();
        cfg.password = "01legacy-secret".to_owned();
        cfg.salt = "".to_owned();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let updated = Config::get();
            assert_eq!(updated.password, "01legacy-secret");
            assert!(updated.salt.is_empty());
        });
    }

    #[test]
    fn test_validate_or_decrypt_keeps_plaintext_permanent_password_with_current_prefix_and_long_base64(
    ) {
        let mut cfg = Config::default();
        let plain = "01".to_owned() + &base64::encode([42u8; 24], base64::Variant::Original);
        cfg.password = plain.clone();
        cfg.salt = "".to_owned();

        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();
        assert_eq!(cfg.password, plain);
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_permanent_password_sync_treats_same_encrypted_hash_as_unchanged() {
        let mut cfg = Config::default();
        cfg.salt = "salt123".to_owned();
        let h1 = compute_permanent_password_h1("p@ssw0rd", &cfg.salt);
        let encrypted_hash_storage =
            encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        cfg.password = encrypted_hash_storage.clone();
        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();

        assert!(!Config::apply_permanent_password_storage_for_sync(
            &mut cfg,
            &encrypted_hash_storage,
            "salt123"
        )
        .unwrap());
    }

    #[test]
    fn test_permanent_password_sync_stores_incoming_encrypted_hash_when_local_empty() {
        let salt = "salt123";
        let h1 = compute_permanent_password_h1("p@ssw0rd", salt);
        let incoming = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        let mut cfg = Config::default();

        assert!(
            Config::apply_permanent_password_storage_for_sync(&mut cfg, &incoming, salt).unwrap()
        );
        assert_eq!(cfg.password, incoming);
        assert_eq!(cfg.salt, salt);
    }

    #[test]
    fn test_permanent_password_sync_rejects_non_current_storage_payloads() {
        let invalid_payload = vec![42u8; sodiumoxide::crypto::secretbox::MACBYTES + 1];
        let invalid_storage = PERMANENT_PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(invalid_payload, base64::Variant::Original);
        let encrypted_legacy_plaintext =
            encrypt_str_or_original("legacy-secret", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);

        let encrypted = crate::password_security::symmetric_crypt(b"not-a-hash", true).unwrap();
        let encrypted_non_hash = PERMANENT_PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(encrypted, base64::Variant::Original);
        for storage in [
            "00secret",
            &encrypted_legacy_plaintext,
            &invalid_storage,
            "01invalid",
            &encrypted_non_hash,
        ] {
            let mut cfg = Config::default();
            assert!(Config::apply_permanent_password_storage_for_sync(
                &mut cfg, storage, "salt123"
            )
            .is_err());
            assert!(cfg.password.is_empty());
            assert!(cfg.salt.is_empty());
        }

        let mut cfg = Config::default();
        cfg.password = invalid_storage.clone();
        cfg.salt = "salt123".to_owned();
        assert!(Config::apply_permanent_password_storage_for_sync(
            &mut cfg,
            &invalid_storage,
            "salt123"
        )
        .is_err());
        assert_eq!(cfg.password, invalid_storage);
        assert_eq!(cfg.salt, "salt123");
    }

    #[test]
    fn test_permanent_password_sync_rejects_non_empty_storage_without_salt() {
        let mut cfg = Config::default();
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let incoming = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();

        assert!(
            Config::apply_permanent_password_storage_for_sync(&mut cfg, &incoming, "").is_err()
        );
        assert!(cfg.password.is_empty());
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_permanent_password_sync_empty_storage_clears_existing_password() {
        let salt = "salt123";
        let h1 = compute_permanent_password_h1("p@ssw0rd", salt);
        let mut cfg = Config::default();
        cfg.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        cfg.salt = salt.to_owned();

        assert!(Config::apply_permanent_password_storage_for_sync(&mut cfg, "", "").unwrap());
        assert!(cfg.password.is_empty());
        assert_eq!(cfg.salt, salt);
    }

    #[test]
    fn test_permanent_password_sync_empty_storage_uses_incoming_salt() {
        let old_salt = "old-salt";
        let h1 = compute_permanent_password_h1("p@ssw0rd", old_salt);
        let mut cfg = Config::default();
        cfg.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        cfg.salt = old_salt.to_owned();

        assert!(
            Config::apply_permanent_password_storage_for_sync(&mut cfg, "", "new-salt").unwrap()
        );
        assert!(cfg.password.is_empty());
        assert_eq!(cfg.salt, "new-salt");
    }

    #[test]
    fn preserves_multiple_option_keys() {
        let mut stored = Config2::default();
        stored.options.insert("present".into(), "local".into());
        let mut incoming = HashMap::from([
            ("present".into(), "replacement".into()),
            ("absent".into(), "new".into()),
            ("editable".into(), "changed".into()),
        ]);
        stored.preserve_keys(&mut incoming, &["present", "absent"]);
        assert_eq!(incoming["present"], "local");
        assert!(!incoming.contains_key("absent"));
        assert_eq!(incoming["editable"], "changed");
    }

    #[test]
    fn snapshots_selected_options_and_proxy_requirement() {
        let mut stored = Config2::default();
        stored.options = HashMap::from([
            ("overwritten".into(), "stored".into()),
            ("stored".into(), String::new()),
            ("unselected".into(), "stored".into()),
            (keys::OPTION_PROXY_URL.into(), "ignored".into()),
        ]);
        let config = RwLock::new(stored);
        let defaults = RwLock::new(HashMap::from([
            ("overwritten".into(), "default".into()),
            ("stored".into(), "default".into()),
            ("default".into(), "default".into()),
            (keys::OPTION_PROXY_USERNAME.into(), "user".into()),
        ]));
        let overwrites = RwLock::new(HashMap::from([
            ("overwritten".into(), "override".into()),
            (keys::OPTION_PROXY_PASSWORD.into(), "password".into()),
        ]));
        let keys = [
            "overwritten",
            "stored",
            "default",
            "absent",
            keys::OPTION_PROXY_URL,
            keys::OPTION_PROXY_USERNAME,
            keys::OPTION_PROXY_PASSWORD,
        ];
        let snapshot =
            || Config::snapshot_options_with_proxy(&keys, &config, &defaults, &overwrites);
        let expected = HashMap::from([
            ("overwritten".into(), "override".into()),
            ("stored".into(), String::new()),
            ("default".into(), "default".into()),
        ]);
        assert_eq!(snapshot(), (expected.clone(), false));

        config.write().unwrap().socks = Some(Socks5Server::default());
        assert_eq!(snapshot(), (expected.clone(), true));
        config.write().unwrap().socks = None;
        for settings in [&defaults, &overwrites] {
            settings
                .write()
                .unwrap()
                .insert(keys::OPTION_PROXY_URL.into(), String::new());
            assert_eq!(snapshot(), (expected.clone(), true));
            settings.write().unwrap().remove(keys::OPTION_PROXY_URL);
        }
    }

    #[test]
    fn managed_host_config_preserves_raw_values_across_options_and_service_sync() {
        struct Restore {
            app: String,
            config: Config2,
            directory: PathBuf,
        }
        impl Drop for Restore {
            fn drop(&mut self) {
                *APP_NAME.write().unwrap() = std::mem::take(&mut self.app);
                *CONFIG2.write().unwrap() = std::mem::take(&mut self.config);
                fs::remove_dir_all(&self.directory).unwrap();
            }
        }

        let _lock = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let id = crate::uuid::Uuid::new_v4().simple().to_string();
        let app = std::mem::replace(
            &mut *APP_NAME.write().unwrap(),
            format!("TcDeskHostPolicyTest-{id}"),
        );
        let path = Config2::file();
        let directory = path.ancestors().skip(1).find(|dir| {
            dir.file_name().is_some_and(|name| name.to_string_lossy().contains(&id))
        }).unwrap();
        assert!(directory.is_absolute());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _restore = Restore {
            app,
            config: std::mem::take(&mut *CONFIG2.write().unwrap()),
            directory: directory.to_owned(),
        };

        let present = "enable-abr";
        let absent = "allow-remove-wallpaper";
        let keys = &[present, absent];
        Config::set_explicit_option(present, Some("Y".into()), keys).unwrap();
        assert_eq!(Config::get_explicit_option(present).as_deref(), Some("Y"));
        assert_eq!(Config::get_explicit_option(absent), None);
        let incoming = HashMap::from([
            (present.into(), "N".into()),
            (absent.into(), "Y".into()),
            ("unrelated".into(), "updated".into()),
        ]);
        // Simulate another process creating a cached Config2 before the host saved "Y".
        CONFIG2.write().unwrap().options.remove(present);
        Config::set_options_preserving_stored_keys(incoming.clone(), &[], keys).unwrap();
        assert_eq!(Config::get_options_with_explicit_keys(keys)[present], "Y");
        assert_eq!(Config::get_option("unrelated"), "updated");
        let active_user = Config2::get();
        let mut login_screen = Config2 { options: incoming, ..Config2::default() };
        Config2::set_preserving_stored_keys(login_screen.clone(), &[], keys).unwrap();
        let saved = Config2::load();
        assert_eq!(saved.options.get(present).map(String::as_str), Some("Y"));
        assert!(!saved.options.contains_key(absent));

        login_screen.options.remove(present);
        login_screen.options.insert("unrelated".into(), "root-profile".into());
        Config2::set(login_screen);
        assert!(Config2::set_preserving_stored_keys(active_user, &[], keys).unwrap());
        let saved = Config2::load();
        assert!(!saved.options.contains_key(present));
        assert_eq!(saved.options.get(absent).map(String::as_str), Some("Y"));
        assert_eq!(saved.options["unrelated"], "updated");

        for malformed in ["invalid TOML !", "[options]\nenable-abr = 'Y'\nsibling = 1\n"] {
            fs::write(&path, malformed).unwrap();
            assert!(Config::set_explicit_option(present, Some("Y".into()), keys).is_err());
            assert!(Config::set_options_preserving_stored_keys(HashMap::new(), &[], keys).is_err());
            assert!(Config2::set_preserving_stored_keys(Config2::default(), &[], keys).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), malformed);
        }
    }

    #[test]
    fn reloaded_config2_leaf_survives_a_later_legacy_save() {
        struct Restore {
            app: String,
            config: Config2,
            directory: PathBuf,
        }
        impl Drop for Restore {
            fn drop(&mut self) {
                *APP_NAME.write().unwrap() = std::mem::take(&mut self.app);
                *CONFIG2.write().unwrap() = std::mem::take(&mut self.config);
                fs::remove_dir_all(&self.directory).unwrap();
            }
        }

        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let id = crate::uuid::Uuid::new_v4().simple().to_string();
        let app = std::mem::replace(
            &mut *APP_NAME.write().unwrap(),
            format!("TcDeskReloadLeafTest-{id}"),
        );
        let path = Config2::file();
        let directory = path
            .ancestors()
            .skip(1)
            .find(|dir| {
                dir.file_name()
                    .is_some_and(|name| name.to_string_lossy().contains(&id))
            })
            .unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _restore = Restore {
            app,
            config: std::mem::take(&mut *CONFIG2.write().unwrap()),
            directory: directory.to_owned(),
        };

        let key = "allow-auto-record-incoming";
        for (cached, disk) in [("Y", Some("N")), ("Y", None), ("N", Some("Y"))] {
            let mut raw = "# Synthetic Config2\n[options]\n".to_owned();
            if let Some(value) = disk {
                raw.push_str(&format!("{key} = '{value}'\n"));
            }
            fs::write(&path, &raw).unwrap();
            {
                let mut current = CONFIG2.write().unwrap();
                current.options.insert(key.into(), cached.into());
                current.options.remove("stop-service");
                current.trusted_devices_v2 = Some(toml::Value::Float(f64::NAN));
            }
            Config::reload_explicit_option(key).unwrap();
            assert_eq!(Config::get_explicit_option(key).as_deref(), disk);
            assert_eq!(fs::read_to_string(&path).unwrap(), raw);

            Config::set_option("stop-service".into(), "Y".into());
            let saved = Config2::load();
            assert_eq!(
                saved.options.get("stop-service").map(String::as_str),
                Some("Y")
            );
            assert_eq!(saved.options.get(key).map(String::as_str), disk);
        }

        let raw = format!("[options]\n{key} = 'N'\nfuture = 1\n");
        fs::write(&path, &raw).unwrap();
        Config::reload_explicit_option(key).unwrap();
        assert_eq!(Config::get_explicit_option(key).as_deref(), Some("N"));
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);

        let raw = format!("[options]\n{key} = 1\n");
        fs::write(&path, &raw).unwrap();
        assert!(Config::reload_explicit_option(key).is_err());
        assert_eq!(Config::get_explicit_option(key).as_deref(), Some("N"));
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
    }

    #[test]
    fn explicit_config2_leaf_preserves_fresh_disk_and_other_cached_fields() {
        struct Restore {
            app: String,
            config: Config2,
            directory: PathBuf,
        }
        impl Drop for Restore {
            fn drop(&mut self) {
                *APP_NAME.write().unwrap() = std::mem::take(&mut self.app);
                *CONFIG2.write().unwrap() = std::mem::take(&mut self.config);
                fs::remove_dir_all(&self.directory).unwrap();
            }
        }

        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let id = crate::uuid::Uuid::new_v4().simple().to_string();
        let app = std::mem::replace(
            &mut *APP_NAME.write().unwrap(),
            format!("TcDeskOptionLeafTest-{id}"),
        );
        let path = Config2::file();
        let directory = path
            .ancestors()
            .skip(1)
            .find(|dir| {
                dir.file_name()
                    .is_some_and(|name| name.to_string_lossy().contains(&id))
            })
            .unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _restore = Restore {
            app,
            config: std::mem::take(&mut *CONFIG2.write().unwrap()),
            directory: directory.to_owned(),
        };
        let key = "enable-hwcodec";
        CONFIG2
            .write()
            .unwrap()
            .options
            .insert("unrelated".into(), "cached".into());
        let original = r#"
trusted_devices = "disk-grant"
unlock_pin = "disk-pin"
[future]
token = "disk-token"
[options]
enable-hwcodec = "N"
unrelated = "disk-sibling"
"#;
        fs::write(&path, original).unwrap();
        Config::write_explicit_option_leaf(key, Some("N")).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert_eq!(Config::get_explicit_option(key).as_deref(), Some("N"));

        Config::write_explicit_option_leaf(key, Some("Y")).unwrap();
        let mut expected: toml::Table = original.parse().unwrap();
        expected
            .get_mut("options")
            .unwrap()
            .as_table_mut()
            .unwrap()
            .insert(key.into(), toml::Value::String("Y".into()));
        assert_eq!(try_load_path::<toml::Table>(path.clone()).unwrap(), expected);
        assert_eq!(
            Config::get_explicit_option("unrelated").as_deref(),
            Some("cached")
        );
        Config::write_explicit_option_leaf(key, None).unwrap();
        expected
            .get_mut("options")
            .unwrap()
            .as_table_mut()
            .unwrap()
            .remove(key);
        assert_eq!(try_load_path::<toml::Table>(path.clone()).unwrap(), expected);
        assert_eq!(Config::get_explicit_option(key), None);

        fs::write(&path, "options = false").unwrap();
        assert!(Config::write_explicit_option_leaf(key, Some("Y")).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "options = false");
        assert_eq!(Config::get_explicit_option(key), None);
    }

    #[test]
    fn explicit_local_option_distinguishes_absence_from_a_saved_build_default() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let path = Config::file_("_local");
        let _restore = ConfigFileRestoreGuard::new(path.clone());
        let cached = LOCAL_CONFIG.read().unwrap().clone();
        let key = "test-explicit-local-option";
        DEFAULT_LOCAL_SETTINGS
            .write().unwrap().insert(key.into(), "Y".into());
        assert_eq!(LocalConfig::get_option(key), "Y");
        assert_eq!(LocalConfig::get_explicit_option(key), None);
        LocalConfig::set_explicit_option(key.into(), "Y".into()).unwrap();
        assert_eq!(LocalConfig::get_explicit_option(key).as_deref(), Some("Y"));

        let mut external = LocalConfig::load();
        external.options.insert(key.into(), "N".into());
        external.options.insert("other-window".into(), "edited".into());
        store_path(path.clone(), &external).unwrap();
        assert_eq!(LocalConfig::get_explicit_option(key).as_deref(), Some("N"));
        fs::write(&path, b"[invalid").unwrap();
        assert!(LocalConfig::set_explicit_option(key.into(), "Y".into()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"[invalid");
        store_path(path, &external).unwrap();
        LocalConfig::set_explicit_option(key.into(), "Y".into()).unwrap();
        assert_eq!(LocalConfig::get_explicit_option(key).as_deref(), Some("Y"));
        assert_eq!(LocalConfig::get_option("other-window"), "edited");
        DEFAULT_LOCAL_SETTINGS.write().unwrap().remove(key);
        *LOCAL_CONFIG.write().unwrap() = cached;
    }

    #[test]
    fn managed_desktop_raw_preferences_survive_an_unrelated_save() {
        struct RestoreProfile {
            app_name: String,
            cached: LocalConfig,
            directory: Option<PathBuf>,
        }
        impl Drop for RestoreProfile {
            fn drop(&mut self) {
                *APP_NAME.write().unwrap() = std::mem::take(&mut self.app_name);
                *LOCAL_CONFIG.write().unwrap() = std::mem::take(&mut self.cached);
                if let Some(directory) = self.directory.take() {
                    fs::remove_dir_all(directory).unwrap();
                }
            }
        }

        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let id = crate::uuid::Uuid::new_v4().simple().to_string();
        let mut restore = RestoreProfile {
            cached: LOCAL_CONFIG.read().unwrap().clone(),
            app_name: std::mem::replace(
                &mut *APP_NAME.write().unwrap(),
                format!("TcDeskDesktopPolicyTest-{id}"),
            ),
            directory: None,
        };
        let path = Config::file_("_local");
        let directory = path
            .ancestors()
            .skip(1)
            .find(|dir| {
                dir.file_name()
                    .is_some_and(|name| name.to_string_lossy().contains(&id))
            })
            .unwrap();
        assert!(directory.is_absolute());
        fs::create_dir_all(directory.parent().unwrap()).unwrap();
        fs::create_dir(directory).unwrap();
        restore.directory = Some(directory.to_path_buf());
        eprintln!("Desktop policy config test profile: {}", directory.display());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        store_path(path.clone(), &LocalConfig::default()).unwrap();
        let lang = keys::OPTION_LANGUAGE;
        let sort = "peer-sorting";
        let card = "peer-card-ui-type";
        assert_eq!(LocalConfig::get_explicit_flutter_option(card), None);
        LocalConfig::set_explicit_option(lang.into(), String::new()).unwrap();
        LocalConfig::set_flutter_option(sort.into(), "Status".into());
        LocalConfig::set_option("unrelated".into(), "saved".into());
        assert_eq!(LocalConfig::get_explicit_option(lang).as_deref(), Some(""));
        assert_eq!(
            LocalConfig::get_explicit_flutter_option(sort).as_deref(),
            Some("Status")
        );
        assert_eq!(LocalConfig::get_explicit_flutter_option(card), None);

        let mut other = LocalConfig::load();
        other.options.insert(lang.into(), "de".into());
        store_path(path.clone(), &other).unwrap();
        let before = fs::read(path).unwrap();
        LocalConfig::reload_explicit_option(lang).unwrap();
        assert_eq!(
            LocalConfig::get_cached_explicit_option(lang).as_deref(),
            Some("de")
        );
        assert_eq!(fs::read(Config::file_("_local")).unwrap(), before);
    }

    #[test]
    fn test_overwrite_settings() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        CONFIG2
            .write()
            .unwrap()
            .options
            .insert("a".to_string(), "b".to_string());
        CONFIG2
            .write()
            .unwrap()
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "f".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        let mut res: HashMap<String, String> = Default::default();
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 0);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 1);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        res.insert("e".to_owned(), "d".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 2);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        res.insert("c".to_owned(), "d".to_string());
        res.insert("d".to_owned(), "cc".to_string());
        Config::purify_options(&mut res);
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("f".to_string(), "c".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 2);
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("f".to_string(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 1);
        let res = Config::get_options();
        assert!(res["a"] == "b");
        assert!(res["c"] == "f");
        assert!(res["b"] == "c");
        assert!(res["d"] == "c");
        assert!(Config::get_option("a") == "b");
        assert!(Config::get_option("c") == "f");
        assert!(Config::get_option("b") == "c");
        assert!(Config::get_option("d") == "c");
        DEFAULT_SETTINGS.write().unwrap().clear();
        OVERWRITE_SETTINGS.write().unwrap().clear();
        CONFIG2.write().unwrap().options.clear();

        DEFAULT_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        LOCAL_CONFIG
            .write()
            .unwrap()
            .options
            .insert("a".to_string(), "b".to_string());
        LOCAL_CONFIG
            .write()
            .unwrap()
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        assert!(LocalConfig::get_option("a") == "b");
        assert!(LocalConfig::get_option("c") == "a");
        assert!(LocalConfig::get_option("b") == "c");
        assert!(LocalConfig::get_option("d") == "c");
        DEFAULT_LOCAL_SETTINGS.write().unwrap().clear();
        OVERWRITE_LOCAL_SETTINGS.write().unwrap().clear();
        LOCAL_CONFIG.write().unwrap().options.clear();

        DEFAULT_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        USER_DEFAULT_CONFIG
            .write()
            .unwrap()
            .0
            .options
            .insert("a".to_string(), "b".to_string());
        USER_DEFAULT_CONFIG
            .write()
            .unwrap()
            .0
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        assert!(UserDefaultConfig::read("a") == "b");
        assert!(UserDefaultConfig::read("c") == "a");
        assert!(UserDefaultConfig::read("b") == "c");
        assert!(UserDefaultConfig::read("d") == "c");
        DEFAULT_DISPLAY_SETTINGS.write().unwrap().clear();
        OVERWRITE_DISPLAY_SETTINGS.write().unwrap().clear();
        LOCAL_CONFIG.write().unwrap().options.clear();
    }

    #[test]
    fn test_config_deserialize() {
        let wrong_type_str = r#"
        id = true
        enc_id = []
        password = 1
        salt = "123456"
        key_pair = {}
        key_confirmed = "1"
        keys_confirmed = 1
        "#;
        let cfg = toml::from_str::<Config>(wrong_type_str);
        assert_eq!(
            cfg,
            Ok(Config {
                salt: "123456".to_string(),
                ..Default::default()
            })
        );

        let wrong_field_str = r#"
        hello = "world"
        key_confirmed = true
        "#;
        let cfg = toml::from_str::<Config>(wrong_field_str);
        assert_eq!(
            cfg,
            Ok(Config {
                key_confirmed: true,
                ..Default::default()
            })
        );
    }

    #[test]
    fn test_peer_config_deserialize() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let default_peer_config = toml::from_str::<PeerConfig>("").unwrap();
        // test custom_resolution
        {
            let wrong_type_str = r#"
            view_style = "adaptive"
            scroll_style = "scrollbar"
            custom_resolutions = true
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.view_style = "adaptive".to_string();
            cfg_to_compare.scroll_style = "scrollbar".to_string();
            let cfg = toml::from_str::<PeerConfig>(wrong_type_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_type_str");

            let wrong_type_str = r#"
            view_style = "adaptive"
            scroll_style = "scrollbar"
            [custom_resolutions.0]
            w = "1920"
            h = 1080
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.view_style = "adaptive".to_string();
            cfg_to_compare.scroll_style = "scrollbar".to_string();
            let cfg = toml::from_str::<PeerConfig>(wrong_type_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_type_str");

            let wrong_field_str = r#"
            [custom_resolutions.0]
            w = 1920
            h = 1080
            hello = "world"
            [ui_flutter]
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.custom_resolutions =
                HashMap::from([("0".to_string(), Resolution { w: 1920, h: 1080 })]);
            let cfg = toml::from_str::<PeerConfig>(wrong_field_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_field_str");
        }
    }

    #[cfg(feature = "transport-v1")]
    #[test]
    fn peer_selected_replacement_preserves_later_credentials_and_preferences() {
        const CHILD: &str = "RUSTDESK_TEST_PEER_REPLACE_CHILD";
        const TEST: &str =
            "config::tests::peer_selected_replacement_preserves_later_credentials_and_preferences";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        struct TestDir(PathBuf);
        impl Drop for TestDir {
            fn drop(&mut self) {
                if let Err(error) = fs::remove_dir_all(&self.0) {
                    eprintln!("Could not remove test directory: {error}");
                }
            }
        }
        let root = std::env::temp_dir().join(format!("rustdesk-peer-replace-{}", crate::uuid::Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&root).unwrap();
        let root = TestDir(root);
        let profile_path = root.0.join("profile");
        #[cfg(target_os = "macos")]
        {
            ORG.write().unwrap().clear();
        }
        *APP_NAME.write().unwrap() = profile_path.to_str().unwrap().to_owned();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            *APP_DIR.write().unwrap() = profile_path.to_str().unwrap().to_owned();
        }
        assert!(Config::file().starts_with(&root.0));

        let id = crate::uuid::Uuid::new_v4().to_string();
        let path = PeerConfig::path(&id);
        assert!(path.starts_with(&root.0));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            "password = [1, 2, 3]\ntrusted_device_v2 = 'first'\n[options]\ncolor = 'original'\n",
        )
        .unwrap();
        let before = fs::read(&path).unwrap();

        let plan = Some((PeerDisplayOption::ALL.as_slice(), [].as_slice()));
        let (denied, working) = PeerConfig::prepare_recent_update(&id, plan, |config| {
            assert_eq!(config.password, [1, 2, 3]);
            assert!(config.trusted_device_v2.is_empty());
            config.options.insert("color".into(), "retired".into());
        })
        .unwrap();
        assert!(working.trusted_device_v2.is_empty());
        drop(denied);
        assert_eq!(fs::read(&path).unwrap(), before);

        let (mut recent, _) = PeerConfig::prepare_recent_update(&id, plan, |config| {
            config.options.insert("color".into(), "current".into());
        })
        .unwrap();
        std::thread::scope(|scope| {
            let newer = scope.spawn(|| {
                let mut trust = PeerConfig::prepare_trusted_device(
                    &id,
                    "later".into(),
                    PeerInfoSerde::default(),
                    &[],
                )
                .unwrap();
                trust.submit_replace();
                trust.finish().unwrap();
            });
            recent.submit_replace();
            recent.finish().unwrap();
            newer.join().unwrap();
        });

        assert_eq!(PeerConfig::get_trusted_device_v2(&id).unwrap(), "later");
        let (mut append, redacted) = PeerConfig::prepare_recent_update(&id, plan, |config| {
            config.options.insert("another".into(), "option".into());
        })
        .unwrap();
        assert!(redacted.trusted_device_v2.is_empty());
        append.submit_replace();
        append.finish().unwrap();
        let reopened = PeerConfig::load(&id);
        assert_eq!(reopened.options["color"], "current");
        assert_eq!(reopened.options["another"], "option");
        assert_eq!(reopened.password, [1, 2, 3]);
        assert!(reopened.trusted_device_v2.is_empty());
        assert_eq!(PeerConfig::get_trusted_device_v2(&id).unwrap(), "later");
        assert_eq!(PeerConfig::explicit_display_option(&id, PeerDisplayOption::ViewStyle).unwrap(), None);
    }

    #[test]
    fn peer_display_absence_survives_settings_and_credential_saves() {
        use PeerDisplayOption::{
            CodecPreference, CustomFps, CustomImageQuality, I444, ImageQuality, PrivacyMode,
            ShowQualityMonitor, ShowRemoteCursor, SyncInitClipboard, TrackpadSpeed, ViewOnly,
            ViewStyle, ZoomCursor,
        };

        struct RestoreProfile(String, (UserDefaultConfig, Instant), PathBuf, Option<String>);
        impl Drop for RestoreProfile {
            fn drop(&mut self) {
                *APP_NAME.write().unwrap() = std::mem::take(&mut self.0);
                *USER_DEFAULT_CONFIG.write().unwrap() = self.1.clone();
                let mut fixed = OVERWRITE_DISPLAY_SETTINGS.write().unwrap();
                if let Some(value) = self.3.take() {
                    fixed.insert(ShowQualityMonitor.key().to_owned(), value);
                } else {
                    fixed.remove(ShowQualityMonitor.key());
                }
                if self.2.exists() {
                    fs::remove_dir_all(&self.2).unwrap();
                }
            }
        }
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let unique = crate::uuid::Uuid::new_v4().simple().to_string();
        let old_app = std::mem::replace(
            &mut *APP_NAME.write().unwrap(),
            format!("TcDeskPeerDisplayTest-{unique}"),
        );
        let id = "test-managed-display-peer";
        let path = PeerConfig::path(id);
        let profile = path
            .ancestors()
            .skip(1)
            .find(|dir| {
                dir.file_name()
                    .is_some_and(|name| name.to_string_lossy().contains(&unique))
            })
            .unwrap();
        let _restore = RestoreProfile(
            old_app,
            USER_DEFAULT_CONFIG.read().unwrap().clone(),
            profile.to_path_buf(),
            OVERWRITE_DISPLAY_SETTINGS
                .write()
                .unwrap()
                .insert(ShowQualityMonitor.key().to_owned(), String::new()),
        );
        *USER_DEFAULT_CONFIG.write().unwrap() = (UserDefaultConfig::default(), Instant::now());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            "image_quality = \"balanced\"\nview_style = \"\"\nfollow_remote_window = false\n\
             edge_scroll_edge_thickness = 100\ntrackpad-speed = 100\nview_only = false\nprivacy_mode = true\n\
             [options]\nzoom-cursor = \"\"\nswap-left-right-mouse = \"N\"\nneighbor = \"keep\"\nprivacy-mode-impl-key = \"original\"\n",
        )
        .unwrap();
        let verify_display = || {
            let stored: toml::Table = try_load_path(path.clone()).unwrap();
            assert_eq!(stored["view_style"].as_str(), Some(""));
            assert!(!stored.contains_key("show_remote_cursor"));
            assert!(!stored.contains_key("follow_remote_cursor"));
            assert_eq!(stored["follow_remote_window"].as_bool(), Some(false));
            assert_eq!(stored["edge_scroll_edge_thickness"].as_integer(), Some(100));
            assert_eq!(stored["trackpad-speed"].as_integer(), Some(100));
            assert!(!stored["options"]
                .as_table()
                .unwrap()
                .contains_key("collapse_toolbar"));
            assert_eq!(stored["options"]["zoom-cursor"].as_str(), Some(""));
            assert_eq!(
                stored["options"]["swap-left-right-mouse"].as_str(),
                Some("N")
            );
            assert_eq!(
                PeerConfig::explicit_display_option(id, PeerDisplayOption::SwapLeftRightMouse)
                    .unwrap()
                    .as_deref(),
                Some("Y")
            );
            assert_eq!(stored["options"]["neighbor"].as_str(), Some("keep"));
            assert_eq!(stored[ViewOnly.key()].as_bool(), Some(false));
            assert_eq!(stored[PrivacyMode.key()].as_bool(), Some(true));
            assert_eq!(
                stored["options"]["privacy-mode-impl-key"].as_str(),
                Some("original")
            );
            assert!(!stored.contains_key(SyncInitClipboard.key()));
            assert_eq!(
                PeerConfig::explicit_display_option(id, ImageQuality)
                    .unwrap()
                    .as_deref(),
                Some("balanced")
            );
            assert_eq!(
                PeerConfig::explicit_display_option(id, ViewStyle).unwrap(),
                None
            );
        };

        let mut config = PeerConfig::load(id);
        config.show_remote_cursor.v = true;
        config.image_quality = "best".to_owned();
        config.follow_remote_window.v = true;
        config.edge_scroll_edge_thickness = 120;
        config.trackpad_speed = 300;
        config.view_only.v = true;
        config.privacy_mode.v = false;
        config.sync_init_clipboard.v = true;
        config.options.remove("privacy-mode-impl-key");
        config.options.insert("collapse_toolbar".into(), "Y".into());
        config.options.remove("zoom-cursor");
        config.options.insert("example-option".into(), "Y".into());
        config
            .store_preserving_display(id, &PeerDisplayOption::ALL)
            .unwrap();
        assert_eq!(PeerConfig::load(id).options["example-option"], "Y");
        verify_display();

        let privacy_peer = "test-peer-privacy-implementation-only";
        fs::write(
            PeerConfig::path(privacy_peer),
            "[options]\nprivacy-mode-impl-key = \"original\"\n",
        )
        .unwrap();
        let mut sparse_config = PeerConfig::load(privacy_peer);
        sparse_config.options.clear();
        sparse_config.store_preserving_display(privacy_peer, &[PrivacyMode]).unwrap();
        assert_eq!(PeerConfig::load(privacy_peer).options["privacy-mode-impl-key"], "original");

        PeerConfig::set_trusted_device_v2(id, "test-credential".into(), PeerInfoSerde::default())
            .unwrap();
        assert_eq!(
            PeerConfig::get_trusted_device_v2(id).unwrap(),
            "test-credential"
        );
        verify_display();

        let mut stored: toml::Table = try_load_path(path.clone()).unwrap();
        stored.insert(
            "password".into(),
            toml::Value::try_from(vec![1, 2, 3]).unwrap(),
        );
        store_path(path.clone(), toml::Value::Table(stored)).unwrap();
        assert_eq!(PeerConfig::load(id).password, vec![1, 2, 3]);
        let repaired: toml::Table = try_load_path(path.clone()).unwrap();
        assert!(repaired["password"].as_array().unwrap().len() > 3);
        verify_display();

        let preserve = PeerDisplayOption::ALL
            .iter()
            .copied()
            .filter(|&option| !matches!(option, ShowRemoteCursor | SyncInitClipboard))
            .collect::<Vec<_>>();
        config.store_preserving_display(id, &preserve).unwrap();
        assert_eq!(
            PeerConfig::explicit_display_option(id, ShowRemoteCursor)
                .unwrap()
                .as_deref(),
            Some("Y")
        );
        assert_eq!(
            PeerConfig::explicit_display_option(id, SyncInitClipboard).unwrap().as_deref(),
            Some("Y")
        );
        fs::write(&path, b"[invalid").unwrap();
        assert!(config.store_preserving_display(id, &[]).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"[invalid");

        PeerConfig::remove(id);
        PeerConfig::set_trusted_device_v2(id, "test-credential".into(), PeerInfoSerde::default())
            .unwrap();
        assert!([ViewStyle, ImageQuality, ShowRemoteCursor, ZoomCursor]
            .iter()
            .all(|&option| PeerConfig::explicit_display_option(id, option)
                .unwrap()
                .is_none()));
        assert_eq!(PeerConfig::explicit_display_option(id, TrackpadSpeed).unwrap().as_deref(), Some("100"));

        UserDefaultConfig::set_explicit_display_option(ZoomCursor, "Y".to_owned()).unwrap();
        UserDefaultConfig::set_explicit_display_option(TrackpadSpeed, "200".to_owned()).unwrap();
        UserDefaultConfig::set_explicit_display_option(ViewOnly, "N".to_owned()).unwrap();
        let explicit_seeds = [
            ZoomCursor, TrackpadSpeed, ShowQualityMonitor, ViewOnly, SyncInitClipboard,
        ];
        let seeded = || {
            assert_eq!(
                PeerConfig::explicit_display_option(id, ZoomCursor).unwrap().as_deref(),
                Some("Y")
            );
        };
        let check_session_seeds = || {
            assert_eq!(
                PeerConfig::explicit_display_option(id, ViewOnly).unwrap().as_deref(),
                Some("N")
            );
            assert_eq!(PeerConfig::explicit_display_option(id, SyncInitClipboard).unwrap(), None);
        };
        let check_speed = || {
            let stored: toml::Table = try_load_path(path.clone()).unwrap();
            assert_eq!(stored["trackpad-speed"].as_integer(), Some(200));
            assert_eq!(stored[ShowQualityMonitor.key()].as_bool(), Some(false));
        };
        PeerConfig::remove(id);
        PeerConfig::load(id)
            .store_preserving_display(id, &PeerDisplayOption::ALL)
            .unwrap();
        check_speed();
        PeerConfig::remove(id);
        PeerConfig::load(id)
            .store_preserving_display_with_explicit_seeds(id, &PeerDisplayOption::ALL, &explicit_seeds)
            .unwrap();
        seeded();
        check_speed();
        check_session_seeds();
        PeerConfig::remove(id);
        PeerConfig::set_trusted_device_v2_with_explicit_display_seeds(
            id, "test-credential".into(), PeerInfoSerde::default(), &explicit_seeds,
        ).unwrap();
        seeded();
        check_speed();
        check_session_seeds();
        UserDefaultConfig::set_explicit_display_option(TrackpadSpeed, "300".to_owned()).unwrap();
        assert_eq!(PeerConfig::load(id).trackpad_speed, 200);

        fs::write(&path, b"").unwrap();
        PeerConfig::load(id)
            .store_preserving_display_with_explicit_seeds(id, &PeerDisplayOption::ALL, &[ZoomCursor])
            .unwrap();
        assert_eq!(PeerConfig::explicit_display_option(id, ZoomCursor).unwrap(), None);

        UserDefaultConfig::set_explicit_user_default_option(ZoomCursor.key(), String::new())
            .unwrap();
        PeerConfig::remove(id);
        PeerConfig::load(id)
            .store_preserving_display_with_explicit_seeds(id, &PeerDisplayOption::ALL, &[ZoomCursor])
            .unwrap();
        let stored: toml::Table = try_load_path(path.clone()).unwrap();
        assert_eq!(stored["options"][ZoomCursor.key()].as_str(), Some(""));

        UserDefaultConfig::set_explicit_display_option(ZoomCursor, String::new()).unwrap();
        UserDefaultConfig::set_explicit_display_option(TrackpadSpeed, String::new()).unwrap();
        PeerConfig::remove(id);
        let mut config = PeerConfig::default();
        config.options.insert(ZoomCursor.key().to_owned(), "Y".to_owned());
        config.store_preserving_display(id, &PeerDisplayOption::ALL).unwrap();
        seeded();
        PeerConfig::remove(id);
        config.store_preserving_display_with_explicit_seeds(id, &PeerDisplayOption::ALL, &explicit_seeds)
            .unwrap();
        assert_eq!(PeerConfig::explicit_display_option(id, ZoomCursor).unwrap(), None);
        assert_eq!(PeerConfig::explicit_display_option(id, TrackpadSpeed).unwrap(), None);

        let video = [CustomImageQuality, CustomFps, CodecPreference, I444];
        for (quality, explicit) in [
            ("", None),
            ("custom_image_quality = []\n", None),
            ("custom_image_quality = [100, 200]\n", None),
            ("custom_image_quality = [4095]\n", Some("4095")),
        ] {
            let raw = format!(
                "{quality}[options]\ncustom-fps = \"30.0\"\ncodec-preference = \"vp9\"\ni444 = \"N\"\n"
            );
            fs::write(&path, &raw).unwrap();
            let verify_video = || {
                let before: toml::Table = toml::from_str(&raw).unwrap();
                let after: toml::Table = try_load_path(path.clone()).unwrap();
                for option in video {
                    assert_eq!(option.peer_value(&after).unwrap(), option.peer_value(&before).unwrap());
                }
                assert_eq!(PeerConfig::explicit_display_option(id, CustomImageQuality).unwrap().as_deref(), explicit);
                assert_eq!(PeerConfig::explicit_display_option(id, I444).unwrap().as_deref(), Some("N"));
            };
            PeerConfig::load(id).store_preserving_display(id, &video).unwrap();
            verify_video();
            PeerConfig::set_trusted_device_v2(id, "test-credential".into(), PeerInfoSerde::default())
                .unwrap();
            verify_video();
            let mut stored: toml::Table = try_load_path(path.clone()).unwrap();
            stored.insert("password".into(), toml::Value::try_from(vec![1, 2, 3]).unwrap());
            store_path(path.clone(), toml::Value::Table(stored)).unwrap();
            assert_eq!(PeerConfig::load(id).password, vec![1, 2, 3]);
            verify_video();
        }
        PeerConfig::remove(id);
        UserDefaultConfig::set_explicit_display_option(CustomFps, "75.0".to_owned()).unwrap();
        PeerConfig::set_trusted_device_v2_with_explicit_display_seeds(
            id, "test-credential".into(), PeerInfoSerde::default(), &video,
        )
        .unwrap();
        let stored: toml::Table = try_load_path(path).unwrap();
        assert_eq!(stored["options"][CustomFps.key()].as_str(), Some("75"));
        for option in [CustomImageQuality, CodecPreference, I444] {
            assert!(option.peer_value(&stored).unwrap().is_none());
        }
    }

    #[test]
    fn user_default_option_preserves_monitor_toolbar_choice_and_omission() {
        const KEY: &str = "show_monitors_toolbar";
        struct RestoreProfile {
            app_name: String,
            cached: (UserDefaultConfig, Instant),
            default: Option<String>,
            directory: Option<PathBuf>,
        }
        impl Drop for RestoreProfile {
            fn drop(&mut self) {
                *APP_NAME.write().unwrap() = std::mem::take(&mut self.app_name);
                *USER_DEFAULT_CONFIG.write().unwrap() = self.cached.clone();
                let mut defaults = DEFAULT_DISPLAY_SETTINGS.write().unwrap();
                if let Some(value) = self.default.take() {
                    defaults.insert(KEY.to_owned(), value);
                } else {
                    defaults.remove(KEY);
                }
                if let Some(directory) = self.directory.take() {
                    fs::remove_dir_all(directory).unwrap();
                }
            }
        }

        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let id = crate::uuid::Uuid::new_v4().simple().to_string();
        let mut restore = RestoreProfile {
            cached: USER_DEFAULT_CONFIG.read().unwrap().clone(),
            default: DEFAULT_DISPLAY_SETTINGS
                .write()
                .unwrap()
                .insert(KEY.into(), "N".into()),
            app_name: std::mem::replace(
                &mut *APP_NAME.write().unwrap(),
                format!("TcDeskPolicyTest-{id}"),
            ),
            directory: None,
        };
        let path = Config::file_("_default");
        let directory = path
            .ancestors()
            .skip(1)
            .find(|dir| {
                dir.file_name()
                    .is_some_and(|name| name.to_string_lossy().contains(&id))
            })
            .unwrap();
        assert!(directory.is_absolute());
        fs::create_dir_all(directory.parent().unwrap()).unwrap();
        fs::create_dir(directory).unwrap();
        restore.directory = Some(directory.to_path_buf());
        eprintln!("Monitor toolbar config test profile: {}", directory.display());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"[options]\nview_style = \"adaptive\"\n").unwrap();

        UserDefaultConfig::load().set("view_style".to_owned(), "original".to_owned());
        assert_eq!(
            UserDefaultConfig::explicit_user_default_option(KEY).unwrap(),
            None
        );
        UserDefaultConfig::set_explicit_user_default_option(KEY, "N".to_owned()).unwrap();
        UserDefaultConfig::load().set("view_style".to_owned(), "adaptive".to_owned());
        assert_eq!(
            UserDefaultConfig::explicit_user_default_option(KEY)
                .unwrap()
                .as_deref(),
            Some("N")
        );
        assert_eq!(UserDefaultConfig::load().get("view_style"), "adaptive");
    }

    #[test]
    fn user_display_setting_keeps_an_explicit_shipped_default() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let path = Config::file_("_default");
        let _restore = ConfigFileRestoreGuard::new(path.clone());
        let cached = USER_DEFAULT_CONFIG.read().unwrap().clone();
        let option = PeerDisplayOption::ImageQuality;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"[options]\nview_style = \"adaptive\"\n").unwrap();
        let old = DEFAULT_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert(option.key().into(), "balanced".into());
        assert_eq!(
            UserDefaultConfig::explicit_display_option(option).unwrap(),
            None
        );
        UserDefaultConfig::set_explicit_display_option(option, "balanced".to_owned()).unwrap();
        assert_eq!(
            UserDefaultConfig::explicit_display_option(option)
                .unwrap()
                .as_deref(),
            Some("balanced")
        );
        assert_eq!(UserDefaultConfig::load().get("view_style"), "adaptive");
        if let Some(old) = old {
            DEFAULT_DISPLAY_SETTINGS
                .write()
                .unwrap()
                .insert(option.key().into(), old);
        } else {
            DEFAULT_DISPLAY_SETTINGS.write().unwrap().remove(option.key());
        }
        *USER_DEFAULT_CONFIG.write().unwrap() = cached;
    }

    #[test]
    fn test_store_load() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let peerconfig_id = "123456789";
        let cfg: PeerConfig = Default::default();
        cfg.store(&peerconfig_id);
        assert_eq!(PeerConfig::load(&peerconfig_id), cfg);

        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                // ignore file type information by masking with 0o777 (see https://stackoverflow.com/a/50045872)
                fs::metadata(PeerConfig::path(&peerconfig_id))
                    .expect("reading metadata failed")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn default_profile_uses_tcdesk_namespace() {
        let file = Config::file();
        assert!(file.ends_with("TcDesk.toml"));
        #[cfg(target_os = "macos")]
        assert!(file.ends_with("org.tonycloud.TcDesk/TcDesk.toml"));
        #[cfg(not(windows))]
        assert_eq!(
            Config::ipc_path("_service"),
            "/tmp/TcDesk-service/ipc_service"
        );
        #[cfg(windows)]
        assert_eq!(Config::ipc_path("_service"), r"\\.\pipe\TcDesk\query_service");
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn test_uinput_ipc_path_is_shared_across_uids() {
        const ROOT_UID: u32 = 0;
        const USER_UID: u32 = 1000;

        let path_root = Config::ipc_path_for_uid(ROOT_UID, "_uinput_keyboard");
        let path_user = Config::ipc_path_for_uid(USER_UID, "_uinput_keyboard");
        assert_eq!(path_root, path_user);

        let app_name = APP_NAME.read().unwrap().clone();
        assert!(
            path_root.starts_with(&format!("/tmp/{app_name}-service/")),
            "unexpected uinput ipc path: {}",
            path_root
        );

        let non_service_root = Config::ipc_path_for_uid(ROOT_UID, "");
        let non_service_user = Config::ipc_path_for_uid(USER_UID, "");
        assert_ne!(non_service_root, non_service_user);
    }

    #[test]
    fn peer_keyboard_mode_with_display_override() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        let key = keys::OPTION_KEYBOARD_MODE;
        OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert(key.into(), "legacy".into());
        let expected_default = if cfg!(any(target_os = "android", target_os = "ios")) {
            ""
        } else {
            "legacy"
        };
        assert_eq!(PeerConfig::default().keyboard_mode, expected_default);
        for (toml, expected) in [
            ("", expected_default),
            (r#"keyboard_mode = """#, expected_default),
            (r#"keyboard_mode = "map""#, "map"),
        ] {
            assert_eq!(
                toml::from_str::<PeerConfig>(toml).unwrap().keyboard_mode,
                expected
            );
        }
        OVERWRITE_DISPLAY_SETTINGS.write().unwrap().remove(key);
    }

    #[test]
    fn keyboard_mode_defaults_to_map() {
        let _guard = CONFIG_STATE_TEST_LOCK.lock().unwrap();
        assert_eq!(
            UserDefaultConfig::default().get(keys::OPTION_KEYBOARD_MODE),
            "map"
        );
    }
}
