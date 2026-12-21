// SPDX-License-Identifier: [MIT] OR [Apache-2.0]

use std::cmp::Eq;
use std::collections::HashSet;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::hash::Hash;
use std::marker::Send;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Stdio;
use std::str::FromStr;
use std::sync::LazyLock;
use std::time::Duration;
use std::vec::Vec;

use anyhow::{anyhow, Context};
use encoding_rs::{DecoderResult, Encoding, WINDOWS_1252};
use igd_next::{aio::tokio::search_gateway, SearchOptions};
use log::{debug, error, trace, warn};
use mime::Mime;
use netdev::{get_default_interface, Interface};
use process_wrap::tokio::{CommandWrap, KillOnDrop};
use reqwest::redirect::Policy;
use reqwest::{Client, ClientBuilder, Response, Url};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio_stream::StreamExt;

use crate::os_helpers::PlatformStringDecoder; // Import trait

static DEFAULT_INTERFACE: LazyLock<Result<Interface, String>> =
    LazyLock::new(get_default_interface);
static WEB_CLIENT: LazyLock<Result<Client, reqwest::Error>> =
    LazyLock::new(|| ClientBuilder::new().redirect(Policy::none()).build());

const DEFAULT_ALGO_TIMEOUT_SECS: u64 = 10;
const MAX_WEB_SERVICE_DOCUMENT_LENGTH: u64 = 65536;
const MAX_PLUGIN_DOCUMENT_LENGTH: u64 = 65535;

fn serde_default_algo_timeout() -> Duration {
    Duration::from_secs(DEFAULT_ALGO_TIMEOUT_SECS)
}

// Convert a number of seconds as f64 to/from a duration
mod serde_duration_f64 {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::Duration;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = f64::deserialize(deserializer)?;
        if v < 0.0 {
            Err(D::Error::custom(format!("value cannot be negative: {v}")))
        } else {
            Ok(Duration::from_secs_f64(v))
        }
    }

    pub fn serialize<S>(d: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_f64(d.as_secs_f64())
    }
}

// Convert an identifier (string) to/from an encoding
mod serde_encoding {
    use encoding_rs::Encoding;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<&'static Encoding>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if let Some(s) = Option::<String>::deserialize(deserializer)? {
            let sb = s.trim_ascii().as_bytes();

            // encoding_rs seems not to recognize some common UTF-16 aliases, so we
            // give it a hand here with a few of our own, custom translations.
            let sb: &[u8] = match sb.to_ascii_lowercase().as_slice() {
                b"utf16" => b"utf-16",
                b"utf16le" | b"utf-16-le" => b"utf-16le",
                b"utf16be" | b"utf-16-be" => b"utf-16be",
                _ => sb,
            };

            Encoding::for_label(sb)
                .map(Some)
                .ok_or(D::Error::custom(format!("unknown encoding: \"{s}\"")))
        } else {
            Ok(None)
        }
    }

    pub fn serialize<S>(
        encoding: &Option<&'static Encoding>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Some(e) = encoding {
            serializer.serialize_str(e.name())
        } else {
            serializer.serialize_none()
        }
    }
}

mod serde_url {
    use reqwest::Url;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Url, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Url::parse(&s).map_err(|e| D::Error::custom(format!("could not parse url: \"{s}\": {}", e)))
    }

    pub fn serialize<S>(url: &Url, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(url.as_str())
    }
}

pub trait IpAddressV4orV6: Copy + Debug + Display + Eq + FromStr + Hash + Send {
    fn is_global(&self) -> bool;

    fn type_name() -> &'static str;

    async fn get_default_public_ip() -> anyhow::Result<Vec<Self>>;

    async fn get_igd_public_ip(timeout: &Duration) -> anyhow::Result<Vec<Self>>;
}

impl IpAddressV4orV6 for Ipv4Addr {
    // Adapted from https://doc.rust-lang.org/1.87.0/src/core/net/ip_addr.rs.html#836-855
    // (The std::net::Ipv4Addr.is_global() function requires an unstable std library; hence we made our own instead.)
    fn is_global(&self) -> bool {
        !(self.octets()[0] == 0 // "This network"
        || self.is_private()
        || (
            // self.is_shared()
            self.octets()[0] == 100 && (self.octets()[1] & 0b1100_0000 == 0b0100_0000)
        )
        || self.is_loopback()
        || self.is_link_local()
        // addresses reserved for future protocols (`192.0.0.0/24`)
        // .9 and .10 are documented as globally reachable so they're excluded
        || (
            self.octets()[0] == 192 && self.octets()[1] == 0 && self.octets()[2] == 0
            && self.octets()[3] != 9 && self.octets()[3] != 10
        )
        || self.is_documentation()
        || (
            // self.is_benchmarking()
            self.octets()[0] == 198 && (self.octets()[1] & 0xfe) == 18
        )
        || (
            // self.is_reserved()
            self.octets()[0] & 240 == 240 && !self.is_broadcast()
        )
        || self.is_broadcast())
    }

    fn type_name() -> &'static str {
        "IPv4"
    }

    async fn get_default_public_ip() -> anyhow::Result<Vec<Self>> {
        let default_interface = (*DEFAULT_INTERFACE)
            .as_ref()
            .map_err(anyhow::Error::msg)
            .context("failed to determine default network interface")?;

        let result: Vec<Self> = default_interface
            .ipv4
            .iter()
            .map(|net| net.addr())
            .collect();
        Ok(result)
    }

    async fn get_igd_public_ip(timeout: &Duration) -> anyhow::Result<Vec<Self>> {
        let search_option = {
            let mut opts = SearchOptions::default();
            opts.timeout = Some(*timeout);
            opts
        };
        let gateway = search_gateway(search_option).await?;
        let ip = gateway
            .get_external_ip()
            .await
            .context("error parsing external IP from internet gateway")?;

        if let IpAddr::V4(ipv4) = ip {
            return Ok(vec![ipv4]);
        }
        Ok(Vec::<Ipv4Addr>::new())
    }
}

impl IpAddressV4orV6 for Ipv6Addr {
    // Adapted from https://doc.rust-lang.org/1.87.0/src/core/net/ip_addr.rs.html#1595-1630
    // (The std::net::Ipv6Addr.is_global() function requires an unstable std library; hence we made our own instead.)
    fn is_global(&self) -> bool {
        !(self.is_unspecified()
        || self.is_loopback()
        // IPv4-mapped Address (`::ffff:0:0/96`)
        || matches!(self.segments(), [0, 0, 0, 0, 0, 0xffff, _, _])
        // IPv4-IPv6 Translat. (`64:ff9b:1::/48`)
        || matches!(self.segments(), [0x64, 0xff9b, 1, _, _, _, _, _])
        // Discard-Only Address Block (`100::/64`)
        || matches!(self.segments(), [0x100, 0, 0, 0, _, _, _, _])
        // IETF Protocol Assignments (`2001::/23`)
        || (matches!(self.segments(), [0x2001, b, _, _, _, _, _, _] if b < 0x200)
            && !(
                // Port Control Protocol Anycast (`2001:1::1`)
                u128::from_be_bytes(self.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0001
                // Traversal Using Relays around NAT Anycast (`2001:1::2`)
                || u128::from_be_bytes(self.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0002
                // AMT (`2001:3::/32`)
                || matches!(self.segments(), [0x2001, 3, _, _, _, _, _, _])
                // AS112-v6 (`2001:4:112::/48`)
                || matches!(self.segments(), [0x2001, 4, 0x112, _, _, _, _, _])
                // ORCHIDv2 (`2001:20::/28`)
                // Drone Remote ID Protocol Entity Tags (DETs) Prefix (`2001:30::/28`)`
                || matches!(self.segments(), [0x2001, b, _, _, _, _, _, _] if (0x20..=0x3F).contains(&b))
            ))
        // 6to4 (`2002::/16`) – it's not explicitly documented as globally reachable,
        // IANA says N/A.
        || matches!(self.segments(), [0x2002, _, _, _, _, _, _, _])
        || (
            // ip.is_documentation()
            matches!(self.segments(), [0x2001, 0xdb8, ..] | [0x3fff, 0..=0x0fff, ..])
        )
        // Segment Routing (SRv6) SIDs (`5f00::/16`)
        || matches!(self.segments(), [0x5f00, ..])
        || (
            // ip.is_unique_local()
            (self.segments()[0] & 0xfe00) == 0xfc00
        )
        || (
            // ip.is_unicast_link_local()
            (self.segments()[0] & 0xffc0) == 0xfe80
        ))
    }

    fn type_name() -> &'static str {
        "IPv6"
    }

    async fn get_default_public_ip() -> anyhow::Result<Vec<Self>> {
        let default_interface = (*DEFAULT_INTERFACE)
            .as_ref()
            .map_err(anyhow::Error::msg)
            .context("failed to determine default network interface")?;

        let result: Vec<Self> = default_interface
            .ipv6
            .iter()
            .map(|net| net.addr())
            .collect();
        Ok(result)
    }

    async fn get_igd_public_ip(_timeout: &Duration) -> anyhow::Result<Vec<Self>> {
        Err(anyhow!(
            "internet_gateway_protocol algorithm cannot be used with IPv6"
        ))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum AlgorithmSpecification {
    #[serde(rename = "none")]
    None,

    #[serde(rename = "default_public_ip")]
    DefaultPublicIp {
        #[serde(default)]
        skip_empty_result: bool,
    },

    #[serde(rename = "internet_gateway_protocol")]
    InternetGatewayProtocol {
        #[serde(
            rename = "timeout_seconds",
            with = "serde_duration_f64",
            default = "serde_default_algo_timeout"
        )]
        timeout: Duration,

        #[serde(default)]
        skip_empty_result: bool,
    },

    #[serde(rename = "web_service")]
    WebService {
        #[serde(with = "serde_url")]
        url: Url,

        #[serde(
            rename = "timeout_seconds",
            with = "serde_duration_f64",
            default = "serde_default_algo_timeout"
        )]
        timeout: Duration,

        #[serde(default, with = "serde_encoding")]
        default_encoding: Option<&'static Encoding>,

        #[serde(default)]
        skip_empty_result: bool,
    },

    #[serde(rename = "plugin")]
    Plugin {
        command: StringOrStringVec,

        #[serde(
            rename = "timeout_seconds",
            with = "serde_duration_f64",
            default = "serde_default_algo_timeout"
        )]
        timeout: Duration,

        #[serde(default, with = "serde_encoding")]
        encoding: Option<&'static Encoding>,

        #[serde(default)]
        skip_empty_result: bool,
    },
}

impl AlgorithmSpecification {
    // This identifier is used for various purposes, such as ensuring that the same algorithm isn't specified
    // multiple times within a given IP version's algorithms, and for logging. It should be unique for each distinct
    // algorithm configuration, but it doesn't need to be particularly human-friendly.
    pub fn get_name(&self) -> String {
        format!("{self}")
    }

    pub fn validate_combination(
        algos: &[AlgorithmSpecification],
        for_ipv6: bool,
    ) -> anyhow::Result<()> {
        let mut unique_algo_names = HashSet::<String>::new();
        for algo in algos {
            let algo_name = algo.get_name();

            if unique_algo_names.contains(algo_name.as_str()) {
                return Err(anyhow!(
                    "algorithm '{algo_name}' cannot be specified more than once"
                ));
            }

            match algo {
                AlgorithmSpecification::None => {
                    if algos.len() != 1 {
                        return Err(anyhow!(
                            "algorithm '{algo_name}' must be alone in any given IP version's algorithms -- it cannot be combined with any others"
                        ));
                    }
                }
                AlgorithmSpecification::InternetGatewayProtocol {
                    timeout: _,
                    skip_empty_result: _,
                } => {
                    if for_ipv6 {
                        return Err(anyhow!("algorithm '{algo_name}' cannot be used with IPv6"));
                    }
                }
                _ => {}
            }

            unique_algo_names.insert(algo_name);
        }

        Ok(())
    }

    pub async fn get_public_ip_address<T>(&self) -> anyhow::Result<Vec<T>>
    where
        T: IpAddressV4orV6,
        <T as FromStr>::Err: Display,
    {
        let result_can_be_skipped: bool;
        let algo_result = match self {
            AlgorithmSpecification::None => {
                panic!("Unreachable code was somehow reached")
            }
            AlgorithmSpecification::DefaultPublicIp { skip_empty_result } => {
                result_can_be_skipped = *skip_empty_result;
                T::get_default_public_ip().await
            }
            AlgorithmSpecification::InternetGatewayProtocol {
                timeout,
                skip_empty_result,
            } => {
                result_can_be_skipped = *skip_empty_result;
                T::get_igd_public_ip(timeout).await
            }
            AlgorithmSpecification::WebService {
                url,
                timeout,
                default_encoding,
                skip_empty_result,
            } => {
                result_can_be_skipped = *skip_empty_result;
                get_web_service_ip::<T>(url, timeout, *default_encoding).await
            }
            AlgorithmSpecification::Plugin {
                command,
                timeout,
                encoding,
                skip_empty_result,
            } => {
                result_can_be_skipped = *skip_empty_result;
                get_plugin_ip::<T>(command, timeout, *encoding).await
            }
        }?;

        let algo_result_only_globals: Vec<T> = algo_result
            .iter()
            .filter(|ip| (*ip).is_global())
            .map(|ip| *ip)
            .collect();

        if algo_result_only_globals.is_empty() && !result_can_be_skipped {
            return Err(anyhow!(
                "algorithm '{self}' did not find any global addresses"
            ));
        }
        Ok(algo_result_only_globals)
    }

    pub async fn get_public_ip_address_for_algos<T>(
        algos: &[AlgorithmSpecification],
    ) -> anyhow::Result<HashSet<T>>
    where
        T: IpAddressV4orV6,
        <T as FromStr>::Err: Display,
    {
        let ip_version = T::type_name().to_ascii_lowercase();

        for (idx, algo) in algos.iter().enumerate() {
            debug!("{ip_version}_algorithms[{idx}]: Trying algorithm: {algo}");

            let algo_result = algo.get_public_ip_address::<T>().await;
            match algo_result {
                Ok(ips) => {
                    debug!("{ip_version}_algorithms[{idx}]: got addresses: {:?}", &ips);
                    let ips_set: HashSet<_> = ips.into_iter().collect();
                    return Ok(ips_set);
                }
                Err(msg) => {
                    warn!("{ip_version}_algorithms[{idx}] ({algo}): returned error: {msg}");
                }
            };
        }

        if algos.is_empty() {
            warn!("{ip_version}_algorithms: no algorithms are configured");
            Ok(HashSet::new())
        } else {
            Err(anyhow!(
                "{ip_version}_algorithms: all configured algorithms failed!"
            ))
        }
    }

    #[cfg(test)]
    pub fn supports_ipv4(&self) -> bool {
        true
    }

    #[cfg(test)]
    pub fn supports_ipv6(&self) -> bool {
        match self {
            AlgorithmSpecification::InternetGatewayProtocol {
                timeout: _,
                skip_empty_result: _,
            } => false,
            _ => true,
        }
    }
}

impl Debug for AlgorithmSpecification {
    // For debugging purposes, we want a concise description of each algorithm with all the details.
    // Serializing to (compact) TOML gives us that.
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        toml::to_string(&self)
            .map_err(|e| {
                error!("Failed to serialize AlgorithmSpecification: {e}");
                std::fmt::Error
            })
            .and_then(|s| f.write_str(s.as_str()))
    }
}

impl Display for AlgorithmSpecification {
    // For display purposes, we want a *simple* description of each algorithm, without unnecessary details.
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        match self {
            Self::None => f.write_str("none"),
            Self::DefaultPublicIp {
                skip_empty_result: _,
            } => f.write_str("default_public_ip"),
            Self::InternetGatewayProtocol {
                timeout: _,
                skip_empty_result: _,
            } => {
                write!(f, "internet_gateway_protocol")
            }
            Self::WebService {
                url,
                timeout: _,
                default_encoding: _,
                skip_empty_result: _,
            } => write!(f, "web_service:\"{}\"", url.as_str()),
            Self::Plugin {
                command,
                timeout: _,
                encoding: _,
                skip_empty_result: _,
            } => write!(f, "plugin:\"{command}\""),
        }
    }
}

fn determine_web_service_document_encoding(
    response: &Response,
    default_encoding: Option<&'static Encoding>,
) -> &'static Encoding {
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Mime>().ok());
    let encoding_name = content_type
        .as_ref()
        .and_then(|mime| mime.get_param("charset").map(|charset| charset.as_str()));

    if let Some(name) = encoding_name {
        if let Some(enc) = Encoding::for_label(name.as_bytes()) {
            return enc;
        } else {
            warn!("Remote-specified encoding ({name}) is unsupported; ignoring")
        }
    } else {
        debug!("No Content-Type header found, or did not contain a charset");
    }

    match default_encoding {
        Some(enc) => {
            debug!(
                "Using configuration-provided default_encoding: {}",
                enc.name()
            );
            enc
        }
        None => {
            debug!("Using HTTP default encoding: iso-8859-1");
            // WINDOWS_1252 is binary identical to ISO-8859-1.
            WINDOWS_1252
        }
    }
}

// Helper to download a document from a URL
async fn get_web_service_document<const WITH_REPLACEMENT: bool>(
    client: &Client,
    url: &Url,
    timeout: &Duration,
    default_encoding: Option<&'static Encoding>,
) -> anyhow::Result<String> {
    let response = match client.get(url.clone()).timeout(*timeout).send().await {
        Ok(r) => match r.error_for_status() {
            Ok(r) => r,
            Err(e) => {
                return if let Some(code) = e.status() {
                    Err(anyhow!(
                        "Error fetching {}: {} {}",
                        url.to_string(),
                        code.as_str(),
                        code.canonical_reason().unwrap_or("")
                    ))
                } else {
                    Err(anyhow!("Error fetching {}: unknown error", url.to_string()))
                };
            }
        },
        Err(e) => {
            return if let Some(src) = e.source() {
                Err(anyhow!("Error fetching {}: {src:?}", url.to_string()))
            } else {
                Err(anyhow!(
                    "Error fetching {}: {}",
                    url.to_string(),
                    e.to_string()
                ))
            };
        }
    };
    let mut content_length: u64 = 0;

    if let Some(cl) = response.content_length() {
        if MAX_WEB_SERVICE_DOCUMENT_LENGTH < cl {
            return Err(anyhow!(
                "url \"{}\": Content-Length ({}) too long (max={})",
                url.as_str(),
                cl,
                MAX_WEB_SERVICE_DOCUMENT_LENGTH
            ));
        }
        content_length = cl;
    }

    // Stream the data back and decode it.

    // Why not just use `response.text()`? We want this code to be able to run
    // effectively even in low-memory environments or in the presence of
    // possibly malicious web service hosts spewing back an unlimited amount of
    // data. Streaming the content first (to ensure it isn't too large) is a
    // reasonable mitigation.

    let encoding = determine_web_service_document_encoding(&response, default_encoding);
    let mut body_binary = Vec::<u8>::new();
    if content_length != 0 {
        body_binary.reserve(content_length as usize);
    }
    let mut stream = response.bytes_stream();
    while let Some(item) = stream.next().await {
        let item = item.context("error reading from stream")?;
        let len_after_append = item.len() + body_binary.len();
        if MAX_WEB_SERVICE_DOCUMENT_LENGTH < (len_after_append as u64) {
            return Err(anyhow!(
                "url \"{}\": body length ({}+) too long (max={})",
                url.as_str(),
                len_after_append,
                MAX_WEB_SERVICE_DOCUMENT_LENGTH
            ));
        }
        body_binary.extend_from_slice(item.as_ref());
    }

    if WITH_REPLACEMENT {
        Ok(encoding
            .decode_without_bom_handling(body_binary.as_slice())
            .0
            .to_string())
    } else {
        match encoding.decode_without_bom_handling_and_without_replacement(body_binary.as_slice()) {
            Some(r) => Ok(r.to_string()),
            None => {
                error!(
                    "web-service response could not be decoded; value: {:X?}",
                    body_binary.as_slice()
                );
                Err(anyhow!(
                    "failed to decode output with \"{}\"",
                    encoding.name()
                ))
            }
        }
    }
}

pub async fn get_web_service_ip<T>(
    url: &Url,
    timeout: &Duration,
    default_encoding: Option<&'static Encoding>,
) -> anyhow::Result<Vec<T>>
where
    T: IpAddressV4orV6,
    <T as FromStr>::Err: ToString,
{
    let client = (*WEB_CLIENT)
        .as_ref()
        .context("failed to initialize web client")?;

    let body = get_web_service_document::<true>(client, url, timeout, default_encoding).await?;

    let mut result = Vec::<T>::new();
    for line in body.as_str().lines() {
        let line_stripped = line.trim();
        if line_stripped.is_empty() {
            continue; // Silently ignore
        }

        trace!("web service result: {:?}", line_stripped);
        match T::from_str(line_stripped) {
            Ok(ip) => {
                result.push(ip);
            }
            Err(e) => {
                return Err(anyhow!(
                    "failed to parse address from web service: {}",
                    e.to_string()
                ))
            }
        };
    }

    Ok(result)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum StringOrStringVec {
    String(String),
    Vec(Vec<String>),
}

impl Display for StringOrStringVec {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        const MAX_STR_LEN: usize = 32;

        match self {
            StringOrStringVec::String(s) => {
                if s.len() <= MAX_STR_LEN {
                    f.write_str(s.as_str())?;
                } else {
                    let substr: String = s.chars().take(MAX_STR_LEN - 1).collect();
                    f.write_str(substr.as_str())?;
                    f.write_str("…")?;
                }
            }
            StringOrStringVec::Vec(v) => {
                if !v.is_empty() {
                    if v[0].len() <= MAX_STR_LEN {
                        f.write_str(v[0].as_str())?;
                        if v.len() > 1 {
                            f.write_str(" …")?;
                        }
                    } else {
                        let substr: String = v[0].chars().take(MAX_STR_LEN - 1).collect();
                        f.write_str(substr.as_str())?;
                        f.write_str("…")?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl From<&str> for StringOrStringVec {
    fn from(s: &str) -> Self {
        StringOrStringVec::String(s.to_string())
    }
}

impl From<Vec<&str>> for StringOrStringVec {
    fn from(v: Vec<&str>) -> Self {
        StringOrStringVec::Vec(v.iter().map(|s| (*s).to_string()).collect())
    }
}

fn build_command_object(plugin_command: &StringOrStringVec) -> anyhow::Result<Command> {
    let mut command_obj: Command;

    match plugin_command {
        StringOrStringVec::String(s) => {
            if s.is_empty() {
                return Err(anyhow!("command cannot be empty"));
            }
            #[cfg(windows)]
            {
                command_obj = Command::new("cmd.exe");
                command_obj.arg("/C");
                command_obj.raw_arg(std::ffi::OsString::from(s));
            }
            #[cfg(unix)]
            {
                command_obj = Command::new("/bin/sh");
                command_obj.arg("-c");
                command_obj.arg(s);
            }
            // TODO: Are there any other platforms with a different way to invoke a shell command?
            #[cfg(not(any(windows, unix)))]
            {
                // Ultimate fall-back: Just run the string as-is. (If this is ever "wrong", the
                // caller can always specify using the list syntax instead, or file a bug report.)
                command_obj = Command::new(s);
            }
        }
        StringOrStringVec::Vec(v) => {
            if v.is_empty() || v[0].is_empty() {
                return Err(anyhow!("command cannot be empty"));
            }
            command_obj = Command::new(&v[0]);
            command_obj.args(&v[1..]);
        }
    }

    command_obj.stdout(Stdio::piped());

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        command_obj.creation_flags(CREATE_NO_WINDOW);
    }

    Ok(command_obj)
}

fn decode_bytes_with_encoding(data: &[u8], encoding: &'static Encoding) -> anyhow::Result<String> {
    let mut decoder = encoding.new_decoder_without_bom_handling();

    let mut string_buffer = String::with_capacity(
        decoder.max_utf8_buffer_length_without_replacement(data.len())
        .expect("buffer size calculation overflowed"))  // Should be impossible (MAX_PLUGIN_DOCUMENT_LENGTH)
    ;

    let (decode_result, num_bytes_consumed) =
        decoder.decode_to_string_without_replacement(data, &mut string_buffer, true);

    match decode_result {
        DecoderResult::InputEmpty => Ok(string_buffer),
        DecoderResult::OutputFull => {
            // Since we preallocate a worst-case string, this *should* be impossible.
            error!("plugin output could not be decoded: output buffer was too small");
            Err(anyhow!(
                "failed to decode plugin output with encoding \"{}\": output buffer was too small",
                encoding.name()
            ))
        }
        DecoderResult::Malformed(sequence_len, sequence_len_consumed) => {
            error!(
                "plugin output could not be decoded: malformed sequence at byte index {} ({} bytes long, {} bytes consumed)",
                num_bytes_consumed, sequence_len, sequence_len_consumed
            );
            Err(anyhow!(
                "failed to decode plugin output with encoding \"{}\": bad input error",
                encoding.name()
            ))
        }
    }
}

fn decode_plugin_output(
    data: &[u8],
    configuration_encoding: Option<&'static Encoding>,
) -> anyhow::Result<String> {
    const UTF16_HIGH_BYTE_IDX: usize = if cfg!(target_endian = "little") { 1 } else { 0 };
    const UTF16_NATIVE: &'static Encoding = if cfg!(target_endian = "little") {
        encoding_rs::UTF_16LE
    } else {
        encoding_rs::UTF_16BE
    };

    if data.is_empty() {
        Ok(String::new())
    } else if let Some(encoding) = configuration_encoding {
        debug!(
            "Using configuration-specified encoding: {}",
            encoding.name()
        );
        decode_bytes_with_encoding(data, encoding)
    } else if let Some((encoding, bom_len_bytes)) = Encoding::for_bom(data) {
        debug!(
            "Found byte-order mark at start of plugin output; using encoding: {}",
            encoding.name()
        );
        decode_bytes_with_encoding(&data[bom_len_bytes..], encoding)
    } else if 2 <= data.len() && data[UTF16_HIGH_BYTE_IDX] == 0 {
        debug!(
            "Found NULL-byte offset {UTF16_HIGH_BYTE_IDX} in plugin output; using encoding: {}",
            UTF16_NATIVE.name()
        );
        decode_bytes_with_encoding(data, UTF16_NATIVE)
    } else {
        let native_decoder = crate::os_helpers::NativeDecoder::new();
        debug!(
            "No encoding could be detected from plugin output; trying {} instead",
            native_decoder.name()
        );
        native_decoder.decode(data)
    }
}

async fn get_plugin_output(
    command: &StringOrStringVec,
    timeout: &Duration,
    configuration_encoding: Option<&'static Encoding>,
) -> anyhow::Result<String> {
    let mut command_obj = CommandWrap::from(build_command_object(command)?);
    #[cfg(unix)]
    {
        command_obj.wrap(process_wrap::tokio::ProcessGroup::leader());
    }
    #[cfg(windows)]
    {
        command_obj.wrap(process_wrap::tokio::JobObject);
    }
    command_obj.wrap(KillOnDrop);

    let mut child = command_obj.spawn().context("plugin failed to start")?;

    drop(child.stdin().take());

    let mut stdout = child
        .stdout()
        .take()
        .ok_or(anyhow!("Could not get plugin stdout"))?;
    let read_stdout_fut = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut stdout_binary = Vec::<u8>::new();
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) => break, // EOF
                Ok(n) => {
                    stdout_binary.extend_from_slice(&buf[..n]);
                    if (MAX_PLUGIN_DOCUMENT_LENGTH as usize) < stdout_binary.len() {
                        return Err(anyhow!(
                            "plugin output must be less than {MAX_PLUGIN_DOCUMENT_LENGTH} bytes"
                        ));
                    }
                }
                Err(e) => {
                    return Err(e.into());
                }
            }
        }
        Ok(stdout_binary)
    });

    let stdout_binary: Vec<u8>;
    loop {
        tokio::select! {
            res = read_stdout_fut => {
                match res {
                    Ok(Ok(output)) => { stdout_binary = output; break; },
                    Ok(Err(e)) => { return Err(anyhow!("plugin error: {e:?}")); },
                    Err(e) => { return Err(anyhow!("error waiting on plugin reader: {e:?}")); }
                }
            },
            _ = tokio::time::sleep(*timeout) => {
                let _ = child.start_kill();
                drop(child);
                return Err(anyhow!("plugin timed out"));
            }
        }
    }

    let exit_status = match child.wait().await {
        Ok(es) => es,
        Err(e) => {
            return Err(anyhow!("error fetching plugin exit status: {e:?}"));
        }
    };

    let mut error_msg: Option<String> = None;
    if let Some(code) = exit_status.code() {
        if code == 0 {
            debug!("plugin exitted with RC={code}");
        } else {
            error!("plugin exitted with RC={code}");
            error_msg = Some(format!("plugin exitted with RC={code}"));
        }
    } else {
        error!("plugin exitted abnormally");
        error_msg = Some("plugin exitted abnormally".to_string());
    }

    let stdout_decoded = decode_plugin_output(stdout_binary.as_slice(), configuration_encoding)?;
    trace!("plugin output: {:?}", stdout_decoded.as_str());

    if let Some(error_msg) = error_msg {
        Err(anyhow!(error_msg))
    } else {
        Ok(stdout_decoded)
    }
}

pub async fn get_plugin_ip<T>(
    command: &StringOrStringVec,
    timeout: &Duration,
    encoding: Option<&'static Encoding>,
) -> anyhow::Result<Vec<T>>
where
    T: IpAddressV4orV6,
    <T as FromStr>::Err: ToString,
{
    let output = get_plugin_output(command, timeout, encoding).await?;

    let mut result = Vec::<T>::new();
    for line in output.as_str().lines() {
        match T::from_str(line) {
            Ok(ip) => {
                result.push(ip);
            }
            Err(e) => {
                return Err(anyhow!(
                    "failed to parse IP address from plugin: {}",
                    e.to_string()
                ))
            }
        };
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    static WEB_CLIENT_IGNORES_BAD_CERTS: LazyLock<Result<Client, reqwest::Error>> =
        LazyLock::new(|| {
            // SAFETY: Although this client needs a crypto provider, it's also possible that one
            // was already configured. (If so, this fails with an Err containing the existing
            // provider.)
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

            ClientBuilder::new()
                .redirect(Policy::none())
                .danger_accept_invalid_certs(true)
                .build()
        });

    fn get_url(server: &MockServer, suffix: &str, https: bool) -> Url {
        let base_result = server.url(suffix);
        let proto_result = if https {
            base_result.replace("http://", "https://")
        } else {
            base_result.replace("https://", "http://")
        };
        Url::parse(proto_result.as_str()).unwrap()
    }

    fn get_http_url(server: &MockServer, suffix: &str) -> Url {
        get_url(server, suffix, false)
    }

    fn get_https_url(server: &MockServer, suffix: &str) -> Url {
        get_url(server, suffix, true)
    }

    use httpmock::prelude::*;
    use ipnet::{IpAdd, IpSub, Ipv4Net, Ipv6Net};

    #[derive(Deserialize, Serialize, Debug)]
    struct SerdeDuration {
        #[serde(with = "serde_duration_f64")]
        timeout: Duration,
    }

    #[test]
    fn test_serialize_duration_to_toml() {
        let test_struct = SerdeDuration {
            timeout: Duration::from_secs_f64(1.5),
        };
        let maybe_toml = toml::to_string(&test_struct);
        assert!(maybe_toml.is_ok(), "err: {:?}", maybe_toml.unwrap_err());
        let toml_result = maybe_toml.unwrap();
        assert_eq!(toml_result.as_str().trim_end(), "timeout = 1.5");
    }

    #[test]
    fn test_parse_negative_duration_from_toml() {
        let toml_value: &str = "timeout = -1";
        let maybe_struct = toml::from_str::<SerdeDuration>(toml_value);
        assert!(maybe_struct.is_err(), "struct: {:?}", maybe_struct.unwrap());
        let err = maybe_struct.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("value cannot be negative: "), "{:?}", msg);
    }

    #[derive(Deserialize, Serialize, Debug)]
    struct SerdeEncoding {
        #[serde(with = "serde_encoding")]
        encoding: Option<&'static Encoding>,
    }

    #[test]
    fn test_serialize_encoding_utf8() {
        let test_struct = SerdeEncoding {
            encoding: Some(encoding_rs::UTF_8),
        };
        let toml_value = toml::to_string(&test_struct);
        assert!(toml_value.is_ok(), "err: {:?}", toml_value.unwrap_err());
        let value_string = toml_value.unwrap();
        assert_eq!(value_string.as_str().trim_end(), "encoding = \"UTF-8\"");
    }

    #[test]
    fn test_serialize_encoding_none() {
        let test_struct = SerdeEncoding { encoding: None };
        let toml_value = toml::to_string(&test_struct);
        assert!(toml_value.is_ok(), "err: {:?}", toml_value.unwrap_err());
        let value_string = toml_value.unwrap();
        assert_eq!(value_string.as_str().trim_end(), "");
    }

    #[test]
    fn test_deserialize_encoding_utf8() {
        let toml_value: &str = "encoding = \"utf-8\"";
        let maybe_struct = toml::from_str::<SerdeEncoding>(toml_value);
        assert!(maybe_struct.is_ok(), "err: {:?}", maybe_struct.unwrap_err());
        let result = maybe_struct.unwrap();
        assert_eq!(
            result.encoding,
            Some(encoding_rs::UTF_8),
            "{:?}",
            toml_value
        );

        let toml_value: &str = "encoding = \"UTF-8\"";
        let maybe_struct = toml::from_str::<SerdeEncoding>(toml_value);
        assert!(maybe_struct.is_ok(), "err: {:?}", maybe_struct.unwrap_err());
        let result = maybe_struct.unwrap();
        assert_eq!(
            result.encoding,
            Some(encoding_rs::UTF_8),
            "{:?}",
            toml_value
        );

        let toml_value: &str = "encoding = \"utf8\"";
        let maybe_struct = toml::from_str::<SerdeEncoding>(toml_value);
        assert!(maybe_struct.is_ok(), "err: {:?}", maybe_struct.unwrap_err());
        let result = maybe_struct.unwrap();
        assert_eq!(
            result.encoding,
            Some(encoding_rs::UTF_8),
            "{:?}",
            toml_value
        );
    }

    #[derive(Deserialize, Serialize, Debug)]
    struct SerdeUrl {
        #[serde(with = "serde_url")]
        url: Url,
    }

    #[test]
    fn test_serialize_url() {
        let test_struct = SerdeUrl {
            url: Url::parse("https://www.google.com/").unwrap(),
        };
        let maybe_toml = toml::to_string(&test_struct);
        assert!(maybe_toml.is_ok(), "err: {:?}", maybe_toml.unwrap_err());
        let toml_value = maybe_toml.unwrap();
        assert_eq!(
            toml_value.as_str().trim_end(),
            "url = \"https://www.google.com/\""
        );
    }

    #[test]
    fn test_deserialize_url() {
        let toml_value: &str = "url = \"http://localhost/\"";
        let maybe_struct = toml::from_str::<SerdeUrl>(toml_value);
        assert!(maybe_struct.is_ok(), "err: {:?}", maybe_struct.unwrap_err());
        let result = maybe_struct.unwrap();
        assert_eq!(
            result.url,
            Url::parse("http://localhost/").unwrap(),
            "{:?}",
            toml_value
        );
    }

    #[test]
    fn test_ipv4_is_global() {
        for (cidr, usage) in [
            ("10.0.0.0/8", "private range"),
            ("172.16.0.0/12", "private range"),
            ("192.168.0.0/16", "private range"),
            ("100.64.0.0/10", "Carrier-grade NAT"),
            ("127.0.0.0/8", "loopback"),
            ("169.254.0.0/16", "APIPA"),
            ("192.0.0.0/24", "IETF protocols"),
            ("192.0.2.0/24", "TEST-NET1"),
            ("198.18.0.0/15", "Benchmark testing"),
        ] {
            let net = Ipv4Net::from_str(cidr).unwrap();

            assert!(
                !IpAddressV4orV6::is_global(&net.addr()),
                "{}: expect non_global: {usage}",
                net.addr()
            );
            assert!(
                !IpAddressV4orV6::is_global(&net.broadcast()),
                "{}: expect non_global: {usage}",
                net.broadcast()
            );

            // The following assumes none of the non-global ranges directly butt up against another.
            let before_base = net.addr().saturating_sub(1);
            assert!(
                IpAddressV4orV6::is_global(&before_base),
                "{}: expect global: (before) {usage}",
                before_base
            );

            let after_broadcast = net.broadcast().saturating_add(1);
            assert!(
                IpAddressV4orV6::is_global(&after_broadcast),
                "{}: expect global: (after) {usage}",
                after_broadcast
            );
        }
    }

    #[test]
    fn test_ipv6_is_global() {
        for (cidr, usage, check_before_after) in [
            ("fe80::/10", "link-local", true),
            ("fc00::/7", "unique local addresses", true),
            ("::1/128", "loopback", false),
            ("::/128", "unspecified (all zeroes)", false),
        ] {
            let net = Ipv6Net::from_str(cidr).unwrap();

            assert!(
                !IpAddressV4orV6::is_global(&net.addr()),
                "{}: expect non_global: {usage}",
                net.addr()
            );
            assert!(
                !IpAddressV4orV6::is_global(&net.broadcast()),
                "{}: expect non_global: {usage}",
                net.broadcast()
            );

            if check_before_after {
                // The following assumes none of the non-global ranges directly butt up against another.
                let before_base = net.addr().saturating_sub(1);
                assert!(
                    IpAddressV4orV6::is_global(&before_base),
                    "{}: expect global: (before) {usage}",
                    before_base
                );

                let after_broadcast = net.broadcast().saturating_add(1);
                assert!(
                    IpAddressV4orV6::is_global(&after_broadcast),
                    "{}: expect global: (after) {usage}",
                    after_broadcast
                );
            }
        }
    }

    #[test]
    fn test_web_services_document_no_charset() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let server = MockServer::start();
        let weg_page_mock = server.mock(|when, then| {
            when.method(GET).path("/");

            then.status(200)
                .header("content-type", "text/html")
                .body("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n");
        });

        let client = (*WEB_CLIENT).as_ref().unwrap();

        let tests = [
            None,
            Some(encoding_rs::WINDOWS_1252),
            Some(encoding_rs::UTF_8),
        ];
        for encoding in tests {
            let content = async_runtime
                .block_on(get_web_service_document::<false>(
                    client,
                    &get_http_url(&server, "/"),
                    &Duration::from_secs(30),
                    encoding,
                ))
                .unwrap();

            assert_eq!(
                content,
                "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n"
            );
        }

        weg_page_mock.assert_calls(tests.len());
    }

    #[test]
    fn test_web_services_document_explicit_charset() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let expected_content =
            "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n";
        let expected_content_utf16: Vec<u8> = expected_content
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();

        let server = MockServer::start();
        let weg_page_mock_utf8 = server.mock(|when, then| {
            when.method(GET).path("/utf8");
            then.status(200)
                .header("content-type", "text/html; charset=utf8")
                .body(expected_content);
        });
        let weg_page_mock_utf16le = server.mock(|when, then| {
            when.method(GET).path("/utf16le");
            then.status(200)
                .header("content-type", "text/html; charset=utf-16le")
                .body(expected_content_utf16);
        });

        let client = (*WEB_CLIENT).as_ref().unwrap();

        let test_paths = ["/utf8", "/utf16le"];
        for test_path in test_paths {
            let content = async_runtime
                .block_on(get_web_service_document::<false>(
                    client,
                    &get_http_url(&server, test_path),
                    &Duration::from_secs(30),
                    None,
                ))
                .unwrap();

            assert_eq!(content, expected_content);
        }

        weg_page_mock_utf8.assert();
        weg_page_mock_utf16le.assert();
    }

    #[test]
    fn test_web_services_document_timeout() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let server = MockServer::start();
        let weg_page_mock = server.mock(|when, then| {
            when.method(GET).path("/");

            then.status(200)
                .header("content-type", "text/html")
                .delay(Duration::from_secs(10))
                .body("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n");
        });

        let client = (*WEB_CLIENT).as_ref().unwrap();

        let content = async_runtime.block_on(get_web_service_document::<true>(
            client,
            &get_http_url(&server, "/"),
            &Duration::from_secs_f32(0.1f32),
            None,
        ));

        assert!(
            content.is_err(),
            "expected error; got instead: {:?}",
            content.unwrap()
        );
        let error = content.unwrap_err();
        let msg = error.to_string();
        assert!(msg.ends_with("TimedOut"), "msg={msg:?}");

        weg_page_mock.assert();
    }

    #[test]
    fn test_web_services_document_not_found() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let server = MockServer::start();
        let weg_page_mock = server.mock(|when, then| {
            when.method(GET).path("/");

            then.status(404)
                .header("content-type", "text/html")
                .body("<HTML><HEAD><TITLE>404</TITLE></HEAD><BODY>Not found</BODY></HTML>\n");
        });

        let client = (*WEB_CLIENT).as_ref().unwrap();

        let content = async_runtime.block_on(get_web_service_document::<true>(
            client,
            &get_http_url(&server, "/"),
            &Duration::from_secs_f32(0.1f32),
            None,
        ));

        assert!(
            content.is_err(),
            "expected error; got instead: {:?}",
            content.unwrap()
        );
        let error = content.unwrap_err();
        let msg = error.to_string();
        assert!(msg.contains(": 404"), "msg={msg:?}");

        weg_page_mock.assert();
    }

    #[test]
    fn test_web_services_document_too_long() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        // This is a whimsical construction that should exceed our maximum document size.
        let response_data = {
            let prefix = b"A whole lot of whitespace follows!\n";
            let suffix = b"That was A LOT of whitespace!\n";
            let data_len = MAX_WEB_SERVICE_DOCUMENT_LENGTH as usize + prefix.len() + suffix.len();
            let mut data = vec![0x20u8; data_len];

            data[0..(prefix.len())].copy_from_slice(prefix);
            data[(data_len - suffix.len())..].copy_from_slice(suffix);
            data
        };

        let server = MockServer::start();
        let weg_page_mock = server.mock(|when, then| {
            when.method(GET).path("/");

            then.status(200)
                .header("content-type", "text/html")
                .body(response_data);
        });

        let client = (*WEB_CLIENT).as_ref().unwrap();

        let content = async_runtime.block_on(get_web_service_document::<true>(
            client,
            &get_http_url(&server, "/"),
            &Duration::from_secs_f32(0.1f32),
            None,
        ));

        assert!(
            content.is_err(),
            "expected error; got instead: {:?}",
            content.unwrap()
        );
        let error = content.unwrap_err();
        let msg = error.to_string();
        assert!(
            msg.contains("Content-Length") && msg.contains(") too long (max="),
            "msg={msg:?}"
        );

        weg_page_mock.assert();
    }

    #[test]
    fn test_web_services_https() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let server = MockServer::start();
        let weg_page_mock = server.mock(|when, then| {
            when.method(GET).path("/");
            then.status(200)
                .header("Content-Type", "text/html")
                .body("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n");
        });

        let client = (*WEB_CLIENT_IGNORES_BAD_CERTS).as_ref().unwrap();

        let content = async_runtime.block_on(get_web_service_document::<true>(
            &client,
            &get_https_url(&server, "/"),
            &Duration::from_secs_f32(0.5f32),
            None,
        ));

        assert!(
            content.is_ok(),
            "expected content; got instead: {:?}",
            content.unwrap_err()
        );
        let content: String = content.unwrap();
        assert!(
            content.contains("<BODY>Success</BODY>"),
            "content={content:?}"
        );

        weg_page_mock.assert();
    }

    #[test]
    fn test_plugin_output_no_encoding() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let content = async_runtime
            .block_on(get_plugin_output(
                &StringOrStringVec::String("echo Hello!".to_string()),
                &Duration::from_secs(10),
                None,
            ))
            .unwrap();

        // Trim off trailing newline - regardless of specific format.
        let content_rstripped = content.trim_end_matches(&['\r', '\n'][..]);

        assert_eq!(content_rstripped, "Hello!");
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn test_plugin_output_utf16() {
        let encoding = encoding_rs::UTF_16LE;

        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let msg = "Hello, world!";

        let command: StringOrStringVec = if cfg!(windows) {
            StringOrStringVec::Vec(
                    vec!(
                        format!(
                            "{}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                            std::env::var("SystemRoot").unwrap()
                        ),
                        "-NoLogo".to_owned(),
                        "-NoProfile".to_owned(),
                        "-NonInteractive".to_owned(),
                        "-WindowStyle".to_owned(), "hidden".to_owned(),
                        "-Command".to_owned(),
                        format!("[Console]::OutputEncoding = [System.Text.Encoding]::Unicode; Write-Host '{msg}'")
                    )
                )
        } else if cfg!(unix) {
            let mut arg_str = String::with_capacity(msg.len() * 4);
            for code_unit in msg.encode_utf16() {
                for b in code_unit.to_le_bytes() {
                    arg_str.push_str(format!("\\x{b:02X}").as_str());
                }
            }

            StringOrStringVec::Vec(
                vec!(
                    "printf".to_owned(),
                    arg_str
                )
            )
            /*
            let mut cmd_str = String::with_capacity(msg.len() * 8 + 16);

            cmd_str.push_str("printf '");
            for code_unit in msg.encode_utf16() {
                for b in code_unit.to_le_bytes() {
                    cmd_str.push_str(format!("\\x{b:02X}").as_str());
                }
            }
            cmd_str.push_str("'");

            StringOrStringVec::String(cmd_str)
            */
        } else {
            panic!("platform not supported for this test");
        };

        let content = async_runtime
            .block_on(get_plugin_output(
                &command,
                &Duration::from_secs(10),
                Some(encoding),
            ))
            .unwrap();
        let content_trimmed = content.trim_end();
        assert_eq!(content_trimmed, msg);
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn test_plugin_timeout() {
        let async_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let command = if cfg!(windows) {
            StringOrStringVec::String("timeout /t 10 >NUL && echo Hello!".to_string())
        } else {
            StringOrStringVec::String("sleep 10 && echo Hello!".to_string())
        };

        let result = async_runtime.block_on(get_plugin_output(
            &command,
            &Duration::from_secs_f32(0.1f32),
            None,
        ));

        assert!(
            result.is_err(),
            "expected error; got: {:?}",
            result.unwrap()
        );
        let error = result.unwrap_err();
        let msg = error.to_string();
        assert!(msg.contains("plugin timed out"), "msg={msg:?}");
    }

    #[test]
    fn test_algorithm_combos_empty() {
        let vec = Vec::<AlgorithmSpecification>::new();
        for is_ipv6 in [false, true] {
            let r = AlgorithmSpecification::validate_combination(vec.as_slice(), is_ipv6);
            assert!(
                r.is_ok(),
                "ipVersion={}, err={:?}",
                if is_ipv6 { '6' } else { '4' },
                r.unwrap_err()
            );
        }
    }

    static ALGO_DEFAULT_PUB_IP: LazyLock<AlgorithmSpecification> =
        LazyLock::new(|| AlgorithmSpecification::DefaultPublicIp {
            skip_empty_result: false,
        });
    static ALGO_IGP: LazyLock<AlgorithmSpecification> =
        LazyLock::new(|| AlgorithmSpecification::InternetGatewayProtocol {
            timeout: Duration::from_secs(10),
            skip_empty_result: false,
        });
    static ALGO_PLUGIN_SIMPLE: LazyLock<AlgorithmSpecification> =
        LazyLock::new(|| AlgorithmSpecification::Plugin {
            command: StringOrStringVec::String("/bin/false".to_string()),
            timeout: Duration::from_secs(10),
            encoding: None,
            skip_empty_result: false,
        });
    static ALGO_WEB_SERVICE_SIMPLE: LazyLock<AlgorithmSpecification> =
        LazyLock::new(|| AlgorithmSpecification::WebService {
            url: Url::parse("http://whatismyipaddress.com/").unwrap(),
            timeout: Duration::from_secs(10),
            default_encoding: None,
            skip_empty_result: false,
        });

    #[test]
    fn test_algorithm_standard_algos_okay_on_their_own() {
        for algo in [
            &*ALGO_DEFAULT_PUB_IP,
            &*ALGO_PLUGIN_SIMPLE,
            &*ALGO_WEB_SERVICE_SIMPLE,
        ] {
            let vec = vec![algo.clone()];
            for is_ipv6 in [false, true] {
                let supports_ip_version = if is_ipv6 {
                    algo.supports_ipv6()
                } else {
                    algo.supports_ipv4()
                };
                if supports_ip_version {
                    let r = AlgorithmSpecification::validate_combination(vec.as_slice(), is_ipv6);
                    assert!(
                        r.is_ok(),
                        "algo={}, ipVersion={}, err={:?}",
                        algo,
                        if is_ipv6 { '6' } else { '4' },
                        r.unwrap_err()
                    );
                } else {
                    let r = std::panic::catch_unwind(|| {
                        let _ = AlgorithmSpecification::validate_combination(vec.as_slice(), true);
                    });
                    assert!(
                        r.is_err(),
                        "algo={}, ipVersion={}",
                        algo,
                        if is_ipv6 { '6' } else { '4' }
                    );
                }
            }
        }
    }

    #[test]
    fn test_algorithm_combos_none_always_panics() {
        let vec = vec![AlgorithmSpecification::None];
        for is_ipv6 in [false, true] {
            let r = AlgorithmSpecification::validate_combination(vec.as_slice(), is_ipv6);
            assert!(
                r.is_ok(),
                "none alone should be okay; ipVersion={0}",
                if is_ipv6 { '6' } else { '4' }
            );
        }

        for algo in [
            &*ALGO_DEFAULT_PUB_IP,
            &*ALGO_IGP,
            &*ALGO_PLUGIN_SIMPLE,
            &*ALGO_WEB_SERVICE_SIMPLE,
        ] {
            let vec_none_first = vec![AlgorithmSpecification::None, algo.clone()];
            let vec_none_last = vec![algo.clone(), AlgorithmSpecification::None];
            for is_ipv6 in [false, true] {
                let supports_ip_version = if is_ipv6 {
                    algo.supports_ipv6()
                } else {
                    algo.supports_ipv4()
                };
                if supports_ip_version {
                    let r = AlgorithmSpecification::validate_combination(
                        vec_none_first.as_slice(),
                        is_ipv6,
                    );
                    assert!(
                        r.is_err(),
                        "None before valid item should not validate; algo={}, ipVersion={}",
                        algo,
                        if is_ipv6 { '6' } else { '4' }
                    );

                    let r = AlgorithmSpecification::validate_combination(
                        vec_none_last.as_slice(),
                        is_ipv6,
                    );
                    assert!(
                        r.is_err(),
                        "None after valid item should not validate; algo={}, ipVersion={}",
                        algo,
                        if is_ipv6 { '6' } else { '4' }
                    );
                }
            }
        }
    }

    #[test]
    fn test_algorithm_combos_different_urls_okay() {
        let other = AlgorithmSpecification::WebService {
            url: Url::parse("http://example.com/").unwrap(),
            timeout: Duration::from_secs(1),
            default_encoding: None,
            skip_empty_result: false,
        };
        let vec = vec![other, ALGO_WEB_SERVICE_SIMPLE.clone()];
        for is_ipv6 in [false, true] {
            let r = AlgorithmSpecification::validate_combination(vec.as_slice(), is_ipv6);
            assert!(
                r.is_ok(),
                "algos={:?}, ipVersion={}, err={:?}",
                vec,
                if is_ipv6 { '6' } else { '4' },
                r.unwrap_err()
            );
        }
    }

    #[test]
    fn test_algorithm_combos_same_url_not_okay() {
        // Make another WebService algo -- same url, but other options all differ
        let other = if let AlgorithmSpecification::WebService {
            url,
            timeout,
            default_encoding,
            skip_empty_result: _,
        } = &*ALGO_WEB_SERVICE_SIMPLE
        {
            AlgorithmSpecification::WebService {
                url: url.clone(),
                timeout: timeout.clone() + Duration::from_mins(1),
                default_encoding: if default_encoding.is_some() {
                    None
                } else {
                    Some(encoding_rs::UTF_8)
                },
                skip_empty_result: true,
            }
        } else {
            panic!("It should not be possible to get here.");
        };

        let vec = vec![other, ALGO_WEB_SERVICE_SIMPLE.clone()];
        for is_ipv6 in [false, true] {
            let r = AlgorithmSpecification::validate_combination(vec.as_slice(), is_ipv6);
            assert!(
                r.is_err(),
                "algos={:?}, ipVersion={}",
                vec,
                if is_ipv6 { '6' } else { '4' }
            );
        }
    }

    #[test]
    fn test_algorithm_combos_different_plugins_okay() {
        let other = AlgorithmSpecification::Plugin {
            command: StringOrStringVec::String("/not/a/real/command".to_string()),
            timeout: Duration::from_secs(1),
            encoding: None,
            skip_empty_result: false,
        };
        let vec = vec![other, ALGO_PLUGIN_SIMPLE.clone()];
        for is_ipv6 in [false, true] {
            let r = AlgorithmSpecification::validate_combination(vec.as_slice(), is_ipv6);
            assert!(
                r.is_ok(),
                "algos={:?}, ipVersion={}, err={:?}",
                vec,
                if is_ipv6 { '6' } else { '4' },
                r.unwrap_err()
            );
        }
    }

    #[test]
    fn test_algorithm_combos_same_plugin_not_okay() {
        // Make another WebService algo -- same url, but other options all differ
        let other = if let AlgorithmSpecification::Plugin {
            command,
            timeout,
            encoding,
            skip_empty_result: _,
        } = &*ALGO_PLUGIN_SIMPLE
        {
            AlgorithmSpecification::Plugin {
                command: command.clone(),
                timeout: timeout.clone() + Duration::from_mins(1),
                encoding: if encoding.is_some() {
                    None
                } else {
                    Some(encoding_rs::UTF_8)
                },
                skip_empty_result: true,
            }
        } else {
            panic!("It should not be possible to get here.");
        };

        let vec = vec![other, ALGO_PLUGIN_SIMPLE.clone()];
        for is_ipv6 in [false, true] {
            let r = AlgorithmSpecification::validate_combination(vec.as_slice(), is_ipv6);
            assert!(
                r.is_err(),
                "algos={:?}, ipVersion={}",
                vec,
                if is_ipv6 { '6' } else { '4' }
            );
        }
    }
}
