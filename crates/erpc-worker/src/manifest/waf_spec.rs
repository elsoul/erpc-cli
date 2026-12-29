// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `[waf]` manifest section and `OffOr<T>` toggleable settings.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::server::NewConnections;
#[cfg(doc)]
use crate::waf::MIN_LISTEN_PORT;
use crate::waf::{Ban, Rate, WafConfig};

/// What `[waf]` says of a protection that can be turned off: `false`, or
/// the protection's own value. A key left out is the default, which is why
/// `true` is not read: it would say nothing the file does not say without
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffOr<T> {
    /// `false`: off.
    Off,
    /// Its own value.
    On(T),
}

impl<T> OffOr<T> {
    /// What is in force: `default` where the file says nothing, nothing
    /// where it says `false`.
    fn in_force(said: Option<Self>, default: Option<T>) -> Option<T> {
        match said {
            None => default,
            Some(Self::Off) => None,
            Some(Self::On(value)) => Some(value),
        }
    }
}

impl<T: Serialize> Serialize for OffOr<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Off => s.serialize_bool(false),
            Self::On(value) => value.serialize(s),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for OffOr<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::value::MapAccessDeserializer;
        use serde::de::{Error, IntoDeserializer as _, MapAccess, Visitor};

        struct Read<T>(core::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for Read<T> {
            type Value = OffOr<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`false` to turn it off, or its own value")
            }

            fn visit_bool<E: Error>(self, on: bool) -> Result<Self::Value, E> {
                if on {
                    return Err(E::custom(
                        "`true` is not a value here: leave the key out for the default, give \
                         its own value, or `false` to turn it off",
                    ));
                }
                Ok(OffOr::Off)
            }

            fn visit_i64<E: Error>(self, n: i64) -> Result<Self::Value, E> {
                T::deserialize(n.into_deserializer()).map(OffOr::On)
            }

            fn visit_u64<E: Error>(self, n: u64) -> Result<Self::Value, E> {
                T::deserialize(n.into_deserializer()).map(OffOr::On)
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(OffOr::On)
            }
        }

        d.deserialize_any(Read(core::marker::PhantomData))
    }
}

/// `[waf]`: the app is reached from outside through a web application
/// firewall, an HTTP proxy `deploy` runs in front of it on the server
/// ([`crate::waf`]). The proxy listens on `port`, which is then the port
/// `firewall.app_allow` opens, and forwards what its rules let through to
/// the app on loopback at `run.port`, which is never opened.
///
/// Only `port` is required. Every other key left out is its default
/// ([`WafConfig::default_for`] for the proxy's, [`NewConnections::DEFAULT`]
/// for the firewall's); `rate`, `max_connections_per_address`, `ban` and
/// `new_connections` are turned off with `false`. What each key means, and
/// its bounds, is on the field of the same name in [`WafConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waf {
    /// The public TCP port the WAF listens on: [`MIN_LISTEN_PORT`] or
    /// above, and not `run.port`.
    pub port: u16,
    /// The methods forwarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    /// The paths forwarded; none listed is every path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_paths: Option<Vec<String>>,
    /// The paths refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_paths: Option<Vec<String>>,
    /// The largest request body forwarded, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// The largest request head, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_header_bytes: Option<u32>,
    /// The request rate allowed from one client address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<OffOr<Rate>>,
    /// How many connections one client address may hold at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections_per_address: Option<OffOr<u32>>,
    /// When an address that keeps being blocked is refused altogether.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ban: Option<OffOr<Ban>>,
    /// Whether requests that look like a scanner's are refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_probes: Option<bool>,
    /// How many seconds a client has to send a request's head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_timeout_secs: Option<u32>,
    /// How many seconds a request's body may take in all, the time the
    /// proxy waits on the app for not counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_timeout_secs: Option<u32>,
    /// How many seconds the app has to start answering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_timeout_secs: Option<u32>,
    /// The firewall's own limit on new connections to `port` from one
    /// client address, which holds before the proxy sees a connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_connections: Option<OffOr<NewConnections>>,
}

impl Waf {
    /// The proxy's config for worker `id`, whose app listens on
    /// `run_port`: listening on every IPv4 address at `port`, forwarding
    /// to loopback, each key the file has over its default.
    #[must_use]
    pub fn config(&self, id: &str, run_port: u16) -> WafConfig {
        use core::net::{Ipv4Addr, SocketAddr};
        let default = WafConfig::default_for(
            id,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.port)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, run_port)),
        );
        WafConfig {
            methods: self.methods.clone().unwrap_or(default.methods),
            allow_paths: self.allow_paths.clone().unwrap_or(default.allow_paths),
            deny_paths: self.deny_paths.clone().unwrap_or(default.deny_paths),
            max_body_bytes: self.max_body_bytes.unwrap_or(default.max_body_bytes),
            max_header_bytes: self.max_header_bytes.unwrap_or(default.max_header_bytes),
            rate: OffOr::in_force(self.rate, default.rate),
            max_connections_per_address: OffOr::in_force(
                self.max_connections_per_address,
                default.max_connections_per_address,
            ),
            ban: OffOr::in_force(self.ban, default.ban),
            block_probes: self.block_probes.unwrap_or(default.block_probes),
            header_timeout_secs: self
                .header_timeout_secs
                .unwrap_or(default.header_timeout_secs),
            body_timeout_secs: self.body_timeout_secs.unwrap_or(default.body_timeout_secs),
            upstream_timeout_secs: self
                .upstream_timeout_secs
                .unwrap_or(default.upstream_timeout_secs),
            ..default
        }
    }

    /// The firewall's limit on new connections to the WAF's port, when it
    /// has one.
    #[must_use]
    pub fn new_connections(&self) -> Option<NewConnections> {
        OffOr::in_force(self.new_connections, Some(NewConnections::DEFAULT))
    }
}
