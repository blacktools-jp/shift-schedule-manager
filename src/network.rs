use std::fmt::{Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use axum::http::HeaderMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxyConfig {
    ranges: Vec<IpRange>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct IpRange {
    network: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyConfigError {
    EmptyEntry,
    InvalidAddress,
    InvalidPrefix,
}

impl Display for ProxyConfigError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("trusted proxy CIDR configuration is invalid")
    }
}

impl std::error::Error for ProxyConfigError {}

impl TrustedProxyConfig {
    pub fn parse(value: &str) -> Result<Self, ProxyConfigError> {
        if value.trim().is_empty() {
            return Ok(Self::default());
        }
        let ranges = value
            .split(',')
            .map(str::trim)
            .map(IpRange::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { ranges })
    }

    pub fn from_env() -> Result<Self, ProxyConfigError> {
        let value = std::env::var("PALLOG_TRUSTED_PROXY_CIDRS").unwrap_or_default();
        Self::parse(&value)
    }

    pub fn client_ip(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let peer_ip = peer.ip();
        if !self.is_trusted(peer_ip) {
            return peer_ip;
        }

        if let Some(ip) = headers
            .get("cf-connecting-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok())
        {
            return ip;
        }

        let Some(chain) = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
        else {
            return peer_ip;
        };
        let addresses = chain
            .split(',')
            .map(str::trim)
            .map(str::parse::<IpAddr>)
            .collect::<Result<Vec<_>, _>>();
        let Ok(addresses) = addresses else {
            return peer_ip;
        };

        let mut client = peer_ip;
        for address in addresses.into_iter().rev() {
            if !self.is_trusted(client) {
                break;
            }
            client = address;
        }
        client
    }

    fn is_trusted(&self, address: IpAddr) -> bool {
        self.ranges.iter().any(|range| range.contains(address))
    }
}

impl IpRange {
    fn parse(value: &str) -> Result<Self, ProxyConfigError> {
        if value.is_empty() {
            return Err(ProxyConfigError::EmptyEntry);
        }
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (
                address
                    .parse::<IpAddr>()
                    .map_err(|_| ProxyConfigError::InvalidAddress)?,
                prefix
                    .parse::<u8>()
                    .map_err(|_| ProxyConfigError::InvalidPrefix)?,
            ),
            None => (
                value
                    .parse::<IpAddr>()
                    .map_err(|_| ProxyConfigError::InvalidAddress)?,
                match value
                    .parse::<IpAddr>()
                    .map_err(|_| ProxyConfigError::InvalidAddress)?
                {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                },
            ),
        };
        let max_prefix = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(ProxyConfigError::InvalidPrefix);
        }
        Ok(Self {
            network: address,
            prefix,
        })
    }

    fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                mask_v4(network, self.prefix) == mask_v4(address, self.prefix)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                mask_v6(network, self.prefix) == mask_v6(address, self.prefix)
            }
            _ => false,
        }
    }
}

fn mask_v4(address: Ipv4Addr, prefix: u8) -> u32 {
    let bits = u32::from(address);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    bits & mask
}

fn mask_v6(address: Ipv6Addr, prefix: u8) -> u128 {
    let bits = u128::from(address);
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    bits & mask
}

#[cfg(test)]
mod tests {
    use super::{ProxyConfigError, TrustedProxyConfig};
    use axum::http::{HeaderMap, HeaderValue};
    use std::net::SocketAddr;

    #[test]
    fn untrusted_peers_cannot_choose_their_rate_limit_ip_with_forwarding_headers() {
        let proxies = TrustedProxyConfig::parse("10.0.0.0/8").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        let peer: SocketAddr = "192.0.2.8:443".parse().unwrap();

        assert_eq!(
            proxies.client_ip(peer, &headers),
            "192.0.2.8".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn trusted_cloudflare_proxy_uses_its_client_ip_header() {
        let proxies = TrustedProxyConfig::parse("173.245.48.0/20").unwrap();
        let peer: SocketAddr = "173.245.48.10:443".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));

        assert_eq!(
            proxies.client_ip(peer, &headers),
            "203.0.113.5".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn trusted_proxy_x_forwarded_for_walks_the_chain_from_the_right() {
        let proxies = TrustedProxyConfig::parse("10.0.0.0/8").unwrap();
        let peer: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.5, 10.0.0.1"),
        );

        assert_eq!(
            proxies.client_ip(peer, &headers),
            "203.0.113.5".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn local_caddy_forwarded_ip_is_trusted_only_from_loopback() {
        let proxies = TrustedProxyConfig::parse("127.0.0.1/32").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.5"));
        let loopback_peer: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let external_peer: SocketAddr = "192.0.2.8:3000".parse().unwrap();

        assert_eq!(
            proxies.client_ip(loopback_peer, &headers),
            "203.0.113.5".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(
            proxies.client_ip(external_peer, &headers),
            "192.0.2.8".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn rejects_malformed_proxy_network_configuration() {
        assert_eq!(
            TrustedProxyConfig::parse("10.0.0.0/33"),
            Err(ProxyConfigError::InvalidPrefix)
        );
        assert_eq!(
            TrustedProxyConfig::parse("10.0.0.1,"),
            Err(ProxyConfigError::EmptyEntry)
        );
    }
}
