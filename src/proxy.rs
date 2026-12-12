#[derive(Debug, Clone)]
pub struct ProxyEndpoint {
  /// Proxy server host (e.g. 192.168.0.100, localhost, example.com, etc.)
  pub host: String,
  /// Proxy server port (e.g. 1080, 3128, etc.)
  pub port: String,
}

impl ProxyEndpoint {
  /// Reject hosts and ports that cannot be passed to a proxy API without panicking.
  ///
  /// An empty value, an interior NUL, or a port that is not `1..=65535` becomes
  /// [`crate::Error::ProxyEndpointCreationFailed`] instead of an unwrap later.
  /// Reject hosts and ports that cannot be turned into a Network.framework endpoint.
  ///
  /// Only the macOS proxy path calls this. Other platforms keep their existing
  /// proxy strings, so this method is unused in those builds.
  #[allow(dead_code)]
  pub(crate) fn validate(&self) -> crate::Result<()> {
    let port_ok = self
      .port
      .parse::<u16>()
      .map(|port| port != 0)
      .unwrap_or(false);
    if self.host.is_empty()
      || self.port.is_empty()
      || self.host.as_bytes().contains(&0)
      || self.port.as_bytes().contains(&0)
      || !port_ok
    {
      Err(crate::Error::ProxyEndpointCreationFailed)
    } else {
      Ok(())
    }
  }
}

#[derive(Debug, Clone)]
pub enum ProxyConfig {
  /// Connect to proxy server via HTTP CONNECT
  Http(ProxyEndpoint),
  /// Connect to proxy server via SOCKSv5
  Socks5(ProxyEndpoint),
}
