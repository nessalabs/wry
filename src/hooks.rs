//! Shared types and pure helpers for the native webview hooks.
//!
//! Platform modules turn these values into WebKit, WebView2, and WebKitGTK calls.
//! Nothing in this module touches FFI, so the decision logic can be tested on every host.

use crate::Error;

/// A script queued until the document is ready to evaluate it.
#[derive(Clone, Debug, PartialEq, Eq)]
// Queued by macOS and Linux. Windows evaluates immediately.
#[allow(dead_code)]
pub(crate) struct PendingScript {
  pub source: String,
  pub world: Option<String>,
}

/// An initialization script that runs in a named isolated content world.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IsolatedWorldScript {
  pub script: String,
  pub for_main_frame_only: bool,
  pub world: String,
}

/// A client certificate the host wants the webview to present.
///
/// Supply either a PEM certificate plus private key, or a PKCS#12 (`PFX`) blob.
/// PKCS#12 is the reliable way to attach a private key on macOS and Windows.
/// Linux accepts a PEM certificate and PEM private key via `GTlsCertificate`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientCertificate {
  /// PEM-encoded X.509 certificate or chain, leaf first.
  pub certificate_pem: String,
  /// PEM-encoded private key, when it is not already inside `certificate_pem`.
  pub private_key_pem: Option<String>,
  /// DER-encoded PKCS#12 / PFX containing the certificate and private key.
  pub pkcs12_der: Option<Vec<u8>>,
  /// Password for an encrypted private key or PKCS#12 blob. Empty when unset.
  pub password: Option<String>,
}

/// A client certificate the platform can already present without importing anything.
///
/// On Windows these are the mutually trusted certificates WebView2 enumerated for
/// the challenge. On macOS and Linux the list is empty; present a [`ClientCertificate`]
/// instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailableClientCertificate {
  /// PEM encoding of the certificate.
  pub pem: String,
  /// Platform display name, when one is available.
  pub display_name: String,
}

/// Why the webview is asking the host to participate in a TLS handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticationChallengeKind {
  /// The server requested a client certificate.
  ClientCertificate {
    /// Issuer names the server advertised, when the platform exposes them.
    /// Windows provides the WebView2 allowed-authority strings. Other platforms
    /// leave this empty.
    acceptable_issuers: Vec<String>,
    /// Certificates the platform can select immediately.
    available: Vec<AvailableClientCertificate>,
  },
  /// The server certificate must be evaluated.
  ///
  /// `server_certificate_pem` is set when the platform has already exposed the leaf.
  /// `error` is set when the platform has already rejected the certificate.
  ServerTrust {
    server_certificate_pem: Option<String>,
    error: Option<String>,
  },
}

/// A TLS client-certificate or server-trust challenge.
///
/// HTTP authentication (basic, digest, NTLM, negotiate) is intentionally not
/// represented. Those challenges keep the webview's historical behavior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticationChallenge {
  /// Hostname from the protection space or the request URI.
  pub host: String,
  /// TCP port. `0` when the platform did not report one.
  pub port: u16,
  /// Whether the challenge is for the proxy rather than the origin.
  pub is_proxy: bool,
  /// Which kind of TLS decision the host is being asked to make.
  pub kind: AuthenticationChallengeKind,
}

/// How the host wants a TLS challenge to be resolved.
///
/// [`AuthenticationChallengeResponse::PerformDefault`] is what wry does when no
/// handler is installed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticationChallengeResponse {
  /// Continue with the webview's built-in handling.
  PerformDefault,
  /// Reject the challenge.
  Cancel,
  /// Present this client certificate.
  ///
  /// On Windows, `certificate.certificate_pem` is matched against
  /// [`AuthenticationChallengeKind::ClientCertificate::available`]. A `pkcs12_der`
  /// is imported into the current user's personal certificate store so a later
  /// challenge can select it. WebView2 can only select a certificate that is
  /// already in that collection for the current event.
  UseClientCertificate(ClientCertificate),
  /// Select [`AuthenticationChallengeKind::ClientCertificate::available`] by index.
  SelectAvailableClientCertificate(usize),
  /// Trust the server when it chains to the system roots **or** to a certificate
  /// in this PEM bundle.
  ///
  /// System anchors stay in place:
  /// macOS calls `SecTrustSetAnchorCertificatesOnly(false)`, Windows builds a
  /// chain engine whose exclusive roots are the system root store plus this
  /// bundle, and Linux verifies with the default `GTlsDatabase` and then with
  /// each extra CA.
  TrustWithExtraAnchors { extra_ca_pem: String },
}

/// Handler stored on [`crate::WebViewAttributes`].
pub(crate) type AuthenticationHandler =
  Box<dyn Fn(AuthenticationChallenge) -> AuthenticationChallengeResponse>;

/// Require a non-empty content-world name.
pub(crate) fn require_world_name(world: &str) -> crate::Result<()> {
  if world.is_empty() {
    Err(Error::InvalidContentWorld)
  } else {
    Ok(())
  }
}

/// Decide whether a navigation is allowed.
///
/// `top_level_allow` is the existing navigation handler's answer, or `true` when
/// that handler is not installed. `frame_allow` is `None` when no frame handler
/// is installed, which leaves the historical result untouched.
///
/// A subframe is allowed only when the top-level handler allows it (so existing
/// callers keep filtering subframes on macOS and Linux, where they already see
/// those navigations) and the frame handler allows it.
// Used by macOS and Linux. Windows frame events do not consult the top-level handler.
#[allow(dead_code)]
pub(crate) fn allow_navigation(
  is_main_frame: bool,
  top_level_allow: bool,
  frame_allow: Option<bool>,
) -> bool {
  match (is_main_frame, frame_allow) {
    (_, None) => top_level_allow,
    (true, Some(_)) => top_level_allow,
    (false, Some(allow)) => top_level_allow && allow,
  }
}

/// A frame name that WebKitGTK uses for a named subframe.
///
/// The main frame's name is null. Unnamed iframes also have a null name, so this
/// is only a positive signal: a non-empty name is definitely not the main frame.
// WebKitGTK only. macOS has `isMainFrame` and Windows has a separate event.
#[allow(dead_code)]
pub(crate) fn is_named_subframe(frame_name: Option<&str>) -> bool {
  frame_name.map(|name| !name.is_empty()).unwrap_or(false)
}

/// Host portion of an absolute URL, without brackets or a port.
#[allow(dead_code)]
pub(crate) fn host_of_url(url: &str) -> Option<&str> {
  let rest = url.split_once("://")?.1;
  let hostport = rest.split(['/', '?', '#']).next()?;
  let hostport = hostport.rsplit('@').next()?;
  if let Some(host) = hostport.strip_prefix('[') {
    return host.split(']').next();
  }
  Some(hostport.split(':').next()?)
}

/// PEM blocks, each including its BEGIN/END armor.
pub(crate) fn pem_blocks(input: &str) -> Vec<String> {
  let mut blocks = Vec::new();
  let mut current: Option<Vec<&str>> = None;
  for line in input.lines() {
    let trimmed = line.trim();
    if trimmed.starts_with("-----BEGIN ") {
      current = Some(vec![trimmed]);
    } else if trimmed.starts_with("-----END ") {
      if let Some(mut lines) = current.take() {
        lines.push(trimmed);
        blocks.push(lines.join("\n"));
      }
    } else if let Some(lines) = current.as_mut() {
      if !trimmed.is_empty() {
        lines.push(trimmed);
      }
    }
  }
  blocks
}

/// DER bytes of the first PEM block.
#[allow(dead_code)]
pub(crate) fn first_pem_der(input: &str) -> Option<Vec<u8>> {
  let block = pem_blocks(input).into_iter().next()?;
  let body: String = block
    .lines()
    .filter(|line| !line.starts_with("-----"))
    .collect();
  decode_base64(&body)
}

/// Every PEM certificate in a bundle, as DER.
#[allow(dead_code)]
pub(crate) fn pem_ders(input: &str) -> Vec<Vec<u8>> {
  pem_blocks(input)
    .iter()
    .filter_map(|block| {
      let body: String = block
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
      decode_base64(&body)
    })
    .collect()
}

/// Whether two PEM strings encode the same first certificate.
#[allow(dead_code)]
pub(crate) fn pem_material_equal(left: &str, right: &str) -> bool {
  match (first_pem_der(left), first_pem_der(right)) {
    (Some(left), Some(right)) => !left.is_empty() && left == right,
    _ => false,
  }
}

/// Join a certificate PEM and an optional private-key PEM the way `GTlsCertificate` expects.
#[allow(dead_code)]
pub(crate) fn client_certificate_pem(certificate: &ClientCertificate) -> String {
  let mut pem = certificate.certificate_pem.trim().to_string();
  if let Some(key) = certificate.private_key_pem.as_deref() {
    if !pem.is_empty() && !pem.ends_with('\n') {
      pem.push('\n');
    }
    pem.push_str(key.trim());
    if !pem.ends_with('\n') {
      pem.push('\n');
    }
  }
  pem
}

/// JSON string literal, including quotes.
#[allow(dead_code)]
pub(crate) fn json_string(value: &str) -> String {
  let mut out = String::from("\"");
  for ch in value.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      ch if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
      ch => out.push(ch),
    }
  }
  out.push('"');
  out
}

/// First JSON string value stored under `key`.
#[allow(dead_code)]
pub(crate) fn json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
  let pattern = format!("\"{key}\"");
  let mut rest = json;
  while let Some(index) = rest.find(&pattern) {
    let after = &rest[index + pattern.len()..];
    let after = after.trim_start();
    if let Some(after) = after.strip_prefix(':') {
      let after = after.trim_start();
      if let Some(value) = after.strip_prefix('"') {
        return unescape_json_string(value);
      }
    }
    rest = &rest[index + pattern.len()..];
  }
  None
}

/// First JSON integer stored under `key`.
#[allow(dead_code)]
pub(crate) fn json_int_field(json: &str, key: &str) -> Option<i64> {
  let pattern = format!("\"{key}\"");
  let mut rest = json;
  while let Some(index) = rest.find(&pattern) {
    let after = &rest[index + pattern.len()..];
    let after = after.trim_start();
    if let Some(after) = after.strip_prefix(':') {
      let after = after.trim_start();
      let digits: String = after
        .chars()
        .skip_while(|ch| *ch == '-')
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
      if !digits.is_empty() {
        let negative = after.starts_with('-');
        let mut number: i64 = digits.parse().ok()?;
        if negative {
          number = -number;
        }
        return Some(number);
      }
    }
    rest = &rest[index + pattern.len()..];
  }
  None
}

#[allow(dead_code)]
fn unescape_json_string(input: &str) -> Option<&str> {
  // Content-world and frame ids produced by the webview are plain ASCII.
  // Reject escapes so we never return a slice that disagrees with the decoded value.
  let end = input.find('"')?;
  let body = &input[..end];
  if body.contains('\\') {
    return None;
  }
  Some(body)
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
  fn val(byte: u8) -> Option<u8> {
    match byte {
      b'A'..=b'Z' => Some(byte - b'A'),
      b'a'..=b'z' => Some(byte - b'a' + 26),
      b'0'..=b'9' => Some(byte - b'0' + 52),
      b'+' => Some(62),
      b'/' => Some(63),
      _ => None,
    }
  }

  let bytes: Vec<u8> = input
    .bytes()
    .filter(|byte| !byte.is_ascii_whitespace())
    .collect();
  if bytes.is_empty() || bytes.len() % 4 != 0 {
    return None;
  }

  let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
  for chunk in bytes.chunks(4) {
    let (a, b, c, d) = (chunk[0], chunk[1], chunk[2], chunk[3]);
    if c == b'=' && d != b'=' {
      return None;
    }
    let pad = usize::from(c == b'=') + usize::from(d == b'=');
    let av = val(a)?;
    let bv = val(b)?;
    let cv = if c == b'=' { 0 } else { val(c)? };
    let dv = if d == b'=' { 0 } else { val(d)? };
    out.push((av << 2) | (bv >> 4));
    if pad < 2 {
      out.push((bv << 4) | (cv >> 2));
    }
    if pad < 1 {
      out.push((cv << 6) | dv);
    }
  }
  Some(out)
}

/// Ignore revocation-status noise that does not mean the certificate is untrusted.
///
/// Offline OCSP and CRL lookups commonly set these bits for an otherwise valid chain.
#[allow(dead_code)]
pub(crate) fn certificate_trust_error_is_fatal(error_status: u32) -> bool {
  const CERT_TRUST_REVOCATION_STATUS_UNKNOWN: u32 = 64;
  const CERT_TRUST_IS_OFFLINE_REVOCATION: u32 = 16_777_216;
  const REVOCATION_NOISE: u32 =
    CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
  error_status & !REVOCATION_NOISE != 0
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn navigation_decision_preserves_callers_without_a_frame_handler() {
    assert!(allow_navigation(true, true, None));
    assert!(!allow_navigation(true, false, None));
    assert!(allow_navigation(false, true, None));
    assert!(!allow_navigation(false, false, None));
  }

  #[test]
  fn navigation_decision_filters_subframes_without_replacing_the_top_level_handler() {
    assert!(allow_navigation(false, true, Some(true)));
    assert!(!allow_navigation(false, true, Some(false)));
    assert!(!allow_navigation(false, false, Some(true)));
    assert!(allow_navigation(true, true, Some(false)));
    assert!(!allow_navigation(true, false, Some(true)));
  }

  #[test]
  fn named_subframe_requires_a_non_empty_name() {
    assert!(!is_named_subframe(None));
    assert!(!is_named_subframe(Some("")));
    assert!(is_named_subframe(Some("ad-frame")));
  }

  #[test]
  fn host_of_url_strips_userinfo_port_and_ipv6_brackets() {
    assert_eq!(host_of_url("https://example.com/a"), Some("example.com"));
    assert_eq!(
      host_of_url("https://user:pass@example.com:8443/a?q=1"),
      Some("example.com")
    );
    assert_eq!(
      host_of_url("https://[2001:db8::1]:443/path"),
      Some("2001:db8::1")
    );
    assert_eq!(host_of_url("not a url"), None);
  }

  #[test]
  fn pem_round_trip_and_equality_ignore_armor_whitespace() {
    let der = decode_base64("YQ==").unwrap();
    assert_eq!(der, b"a");
    let pem = "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n";
    let wrapped = "-----BEGIN CERTIFICATE-----\nY\nQ\n=\n=\n-----END CERTIFICATE-----";
    assert_eq!(first_pem_der(pem).unwrap(), b"a");
    assert!(pem_material_equal(pem, wrapped));
    assert!(!pem_material_equal(pem, "not pem"));
    assert_eq!(pem_blocks(pem).len(), 1);
  }

  #[test]
  fn pem_bundle_keeps_each_certificate() {
    let bundle = "\
-----BEGIN CERTIFICATE-----
YQ==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
Yg==
-----END CERTIFICATE-----
";
    let ders = pem_ders(bundle);
    assert_eq!(ders, vec![b"a".to_vec(), b"b".to_vec()]);
  }

  #[test]
  fn client_certificate_pem_concatenates_the_key() {
    let certificate = ClientCertificate {
      certificate_pem: "CERT".into(),
      private_key_pem: Some("KEY".into()),
      ..ClientCertificate::default()
    };
    assert_eq!(client_certificate_pem(&certificate), "CERT\nKEY\n");
  }

  #[test]
  fn json_helpers_round_trip_plain_cdp_values() {
    assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    let frame = r#"{"frameTree":{"frame":{"id":"ABC123","url":"about:blank"}}}"#;
    assert_eq!(json_string_field(frame, "id"), Some("ABC123"));
    let created = r#"{"executionContextId":17}"#;
    assert_eq!(json_int_field(created, "executionContextId"), Some(17));
  }

  #[test]
  fn world_name_must_not_be_empty() {
    assert!(require_world_name("agent").is_ok());
    assert!(matches!(
      require_world_name(""),
      Err(Error::InvalidContentWorld)
    ));
  }

  #[test]
  fn revocation_noise_is_not_a_fatal_trust_error() {
    assert!(!certificate_trust_error_is_fatal(0));
    assert!(!certificate_trust_error_is_fatal(64));
    assert!(!certificate_trust_error_is_fatal(16_777_216));
    assert!(certificate_trust_error_is_fatal(64 | 0x20));
  }

  #[test]
  fn proxy_endpoint_validation_rejects_empty_nul_and_bad_ports() {
    use crate::ProxyEndpoint;

    assert!(ProxyEndpoint {
      host: "127.0.0.1".into(),
      port: "8080".into(),
    }
    .validate()
    .is_ok());

    for endpoint in [
      ProxyEndpoint {
        host: "".into(),
        port: "8080".into(),
      },
      ProxyEndpoint {
        host: "localhost".into(),
        port: "".into(),
      },
      ProxyEndpoint {
        host: "local\0host".into(),
        port: "8080".into(),
      },
      ProxyEndpoint {
        host: "localhost".into(),
        port: "not-a-port".into(),
      },
      ProxyEndpoint {
        host: "localhost".into(),
        port: "0".into(),
      },
    ] {
      assert!(matches!(
        endpoint.validate(),
        Err(Error::ProxyEndpointCreationFailed)
      ));
    }
  }
}
