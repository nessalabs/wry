//! Shared types and pure helpers for the native webview hooks.
//!
//! Platform modules turn these values into WebKit, WebView2, and WebKitGTK calls.
//! Nothing in this module touches FFI, so the decision logic can be tested on every host.

use crate::Error;

/// A script queued until the document is ready to evaluate it.
///
/// The callback is kept so `evaluate_script*_with_callback` still runs when the
/// call happens before the first document commit. Windows evaluates immediately
/// and does not queue.
#[allow(dead_code)]
pub(crate) struct PendingScript {
  pub source: String,
  pub world: Option<String>,
  pub callback: Option<Box<dyn FnOnce(String) + Send>>,
}

/// An initialization script that runs in a named isolated content world.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IsolatedWorldScript {
  pub script: String,
  pub for_main_frame_only: bool,
  pub world: String,
}

/// Which capture devices a page asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaCaptureKind {
  /// The microphone.
  Microphone,
  /// The camera.
  Camera,
  /// The camera and the microphone, in one request.
  CameraAndMicrophone,
}

/// A page's request to record with the camera or the microphone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaCaptureRequest {
  /// Serialized origin of the frame that asked, such as `https://example.com` or
  /// `http://localhost:3000`. A port that is the default for the scheme is left out.
  /// `null` when the frame has no origin of its own.
  ///
  /// This is the asking frame's origin and not that of the page that embeds it.
  pub origin: String,
  /// Whether the main frame asked.
  pub is_main_frame: bool,
  /// What the frame asked to record with.
  pub kind: MediaCaptureKind,
}

/// Serialize the parts WebKit reports for a `WKSecurityOrigin`.
///
/// WebKit reports port `0` for the default port and an empty host for an opaque origin.
#[cfg_attr(not(any(target_os = "macos", target_os = "ios")), allow(dead_code))]
pub(crate) fn serialize_origin(protocol: &str, host: &str, port: isize) -> String {
  if protocol.is_empty() || host.is_empty() {
    return "null".to_string();
  }
  let host = if host.contains(':') && !host.starts_with('[') {
    format!("[{host}]")
  } else {
    host.to_string()
  };
  if port == 0 {
    format!("{protocol}://{host}")
  } else {
    format!("{protocol}://{host}:{port}")
  }
}

/// A client certificate the host wants the webview to present.
///
/// Supply either a PEM certificate plus private key, or a PKCS#12 (`PFX`) blob.
/// PKCS#12 is the reliable way to attach a private key on macOS and Windows.
/// Linux accepts a PEM certificate and PEM private key via `GTlsCertificate`.
#[derive(Clone, Default, PartialEq, Eq)]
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

impl std::fmt::Debug for ClientCertificate {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("ClientCertificate")
      .field("certificate_pem", &self.certificate_pem)
      .field(
        "private_key_pem",
        &self.private_key_pem.as_ref().map(|_| "<redacted>"),
      )
      .field(
        "pkcs12_der",
        &self
          .pkcs12_der
          .as_ref()
          .map(|der| format!("<redacted {} bytes>", der.len())),
      )
      .field("password", &self.password.as_ref().map(|_| "<redacted>"))
      .finish()
  }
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
  /// challenge can select it, and that certificate and its key container are
  /// deleted when the webview is dropped. WebView2 can only select a certificate
  /// that is already in that collection for the current event.
  UseClientCertificate(ClientCertificate),
  /// Select [`AuthenticationChallengeKind::ClientCertificate::available`] by index.
  SelectAvailableClientCertificate(usize),
  /// Trust the server when it chains to the system roots **or** to a certificate
  /// in this PEM bundle, and the certificate is valid for the challenge host.
  ///
  /// System anchors stay in place:
  /// macOS calls `SecTrustSetAnchorCertificatesOnly(false)`, Windows builds a
  /// chain engine whose exclusive roots are the system root store plus this
  /// bundle and then applies the SSL chain policy (hostname included), and Linux
  /// verifies with the default `GTlsDatabase` and then with each extra CA.
  /// A missing or unparsable host is not trusted. On Windows this response can
  /// only override `CERTIFICATE_IS_INVALID`; a name mismatch, expiry, or
  /// revocation is cancelled.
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

/// JSON value of `Runtime.evaluate`, in the same shape `ExecuteScript` returns.
///
/// An exception or a missing `result.value` becomes an empty string, matching the
/// other platforms' callback.
#[allow(dead_code)]
pub(crate) fn cdp_runtime_evaluate_value(body: &str) -> String {
  if json_key_present(body, "exceptionDetails") {
    return String::new();
  }
  json_raw_field(body, "value")
    .unwrap_or_default()
    .to_string()
}

fn json_key_present(json: &str, key: &str) -> bool {
  let pattern = format!("\"{key}\"");
  let mut rest = json;
  while let Some(index) = rest.find(&pattern) {
    let after = rest[index + pattern.len()..].trim_start();
    if after.starts_with(':') {
      return true;
    }
    rest = &rest[index + pattern.len()..];
  }
  false
}

/// Raw JSON text of the first value stored under `key`, quotes included for strings.
fn json_raw_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
  let pattern = format!("\"{key}\"");
  let mut rest = json;
  while let Some(index) = rest.find(&pattern) {
    let after = rest[index + pattern.len()..].trim_start();
    if let Some(after) = after.strip_prefix(':') {
      if let Some(value) = json_raw_value(after.trim_start()) {
        return Some(value);
      }
    }
    rest = &rest[index + pattern.len()..];
  }
  None
}

fn json_raw_value(input: &str) -> Option<&str> {
  let bytes = input.as_bytes();
  if bytes.is_empty() {
    return None;
  }
  match bytes[0] {
    b'"' => {
      let mut index = 1;
      while index < bytes.len() {
        if bytes[index] == b'\\' {
          index += 2;
          continue;
        }
        if bytes[index] == b'"' {
          return Some(&input[..=index]);
        }
        index += 1;
      }
      None
    }
    b'{' | b'[' => {
      let open = bytes[0];
      let close = if open == b'{' { b'}' } else { b']' };
      let mut depth = 0i32;
      let mut in_string = false;
      let mut escape = false;
      for (index, byte) in bytes.iter().enumerate() {
        if in_string {
          if escape {
            escape = false;
          } else if *byte == b'\\' {
            escape = true;
          } else if *byte == b'"' {
            in_string = false;
          }
          continue;
        }
        match *byte {
          b'"' => in_string = true,
          byte if byte == open => depth += 1,
          byte if byte == close => {
            depth -= 1;
            if depth == 0 {
              return Some(&input[..=index]);
            }
          }
          _ => {}
        }
      }
      None
    }
    b't' | b'f' | b'n' => {
      let end = input
        .find(|ch: char| !ch.is_ascii_alphabetic())
        .unwrap_or(input.len());
      Some(&input[..end])
    }
    b'-' | b'0'..=b'9' => {
      let end = input
        .find(|ch: char| !(ch.is_ascii_digit() || matches!(ch, '-' | '+' | '.' | 'e' | 'E')))
        .unwrap_or(input.len());
      Some(&input[..end])
    }
    _ => None,
  }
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

/// `COREWEBVIEW2_WEB_ERROR_STATUS_CERTIFICATE_IS_INVALID`.
///
/// Name mismatch (`1`), expiry (`2`), and revocation (`4`) are not overridable:
/// a cache-only chain build does not reliably report those, and
/// `ServerCertificateErrorDetected` already classified them.
#[allow(dead_code)]
pub(crate) fn webview2_status_allows_extra_ca(status: i32) -> bool {
  status == 5
}

/// ASCII case-insensitive host comparison for a challenge and a later TLS error.
#[allow(dead_code)]
pub(crate) fn hosts_match(left: &str, right: &str) -> bool {
  left.eq_ignore_ascii_case(right)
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
  fn an_origin_leaves_out_a_default_port_and_names_an_opaque_one() {
    assert_eq!(
      serialize_origin("https", "example.com", 0),
      "https://example.com"
    );
    assert_eq!(
      serialize_origin("http", "localhost", 3000),
      "http://localhost:3000"
    );
    assert_eq!(serialize_origin("http", "::1", 8080), "http://[::1]:8080");
    assert_eq!(serialize_origin("http", "[::1]", 0), "http://[::1]");
    assert_eq!(serialize_origin("", "", 0), "null");
    assert_eq!(serialize_origin("https", "", 0), "null");
  }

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
  fn cdp_evaluate_value_matches_execute_script_json() {
    assert_eq!(
      cdp_runtime_evaluate_value(r#"{"result":{"type":"string","value":"hi"}}"#),
      r#""hi""#
    );
    assert_eq!(
      cdp_runtime_evaluate_value(r#"{"result":{"type":"number","value":3}}"#),
      "3"
    );
    assert_eq!(
      cdp_runtime_evaluate_value(r#"{"result":{"type":"object","value":{"a":1}}}"#),
      r#"{"a":1}"#
    );
    assert_eq!(
      cdp_runtime_evaluate_value(
        r#"{"exceptionDetails":{"text":"x"},"result":{"type":"string","value":"hi"}}"#
      ),
      ""
    );
    assert_eq!(
      cdp_runtime_evaluate_value(r#"{"result":{"type":"string","value":"exceptionDetails"}}"#),
      r#""exceptionDetails""#
    );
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
  fn webview2_extra_ca_does_not_override_name_expiry_or_revocation() {
    assert!(webview2_status_allows_extra_ca(5));
    assert!(!webview2_status_allows_extra_ca(1));
    assert!(!webview2_status_allows_extra_ca(2));
    assert!(!webview2_status_allows_extra_ca(4));
    assert!(!webview2_status_allows_extra_ca(0));
  }

  #[test]
  fn host_match_ignores_ascii_case_only() {
    assert!(hosts_match("Example.COM", "example.com"));
    assert!(!hosts_match("a.example", "b.example"));
    assert!(!hosts_match("", "example.com"));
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
