//! WebKitGTK client-certificate and server-trust handling.
//!
//! The `authenticate` and `load-failed-with-tls-errors` signals are connected
//! only when the host installed a handler. HTTP authentication schemes are
//! ignored so the historical dialog behavior stays in place, and the WebContext
//! TLS error policy is never changed.

use std::{cell::RefCell, rc::Rc};

use gtk::{
  gio::{self, TlsCertificate},
  glib::translate::ToGlibPtr,
  prelude::TlsCertificateExt,
};
use webkit2gtk::{
  AuthenticationRequest, AuthenticationRequestExt, AuthenticationScheme, Credential,
  CredentialPersistence, WebContextExt, WebView, WebViewExt,
};
use webkit2gtk_sys::webkit_authentication_request_authenticate;

use crate::{
  hooks::{client_certificate_pem, host_of_url, hosts_match, pem_blocks, AuthenticationHandler},
  AuthenticationChallenge, AuthenticationChallengeKind, AuthenticationChallengeResponse,
};

/// Extra CAs saved for the next TLS failure of one specific host.
#[derive(Clone)]
struct PendingExtraCa {
  host: String,
  pem: String,
}

pub(super) fn attach(webview: &WebView, handler: AuthenticationHandler) {
  let handler = Rc::new(handler);
  let pending_extra_ca: Rc<RefCell<Option<PendingExtraCa>>> = Rc::new(RefCell::new(None));
  let pending_for_tls = pending_extra_ca.clone();
  let handler_for_auth = handler;

  webview.connect_authenticate(move |_webview, request| {
    handle_authenticate(request, handler_for_auth.as_ref(), &pending_extra_ca)
  });

  webview.connect_load_failed_with_tls_errors(move |webview, failing_uri, certificate, _flags| {
    let Some(host) = host_of_url(failing_uri) else {
      return false;
    };
    // A bundle saved for one challenge must not authorize a different host that
    // fails TLS first. Leave it in place for the host it belongs to.
    let pending = pending_for_tls.borrow().clone();
    let Some(pending) = pending.filter(|pending| hosts_match(&pending.host, host)) else {
      return false;
    };
    pending_for_tls.borrow_mut().take();
    if !trusts_with_extra_anchors(certificate, failing_uri, &pending.pem) {
      return false;
    }
    if let Some(context) = webview.web_context() {
      context.allow_tls_certificate_for_host(certificate, host);
      webview.load_uri(failing_uri);
      true
    } else {
      false
    }
  });
}

fn handle_authenticate(
  request: &AuthenticationRequest,
  handler: &AuthenticationHandler,
  pending_extra_ca: &RefCell<Option<PendingExtraCa>>,
) -> bool {
  let scheme = request.scheme();
  let kind = match scheme {
    AuthenticationScheme::ClientCertificateRequested
    | AuthenticationScheme::ClientCertificatePinRequested => {
      AuthenticationChallengeKind::ClientCertificate {
        acceptable_issuers: Vec::new(),
        available: Vec::new(),
      }
    }
    AuthenticationScheme::ServerTrustEvaluationRequested => {
      let server_certificate_pem = request
        .proposed_credential()
        .and_then(|mut credential| credential.certificate())
        .and_then(|certificate| certificate.certificate_pem().map(|pem| pem.to_string()));
      AuthenticationChallengeKind::ServerTrust {
        server_certificate_pem,
        error: None,
      }
    }
    _ => return false,
  };

  let challenge = AuthenticationChallenge {
    host: request
      .host()
      .map(|host| host.to_string())
      .unwrap_or_default(),
    port: u16::try_from(request.port()).unwrap_or(0),
    is_proxy: request.is_for_proxy(),
    kind,
  };
  let response = handler(challenge);

  match scheme {
    AuthenticationScheme::ClientCertificateRequested => {
      present_client_certificate(request, response)
    }
    AuthenticationScheme::ClientCertificatePinRequested => present_client_pin(request, response),
    AuthenticationScheme::ServerTrustEvaluationRequested => {
      resolve_server_trust(request, response, pending_extra_ca)
    }
    _ => false,
  }
}

fn present_client_certificate(
  request: &AuthenticationRequest,
  response: AuthenticationChallengeResponse,
) -> bool {
  match response {
    AuthenticationChallengeResponse::PerformDefault => false,
    AuthenticationChallengeResponse::Cancel
    | AuthenticationChallengeResponse::SelectAvailableClientCertificate(_)
    | AuthenticationChallengeResponse::TrustWithExtraAnchors { .. } => {
      request.cancel();
      true
    }
    AuthenticationChallengeResponse::UseClientCertificate(certificate) => {
      let pem = client_certificate_pem(&certificate);
      match TlsCertificate::from_pem(&pem) {
        Ok(tls) => {
          let credential = Credential::for_certificate(Some(&tls), CredentialPersistence::None);
          authenticate(request, &credential);
          true
        }
        Err(_) => {
          request.cancel();
          true
        }
      }
    }
  }
}

fn present_client_pin(
  request: &AuthenticationRequest,
  response: AuthenticationChallengeResponse,
) -> bool {
  match response {
    AuthenticationChallengeResponse::PerformDefault => false,
    AuthenticationChallengeResponse::UseClientCertificate(certificate) => {
      if let Some(password) = certificate.password.as_deref() {
        let credential = Credential::for_certificate_pin(password, CredentialPersistence::None);
        authenticate(request, &credential);
        true
      } else {
        false
      }
    }
    AuthenticationChallengeResponse::Cancel
    | AuthenticationChallengeResponse::SelectAvailableClientCertificate(_)
    | AuthenticationChallengeResponse::TrustWithExtraAnchors { .. } => {
      request.cancel();
      true
    }
  }
}

fn resolve_server_trust(
  request: &AuthenticationRequest,
  response: AuthenticationChallengeResponse,
  pending_extra_ca: &RefCell<Option<PendingExtraCa>>,
) -> bool {
  match response {
    AuthenticationChallengeResponse::PerformDefault => false,
    AuthenticationChallengeResponse::Cancel
    | AuthenticationChallengeResponse::UseClientCertificate(_)
    | AuthenticationChallengeResponse::SelectAvailableClientCertificate(_) => {
      request.cancel();
      true
    }
    AuthenticationChallengeResponse::TrustWithExtraAnchors { extra_ca_pem } => {
      let host = request
        .host()
        .map(|host| host.to_string())
        .unwrap_or_default();
      if host.is_empty() {
        request.cancel();
        return true;
      }
      let certificate = request
        .proposed_credential()
        .and_then(|mut credential| credential.certificate());
      if let Some(certificate) = certificate {
        let uri = https_uri_for_host(&host);
        if trusts_with_extra_anchors(&certificate, &uri, &extra_ca_pem) {
          let credential =
            Credential::for_certificate(Some(&certificate), CredentialPersistence::None);
          authenticate(request, &credential);
          return true;
        }
      }
      *pending_extra_ca.borrow_mut() = Some(PendingExtraCa {
        host,
        pem: extra_ca_pem,
      });
      false
    }
  }
}

fn authenticate(request: &AuthenticationRequest, credential: &Credential) {
  // SAFETY: `request` and `credential` are live GObject/boxed values. The C
  // function copies the credential; it does not take ownership of either pointer.
  unsafe {
    webkit_authentication_request_authenticate(
      request.to_glib_none().0,
      credential.to_glib_none().0,
    );
  }
}

/// `https://host`, with brackets when `host` is an IPv6 literal.
fn https_uri_for_host(host: &str) -> String {
  if host.contains(':') {
    format!("https://[{host}]")
  } else {
    format!("https://{host}")
  }
}

/// True when the certificate chains to the system roots or to any CA in `extra_ca_pem`.
///
/// The host is required. `g_tls_certificate_verify` treats a null identity as
/// "do not check the name", so a parse failure fails closed instead.
fn trusts_with_extra_anchors(certificate: &TlsCertificate, uri: &str, extra_ca_pem: &str) -> bool {
  let Some(host) = host_of_url(uri).filter(|host| !host.is_empty()) else {
    return false;
  };
  let Some(identity) = gio::NetworkAddress::parse(host, 443).ok() else {
    return false;
  };
  let system = certificate.verify(Some(&identity), None::<&TlsCertificate>);
  if system.is_empty() {
    return true;
  }
  for block in pem_blocks(extra_ca_pem) {
    let Ok(anchor) = TlsCertificate::from_pem(&block) else {
      continue;
    };
    let flags = certificate.verify(Some(&identity), Some(&anchor));
    if flags.is_empty() {
      return true;
    }
  }
  false
}
