//! WebView2 client-certificate selection and server-trust evaluation.
//!
//! Both events are registered only when the host installed a handler. Without
//! one, WebView2 keeps its own certificate dialog and error page.

use std::{cell::RefCell, ffi::c_void, mem::size_of, rc::Rc};

use webview2_com::{
  take_pwstr, ClientCertificateRequestedEventHandler, Microsoft::Web::WebView2::Win32::*,
  ServerCertificateErrorDetectedEventHandler,
};
use windows::{
  core::{w, Interface, HSTRING, PCWSTR, PWSTR},
  Win32::Security::Cryptography::*,
};

use crate::{
  hooks::{
    certificate_trust_error_is_fatal, first_pem_der, pem_ders, pem_material_equal,
    webview2_status_allows_extra_ca, AuthenticationHandler,
  },
  AuthenticationChallenge, AuthenticationChallengeKind, AuthenticationChallengeResponse,
  AvailableClientCertificate,
};

/// PKCS#12 material imported for a later client-certificate challenge.
///
/// Dropping this removes the certificate from the current user's `MY` store and
/// deletes the key container. The import has to persist until that later event,
/// because WebView2 will not select a certificate that is not already in `MY`.
pub(super) struct ClientCertificateImports {
  items: RefCell<Vec<ImportedClientMaterial>>,
}

impl ClientCertificateImports {
  pub(super) fn new() -> Rc<Self> {
    Rc::new(Self {
      items: RefCell::new(Vec::new()),
    })
  }

  pub(super) fn clear(&self) {
    self.items.borrow_mut().clear();
  }
}

pub(super) fn attach(
  webview: &ICoreWebView2,
  handler: AuthenticationHandler,
  token: &mut i64,
  imports: &Rc<ClientCertificateImports>,
) -> crate::Result<()> {
  let handler = Rc::new(handler);
  let imports = imports.clone();
  if let Ok(webview5) = webview.cast::<ICoreWebView2_5>() {
    let handler = handler.clone();
    let imports = imports.clone();
    unsafe {
      webview5.add_ClientCertificateRequested(
        &ClientCertificateRequestedEventHandler::create(Box::new(move |_, args| {
          if let Some(args) = args {
            let _ = handle_client_certificate(&args, handler.as_ref(), &imports);
          }
          Ok(())
        })),
        token,
      )?;
    }
  }

  if let Ok(webview14) = webview.cast::<ICoreWebView2_14>() {
    unsafe {
      webview14.add_ServerCertificateErrorDetected(
        &ServerCertificateErrorDetectedEventHandler::create(Box::new(move |_, args| {
          if let Some(args) = args {
            let _ = handle_server_certificate(&args, handler.as_ref());
          }
          Ok(())
        })),
        token,
      )?;
    }
  }

  Ok(())
}

fn handle_client_certificate(
  args: &ICoreWebView2ClientCertificateRequestedEventArgs,
  handler: &AuthenticationHandler,
  imports: &ClientCertificateImports,
) -> windows::core::Result<()> {
  let host = read_pwstr(|ptr| unsafe { args.Host(ptr) })?;
  let mut port = 0i32;
  unsafe { args.Port(&mut port)? };
  let mut is_proxy = false.into();
  unsafe { args.IsProxy(&mut is_proxy)? };

  let acceptable_issuers = unsafe { args.AllowedCertificateAuthorities() }
    .map(|issuers| read_string_collection(&issuers))
    .unwrap_or_default();
  let certificates = unsafe { args.MutuallyTrustedCertificates() }
    .map(|certificates| read_client_certificates(&certificates))
    .unwrap_or_default();
  let available = certificates
    .iter()
    .map(|certificate| certificate.description.clone())
    .collect();

  let response = handler(AuthenticationChallenge {
    host,
    port: u16::try_from(port).unwrap_or(0),
    is_proxy: is_proxy.as_bool(),
    kind: AuthenticationChallengeKind::ClientCertificate {
      acceptable_issuers,
      available,
    },
  });

  match response {
    AuthenticationChallengeResponse::PerformDefault => Ok(()),
    AuthenticationChallengeResponse::Cancel
    | AuthenticationChallengeResponse::TrustWithExtraAnchors { .. } => {
      // A server-trust answer cannot satisfy a client-certificate challenge.
      // Cancel instead of leaving the OS certificate picker up.
      unsafe {
        args.SetCancel(true)?;
        args.SetHandled(true)?;
      }
      Ok(())
    }
    AuthenticationChallengeResponse::SelectAvailableClientCertificate(index) => select_or_cancel(
      args,
      certificates
        .get(index)
        .map(|certificate| &certificate.certificate),
    ),
    AuthenticationChallengeResponse::UseClientCertificate(certificate) => {
      let matched = certificates.iter().find(|candidate| {
        pem_material_equal(&candidate.description.pem, &certificate.certificate_pem)
      });
      if let Some(matched) = matched {
        return select_or_cancel(args, Some(&matched.certificate));
      }
      // WebView2 can only select a certificate that is already in this event's
      // collection. Import PKCS#12 so a later challenge can see it, and cancel
      // this one rather than showing the system picker.
      if let Some(pkcs12) = certificate.pkcs12_der.as_deref() {
        if let Some(material) = import_pkcs12(pkcs12, certificate.password.as_deref()) {
          imports.items.borrow_mut().push(material);
        }
      }
      unsafe {
        args.SetCancel(true)?;
        args.SetHandled(true)?;
      }
      Ok(())
    }
  }
}

fn select_or_cancel(
  args: &ICoreWebView2ClientCertificateRequestedEventArgs,
  certificate: Option<&ICoreWebView2ClientCertificate>,
) -> windows::core::Result<()> {
  unsafe {
    if let Some(certificate) = certificate {
      args.SetSelectedCertificate(certificate)?;
      args.SetHandled(true)?;
    } else {
      args.SetCancel(true)?;
      args.SetHandled(true)?;
    }
  }
  Ok(())
}

fn handle_server_certificate(
  args: &ICoreWebView2ServerCertificateErrorDetectedEventArgs,
  handler: &AuthenticationHandler,
) -> windows::core::Result<()> {
  let uri = read_pwstr(|ptr| unsafe { args.RequestUri(ptr) })?;
  let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
  unsafe { args.ErrorStatus(&mut status)? };
  let server_certificate = unsafe { args.ServerCertificate() }.ok();
  let server_certificate_pem = server_certificate
    .as_ref()
    .and_then(|certificate| read_pwstr(|ptr| unsafe { certificate.ToPemEncoding(ptr) }).ok());

  let response = handler(AuthenticationChallenge {
    host: crate::hooks::host_of_url(&uri).unwrap_or("").to_string(),
    port: 0,
    is_proxy: false,
    kind: AuthenticationChallengeKind::ServerTrust {
      server_certificate_pem: server_certificate_pem.clone(),
      error: Some(format!("WebView2 error status {}", status.0)),
    },
  });

  let action = match response {
    AuthenticationChallengeResponse::PerformDefault => {
      COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_DEFAULT
    }
    AuthenticationChallengeResponse::Cancel
    | AuthenticationChallengeResponse::UseClientCertificate(_)
    | AuthenticationChallengeResponse::SelectAvailableClientCertificate(_) => {
      COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL
    }
    AuthenticationChallengeResponse::TrustWithExtraAnchors { extra_ca_pem } => {
      // Only an "invalid" status is an untrusted-root failure we may override.
      // Name mismatch, expiry, and revocation stay cancelled even when a
      // cache-only chain build does not repeat that error.
      let host = crate::hooks::host_of_url(&uri).unwrap_or("");
      let trusted = webview2_status_allows_extra_ca(status.0)
        && !host.is_empty()
        && server_certificate.as_ref().is_some_and(|certificate| {
          server_certificate_trusted(
            certificate,
            server_certificate_pem.as_deref(),
            &extra_ca_pem,
            host,
          )
        });
      if trusted {
        COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW
      } else {
        COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL
      }
    }
  };
  unsafe { args.SetAction(action)? };
  Ok(())
}

struct PresentedCertificate {
  certificate: ICoreWebView2ClientCertificate,
  description: AvailableClientCertificate,
}

fn read_client_certificates(
  certificates: &ICoreWebView2ClientCertificateCollection,
) -> Vec<PresentedCertificate> {
  let mut count = 0u32;
  if unsafe { certificates.Count(&mut count) }.is_err() {
    return Vec::new();
  }
  let mut presented = Vec::with_capacity(count as usize);
  for index in 0..count {
    let Ok(certificate) = (unsafe { certificates.GetValueAtIndex(index) }) else {
      continue;
    };
    let pem = read_pwstr(|ptr| unsafe { certificate.ToPemEncoding(ptr) }).unwrap_or_default();
    let display_name =
      read_pwstr(|ptr| unsafe { certificate.DisplayName(ptr) }).unwrap_or_default();
    presented.push(PresentedCertificate {
      certificate,
      description: AvailableClientCertificate { pem, display_name },
    });
  }
  presented
}

fn read_string_collection(collection: &ICoreWebView2StringCollection) -> Vec<String> {
  let mut count = 0u32;
  if unsafe { collection.Count(&mut count) }.is_err() {
    return Vec::new();
  }
  let mut values = Vec::with_capacity(count as usize);
  for index in 0..count {
    let mut value = PWSTR::null();
    if unsafe { collection.GetValueAtIndex(index, &mut value) }.is_ok() && !value.is_null() {
      values.push(take_pwstr(value));
    }
  }
  values
}

fn read_pwstr(
  read: impl FnOnce(*mut PWSTR) -> windows::core::Result<()>,
) -> windows::core::Result<String> {
  let mut value = PWSTR::null();
  read(&mut value)?;
  if value.is_null() {
    Ok(String::new())
  } else {
    Ok(take_pwstr(value))
  }
}

/// Import a PKCS#12 blob into the current user's personal store.
///
/// The private key is stored in the user key container (`CRYPT_USER_KEYSET`) so a
/// later `ClientCertificateRequested` event can select the certificate. The
/// returned material deletes that certificate and key when the webview drops.
/// This event itself cannot present a certificate that was not already enumerated.
fn import_pkcs12(der: &[u8], password: Option<&str>) -> Option<ImportedClientMaterial> {
  if der.is_empty() {
    return None;
  }
  let blob = CRYPT_INTEGER_BLOB {
    cbData: der.len() as u32,
    pbData: der.as_ptr() as *mut u8,
  };
  let password = password.map(HSTRING::from);
  let password = password
    .as_ref()
    .map(|password| PCWSTR(password.as_ptr()))
    .unwrap_or(PCWSTR::null());
  let flags = CRYPT_USER_KEYSET | PKCS12_INCLUDE_EXTENDED_PROPERTIES;
  let Ok(imported) = (unsafe { PFXImportCertStore(&blob, password, flags) }) else {
    return None;
  };
  let material = collect_imported_material(imported);
  let Ok(personal) = (unsafe { CertOpenSystemStoreW(None, w!("MY")) }) else {
    unsafe {
      let _ = CertCloseStore(Some(imported), 0);
    }
    // `material` drops here and deletes the key containers the import created.
    return None;
  };
  copy_certificates(imported, personal);
  unsafe {
    let _ = CertCloseStore(Some(imported), 0);
    let _ = CertCloseStore(Some(personal), 0);
  }
  if material.cert_ders.is_empty() && material.containers.is_empty() {
    None
  } else {
    Some(material)
  }
}

fn server_certificate_trusted(
  certificate: &ICoreWebView2Certificate,
  leaf_pem: Option<&str>,
  extra_ca_pem: &str,
  host: &str,
) -> bool {
  let Some(leaf) = leaf_pem.and_then(first_pem_der) else {
    return false;
  };
  let mut intermediates = Vec::new();
  if host.is_empty() {
    return false;
  }
  if let Ok(chain) = unsafe { certificate.PemEncodedIssuerCertificateChain() } {
    for pem in read_string_collection(&chain) {
      intermediates.extend(pem_ders(&pem));
    }
  }
  certificate_chains_to_system_or_extra(&leaf, &intermediates, extra_ca_pem, host)
}

/// Build a chain whose only roots are the system ROOT store plus `extra_ca_pem`.
///
/// `hAdditionalStore` does not make a CA trusted, so the extra certificates are
/// copied into the exclusive root store. Intermediates from the server chain are
/// supplied as an additional store so a custom root can still complete the chain.
fn certificate_chains_to_system_or_extra(
  leaf_der: &[u8],
  intermediates: &[Vec<u8>],
  extra_ca_pem: &str,
  host: &str,
) -> bool {
  let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
  let Ok(system_roots) = (unsafe { CertOpenSystemStoreW(None, w!("ROOT")) }) else {
    return false;
  };
  let Ok(roots) = open_memory_store() else {
    unsafe {
      let _ = CertCloseStore(Some(system_roots), 0);
    }
    return false;
  };
  let Ok(additional) = open_memory_store() else {
    unsafe {
      let _ = CertCloseStore(Some(system_roots), 0);
      let _ = CertCloseStore(Some(roots), 0);
    }
    return false;
  };

  copy_certificates(system_roots, roots);
  for der in pem_ders(extra_ca_pem) {
    let _ = add_encoded(roots, encoding, &der);
    let _ = add_encoded(additional, encoding, &der);
  }
  for der in intermediates {
    let _ = add_encoded(additional, encoding, der);
  }

  let trusted = unsafe { chain_is_trusted(encoding, leaf_der, roots, additional, host) };

  unsafe {
    let _ = CertCloseStore(Some(system_roots), 0);
    let _ = CertCloseStore(Some(roots), 0);
    let _ = CertCloseStore(Some(additional), 0);
  }
  trusted
}

fn open_memory_store() -> windows::core::Result<HCERTSTORE> {
  unsafe {
    CertOpenStore(
      CERT_STORE_PROV_MEMORY,
      CERT_QUERY_ENCODING_TYPE(0),
      None,
      CERT_OPEN_STORE_FLAGS(0),
      None,
    )
  }
}

fn add_encoded(
  store: HCERTSTORE,
  encoding: CERT_QUERY_ENCODING_TYPE,
  der: &[u8],
) -> windows::core::Result<()> {
  unsafe {
    CertAddEncodedCertificateToStore(Some(store), encoding, der, CERT_STORE_ADD_ALWAYS, None)
  }
}

/// `CertEnumCertificatesInStore` frees the context passed back in. A null return
/// frees the last context, so this loop must not free those pointers itself.
fn copy_certificates(from: HCERTSTORE, to: HCERTSTORE) {
  unsafe {
    let mut previous: *mut CERT_CONTEXT = std::ptr::null_mut();
    loop {
      let current = CertEnumCertificatesInStore(
        from,
        if previous.is_null() {
          None
        } else {
          Some(previous)
        },
      );
      if current.is_null() {
        break;
      }
      let _ = CertAddCertificateContextToStore(Some(to), current, CERT_STORE_ADD_ALWAYS, None);
      previous = current;
    }
  }
}

/// Returns whether `leaf_der` chains to `roots` without a fatal trust error.
///
/// # Safety
///
/// `roots` and `additional` must be open certificate stores that outlive this call.
unsafe fn chain_is_trusted(
  encoding: CERT_QUERY_ENCODING_TYPE,
  leaf_der: &[u8],
  roots: HCERTSTORE,
  additional: HCERTSTORE,
  host: &str,
) -> bool {
  unsafe {
    let leaf = CertCreateCertificateContext(encoding, leaf_der);
    if leaf.is_null() {
      return false;
    }

    let config = CERT_CHAIN_ENGINE_CONFIG {
      cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
      hExclusiveRoot: roots,
      ..CERT_CHAIN_ENGINE_CONFIG::default()
    };
    let mut engine = HCERTCHAINENGINE::default();
    let engine_created = CertCreateCertificateChainEngine(&config, &mut engine).is_ok();

    let parameters = CERT_CHAIN_PARA {
      cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
      ..CERT_CHAIN_PARA::default()
    };
    let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
    // Cache-only flags keep this off the network. Revocation status that cannot
    // be checked locally is ignored by `certificate_trust_error_is_fatal`.
    let flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY;
    let built = if engine_created {
      CertGetCertificateChain(
        Some(engine),
        leaf,
        None,
        Some(additional),
        &parameters,
        flags,
        None,
        &mut chain,
      )
      .is_ok()
    } else {
      false
    };

    let trusted = built
      && !chain.is_null()
      && !certificate_trust_error_is_fatal((*chain).TrustStatus.dwErrorStatus)
      && ssl_policy_accepts(chain, host);

    if !chain.is_null() {
      CertFreeCertificateChain(chain);
    }
    if engine_created && !engine.is_invalid() {
      CertFreeCertificateChainEngine(Some(engine));
    }
    let _ = CertFreeCertificateContext(Some(leaf));
    trusted
  }
}

/// Hostname check. Chain trust status has no name bit, so a public certificate
/// issued for a different host would otherwise look clean.
unsafe fn ssl_policy_accepts(chain: *const CERT_CHAIN_CONTEXT, host: &str) -> bool {
  if host.is_empty() || chain.is_null() {
    return false;
  }
  let mut wide: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
  let mut extra = HTTPSPolicyCallbackData {
    Anonymous: HTTPSPolicyCallbackData_0 {
      cbSize: size_of::<HTTPSPolicyCallbackData>() as u32,
    },
    dwAuthType: AUTHTYPE_SERVER,
    fdwChecks: 0,
    pwszServerName: PWSTR(wide.as_mut_ptr()),
  };
  let parameters = CERT_CHAIN_POLICY_PARA {
    cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
    dwFlags: CERT_CHAIN_POLICY_FLAGS(0),
    pvExtraPolicyPara: &mut extra as *mut HTTPSPolicyCallbackData as *mut c_void,
  };
  let mut status = CERT_CHAIN_POLICY_STATUS {
    cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
    ..CERT_CHAIN_POLICY_STATUS::default()
  };
  let verified = unsafe {
    CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &parameters, &mut status)
      .as_bool()
  };
  verified && status.dwError == 0
}

struct KeyContainer {
  name: Vec<u16>,
  provider: Vec<u16>,
  prov_type: u32,
  flags: u32,
  key_spec: u32,
}

struct ImportedClientMaterial {
  cert_ders: Vec<Vec<u8>>,
  containers: Vec<KeyContainer>,
}

impl Drop for ImportedClientMaterial {
  fn drop(&mut self) {
    delete_imported_client_material(self);
  }
}

fn collect_imported_material(store: HCERTSTORE) -> ImportedClientMaterial {
  let mut material = ImportedClientMaterial {
    cert_ders: Vec::new(),
    containers: Vec::new(),
  };
  unsafe {
    let mut previous: *mut CERT_CONTEXT = std::ptr::null_mut();
    loop {
      let current = CertEnumCertificatesInStore(
        store,
        if previous.is_null() {
          None
        } else {
          Some(previous)
        },
      );
      if current.is_null() {
        break;
      }
      if let Some(container) = key_container(current) {
        material.containers.push(container);
      }
      let encoded =
        std::slice::from_raw_parts((*current).pbCertEncoded, (*current).cbCertEncoded as usize);
      material.cert_ders.push(encoded.to_vec());
      previous = current;
    }
  }
  material
}

fn key_container(context: *const CERT_CONTEXT) -> Option<KeyContainer> {
  unsafe {
    let mut size = 0u32;
    if CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, None, &mut size)
      .is_err()
      || size == 0
    {
      return None;
    }
    // The property blob contains pointers. A `Vec<u8>` is only 1-byte aligned,
    // so copy into `u64` storage before reading `CRYPT_KEY_PROV_INFO`.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    if CertGetCertificateContextProperty(
      context,
      CERT_KEY_PROV_INFO_PROP_ID,
      Some(buffer.as_mut_ptr().cast()),
      &mut size,
    )
    .is_err()
    {
      return None;
    }
    let info = &*(buffer.as_ptr() as *const CRYPT_KEY_PROV_INFO);
    let name = copy_wide(info.pwszContainerName);
    if name.len() <= 1 {
      return None;
    }
    Some(KeyContainer {
      name,
      provider: copy_wide(info.pwszProvName),
      prov_type: info.dwProvType,
      flags: info.dwFlags.0,
      key_spec: info.dwKeySpec,
    })
  }
}

fn copy_wide(value: PWSTR) -> Vec<u16> {
  if value.is_null() {
    return vec![0];
  }
  unsafe {
    let mut len = 0usize;
    while *value.0.add(len) != 0 {
      len += 1;
      if len > 4096 {
        break;
      }
    }
    let mut out = Vec::with_capacity(len + 1);
    out.extend_from_slice(std::slice::from_raw_parts(value.0, len));
    out.push(0);
    out
  }
}

fn delete_imported_client_material(material: &ImportedClientMaterial) {
  let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
  if let Ok(personal) = unsafe { CertOpenSystemStoreW(None, w!("MY")) } {
    for der in &material.cert_ders {
      unsafe {
        delete_imported_certificate(personal, encoding, der, &material.containers);
      }
    }
    unsafe {
      let _ = CertCloseStore(Some(personal), 0);
    }
  }
  for container in &material.containers {
    delete_key_container(container);
  }
}

/// Delete only the `MY` copy whose key container is one this import created.
///
/// `CERT_FIND_EXISTING` matches every byte-identical certificate, including one
/// the user already had for another app.
unsafe fn delete_imported_certificate(
  personal: HCERTSTORE,
  encoding: CERT_QUERY_ENCODING_TYPE,
  der: &[u8],
  containers: &[KeyContainer],
) {
  unsafe {
    let search = CertCreateCertificateContext(encoding, der);
    if search.is_null() {
      return;
    }
    let mut previous: Option<*const CERT_CONTEXT> = None;
    loop {
      let found = CertFindCertificateInStore(
        personal,
        encoding,
        0,
        CERT_FIND_EXISTING,
        Some(search.cast()),
        previous,
      );
      if found.is_null() {
        break;
      }
      if certificate_uses_recorded_key(found, containers) {
        // Frees `found`. The find call already freed `previous`.
        let _ = CertDeleteCertificateFromStore(found);
        previous = None;
      } else {
        previous = Some(found);
      }
    }
    let _ = CertFreeCertificateContext(Some(search));
  }
}

unsafe fn certificate_uses_recorded_key(
  context: *const CERT_CONTEXT,
  containers: &[KeyContainer],
) -> bool {
  let Some(container) = key_container(context) else {
    return false;
  };
  containers
    .iter()
    .any(|recorded| recorded.name == container.name && recorded.prov_type == container.prov_type)
}

fn provider_name(container: &KeyContainer) -> PCWSTR {
  if container.provider.len() <= 1 {
    PCWSTR::null()
  } else {
    PCWSTR(container.provider.as_ptr())
  }
}

fn delete_key_container(container: &KeyContainer) {
  let machine = container.flags & CRYPT_MACHINE_KEYSET.0 != 0;
  unsafe {
    if container.prov_type == 0 {
      let mut provider = NCRYPT_PROV_HANDLE::default();
      if NCryptOpenStorageProvider(&mut provider, provider_name(container), 0).is_err() {
        return;
      }
      let mut key = NCRYPT_KEY_HANDLE::default();
      let flags = if machine {
        NCRYPT_MACHINE_KEY_FLAG
      } else {
        NCRYPT_FLAGS(0)
      };
      if NCryptOpenKey(
        provider,
        &mut key,
        PCWSTR(container.name.as_ptr()),
        CERT_KEY_SPEC(container.key_spec),
        flags,
      )
      .is_ok()
        && NCryptDeleteKey(key, 0).is_err()
      {
        let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
      }
      let _ = NCryptFreeObject(NCRYPT_HANDLE(provider.0));
    } else {
      // `CRYPT_KEY_PROV_INFO.dwFlags` includes `CRYPT_USER_KEYSET`, which
      // `CryptAcquireContextW` rejects. Keep only the machine-keyset bit.
      let mut flags = CRYPT_DELETEKEYSET;
      if machine {
        flags |= CRYPT_MACHINE_KEYSET.0;
      }
      let mut provider = 0usize;
      let _ = CryptAcquireContextW(
        &mut provider,
        PCWSTR(container.name.as_ptr()),
        provider_name(container),
        container.prov_type,
        flags,
      );
    }
  }
}
