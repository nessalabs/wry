//! macOS client certificates and server-trust evaluation.
//!
//! WebKit's `NavigationState` completes an unimplemented
//! `webView:didReceiveAuthenticationChallenge:completionHandler:` with
//! `RejectProtectionSpaceAndContinue`. Once this class implements the method,
//! every challenge has to be answered. `PerformDefault` and a missing handler
//! therefore use `NSURLSessionAuthChallengeRejectProtectionSpace`, which is
//! that same disposition, so callers that do not install a handler keep the
//! behavior wry has today.

use std::{
  cell::RefCell,
  ffi::{c_void, CString},
  path::PathBuf,
  ptr::{self, NonNull},
  sync::Mutex,
};

use block2::Block;
use objc2::{class, msg_send, rc::Retained};
use objc2_core_foundation::{
  kCFTypeArrayCallBacks, kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, CFArray,
  CFArrayCreate, CFArrayGetCount, CFArrayGetValueAtIndex, CFDictionary, CFDictionaryCreate,
  CFDictionaryGetValue, CFRetained,
};
use objc2_foundation::{
  NSData, NSString, NSURLAuthenticationChallenge, NSURLAuthenticationMethodClientCertificate,
  NSURLAuthenticationMethodServerTrust, NSURLCredential, NSURLSessionAuthChallengeDisposition,
};

use crate::{
  hooks::{client_certificate_pem, pem_ders, AuthenticationHandler},
  AuthenticationChallenge, AuthenticationChallengeKind, AuthenticationChallengeResponse,
  ClientCertificate,
};

/// An identity whose private key lives in a temporary keychain.
///
/// The identity is released first so its key reference does not outlive the
/// keychain. `SecKeychainDelete` removes the file and does **not** release the
/// `SecKeychainRef`, so the reference is `CFRelease`d on every path.
pub(crate) struct ImportedIdentity {
  identity: *mut c_void,
  keychain: *mut c_void,
  path: PathBuf,
}

impl Drop for ImportedIdentity {
  fn drop(&mut self) {
    unsafe {
      if !self.identity.is_null() {
        CFRelease(self.identity);
        self.identity = ptr::null_mut();
      }
      if !self.keychain.is_null() {
        let status = SecKeychainDelete(self.keychain);
        CFRelease(self.keychain);
        self.keychain = ptr::null_mut();
        if status != 0 {
          let _ = std::fs::remove_file(&self.path);
        }
      }
    }
  }
}

pub(super) fn handle(
  identities: &RefCell<Vec<ImportedIdentity>>,
  challenge: &NSURLAuthenticationChallenge,
  completion: &Block<dyn Fn(NSURLSessionAuthChallengeDisposition, *mut NSURLCredential)>,
  handler: Option<&AuthenticationHandler>,
) {
  let Some(handler) = handler else {
    complete(completion, REJECT_PROTECTION_SPACE, ptr::null_mut());
    return;
  };

  // SAFETY: the authentication-method constants are process-lifetime CF strings.
  // Reading `extern static` is unsafe; the values are only compared, never freed.
  let (server_trust, client_certificate) = unsafe {
    (
      is_method(challenge, NSURLAuthenticationMethodServerTrust),
      is_method(challenge, NSURLAuthenticationMethodClientCertificate),
    )
  };
  if !server_trust && !client_certificate {
    // HTTP basic/digest/NTLM/negotiate stay on the historical disposition so
    // WebKit's own credential UI is unchanged.
    complete(completion, REJECT_PROTECTION_SPACE, ptr::null_mut());
    return;
  }

  let space = unsafe { challenge.protectionSpace() };
  let kind = if client_certificate {
    AuthenticationChallengeKind::ClientCertificate {
      acceptable_issuers: Vec::new(),
      available: Vec::new(),
    }
  } else {
    AuthenticationChallengeKind::ServerTrust {
      server_certificate_pem: None,
      error: None,
    }
  };
  let port = unsafe { space.port() };
  let response = handler(AuthenticationChallenge {
    host: unsafe { space.host() }.to_string(),
    port: u16::try_from(port).unwrap_or(0),
    is_proxy: unsafe { space.isProxy() },
    kind,
  });

  match response {
    AuthenticationChallengeResponse::PerformDefault => {
      complete(completion, REJECT_PROTECTION_SPACE, ptr::null_mut());
    }
    AuthenticationChallengeResponse::Cancel
    | AuthenticationChallengeResponse::SelectAvailableClientCertificate(_) => {
      // macOS does not enumerate identities into `available`.
      complete(completion, CANCEL_CHALLENGE, ptr::null_mut());
    }
    AuthenticationChallengeResponse::UseClientCertificate(certificate) => {
      if !client_certificate {
        complete(completion, CANCEL_CHALLENGE, ptr::null_mut());
        return;
      }
      match import_identity(&certificate) {
        Some(imported) => {
          let credential = credential_for_identity(imported.identity);
          identities.borrow_mut().push(imported);
          if credential.is_null() {
            complete(completion, CANCEL_CHALLENGE, ptr::null_mut());
          } else {
            complete(completion, USE_CREDENTIAL, credential);
          }
        }
        None => complete(completion, CANCEL_CHALLENGE, ptr::null_mut()),
      }
    }
    AuthenticationChallengeResponse::TrustWithExtraAnchors { extra_ca_pem } => {
      if !server_trust {
        complete(completion, CANCEL_CHALLENGE, ptr::null_mut());
        return;
      }
      // SAFETY: `serverTrust` is the protection-space category that objc2 0.3
      // does not bind. The getter returns an autoreleased SecTrustRef.
      let trust: *mut c_void = unsafe { msg_send![&*space, serverTrust] };
      if trust.is_null() || !trust_with_extra_anchors(trust, &extra_ca_pem) {
        // The trust object was mutated. Cancel instead of falling through to
        // the default disposition, which would observe those anchors.
        complete(completion, CANCEL_CHALLENGE, ptr::null_mut());
        return;
      }
      // SAFETY: `credentialForTrust:` is not bound by objc2-web-kit 0.3. It
      // returns an autoreleased credential. The completion handler retains it
      // synchronously, before this function returns to the enclosing pool.
      let credential: *mut NSURLCredential =
        unsafe { msg_send![class!(NSURLCredential), credentialForTrust: trust] };
      if credential.is_null() {
        complete(completion, CANCEL_CHALLENGE, ptr::null_mut());
      } else {
        complete(completion, USE_CREDENTIAL, credential);
      }
    }
  }
}

const REJECT_PROTECTION_SPACE: NSURLSessionAuthChallengeDisposition =
  NSURLSessionAuthChallengeDisposition::RejectProtectionSpace;
const CANCEL_CHALLENGE: NSURLSessionAuthChallengeDisposition =
  NSURLSessionAuthChallengeDisposition::CancelAuthenticationChallenge;
const USE_CREDENTIAL: NSURLSessionAuthChallengeDisposition =
  NSURLSessionAuthChallengeDisposition::UseCredential;

fn complete(
  completion: &Block<dyn Fn(NSURLSessionAuthChallengeDisposition, *mut NSURLCredential)>,
  disposition: NSURLSessionAuthChallengeDisposition,
  credential: *mut NSURLCredential,
) {
  completion.call((disposition, credential));
}

fn is_method(challenge: &NSURLAuthenticationChallenge, expected: &NSString) -> bool {
  unsafe {
    challenge
      .protectionSpace()
      .authenticationMethod()
      .isEqualToString(expected)
  }
}

fn trust_with_extra_anchors(trust: *mut c_void, extra_ca_pem: &str) -> bool {
  unsafe {
    let certificates = pem_ders(extra_ca_pem)
      .iter()
      .filter_map(|der| create_certificate(der))
      .collect::<Vec<_>>();
    let mut values: Vec<*const c_void> = certificates
      .iter()
      .map(|certificate| *certificate as *const c_void)
      .collect();
    // `kCFTypeArrayCallBacks` retains each certificate. NULL callbacks would
    // leave the array holding dangling pointers once we release the +1 from
    // `SecCertificateCreateWithData`.
    let values_ptr = if values.is_empty() {
      ptr::null_mut()
    } else {
      values.as_mut_ptr()
    };
    let Some(anchors) = CFArrayCreate(
      None,
      values_ptr,
      values.len() as isize,
      &kCFTypeArrayCallBacks,
    ) else {
      for certificate in certificates {
        CFRelease(certificate);
      }
      return false;
    };
    for certificate in certificates {
      CFRelease(certificate);
    }
    let anchor_status =
      SecTrustSetAnchorCertificates(trust, CFRetained::as_ptr(&anchors).as_ptr().cast());
    let only_status = SecTrustSetAnchorCertificatesOnly(trust, 0);
    // The trust object retains `anchors` for the evaluation below.
    drop(anchors);
    if anchor_status != 0 || only_status != 0 {
      return false;
    }
    SecTrustEvaluateWithError(trust, ptr::null_mut()) != 0
  }
}

fn create_certificate(der: &[u8]) -> Option<*mut c_void> {
  if der.is_empty() {
    return None;
  }
  let data = unsafe { NSData::dataWithBytes_length(der.as_ptr().cast(), der.len()) };
  // SAFETY: NSData is toll-free bridged to CFData. The certificate copies the
  // bytes, so `data` only has to live for this call.
  let certificate =
    unsafe { SecCertificateCreateWithData(ptr::null(), Retained::as_ptr(&data).cast()) };
  if certificate.is_null() {
    None
  } else {
    Some(certificate)
  }
}

fn import_identity(certificate: &ClientCertificate) -> Option<ImportedIdentity> {
  let _interaction = InteractionGuard::disable();
  let (keychain, path) = create_temporary_keychain()?;
  let identity = if let Some(pkcs12) = certificate.pkcs12_der.as_deref() {
    import_pkcs12(pkcs12, certificate.password.as_deref(), keychain)
  } else {
    import_pem(
      &client_certificate_pem(certificate),
      certificate.password.as_deref(),
      keychain,
    )
  };
  match identity {
    Some(identity) if !identity.is_null() => Some(ImportedIdentity {
      identity,
      keychain,
      path,
    }),
    _ => {
      // Import failed. Delete the file and release the keychain reference.
      unsafe {
        let status = SecKeychainDelete(keychain);
        CFRelease(keychain);
        if status != 0 {
          let _ = std::fs::remove_file(&path);
        }
      }
      None
    }
  }
}

fn credential_for_identity(identity: *mut c_void) -> *mut NSURLCredential {
  // SAFETY: `credentialWithIdentity:password:persistence:` is not bound.
  // Persistence `0` is `NSURLCredentialPersistenceNone`. The result is
  // autoreleased; the caller passes it straight into the completion handler.
  unsafe {
    msg_send![
      class!(NSURLCredential),
      credentialWithIdentity: identity,
      password: ptr::null::<NSString>(),
      persistence: 0isize
    ]
  }
}

struct InteractionState {
  depth: u32,
  previous: u8,
}

fn interaction_state() -> &'static Mutex<InteractionState> {
  static STATE: Mutex<InteractionState> = Mutex::new(InteractionState {
    depth: 0,
    previous: 1,
  });
  &STATE
}

struct InteractionGuard {
  armed: bool,
}

impl InteractionGuard {
  fn disable() -> Self {
    let mut state = interaction_state()
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    if state.depth == 0 {
      let mut previous = 1u8;
      unsafe {
        let _ = SecKeychainGetUserInteractionAllowed(&mut previous);
        let _ = SecKeychainSetUserInteractionAllowed(0);
      }
      state.previous = previous;
    }
    state.depth += 1;
    Self { armed: true }
  }
}

impl Drop for InteractionGuard {
  fn drop(&mut self) {
    if !self.armed {
      return;
    }
    let mut state = interaction_state()
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.depth = state.depth.saturating_sub(1);
    if state.depth == 0 {
      unsafe {
        let _ = SecKeychainSetUserInteractionAllowed(state.previous);
      }
    }
  }
}

fn random_password() -> Option<CString> {
  let mut bytes = [0u8; 32];
  // SAFETY: `NULL` is the default random source. `bytes` is a 32-byte stack buffer.
  let status = unsafe { SecRandomCopyBytes(ptr::null(), bytes.len(), bytes.as_mut_ptr()) };
  if status != 0 {
    return None;
  }
  let mut password = String::with_capacity(bytes.len() * 2);
  for byte in bytes {
    password.push_str(&format!("{byte:02x}"));
  }
  CString::new(password).ok()
}

fn create_temporary_keychain() -> Option<(*mut c_void, PathBuf)> {
  let path = std::env::temp_dir().join(format!(
    "wry-identity-{}-{}",
    std::process::id(),
    unique_keychain_id()
  ));
  let path_c = CString::new(path.to_string_lossy().as_bytes()).ok()?;
  let password = random_password()?;
  let mut keychain: *mut c_void = ptr::null_mut();
  let status = unsafe {
    SecKeychainCreate(
      path_c.as_ptr(),
      password.as_bytes().len() as u32,
      password.as_ptr().cast(),
      0,
      ptr::null(),
      &mut keychain,
    )
  };
  if status != 0 || keychain.is_null() {
    if !keychain.is_null() {
      unsafe { CFRelease(keychain) };
    }
    let _ = std::fs::remove_file(&path);
    None
  } else {
    Some((keychain, path))
  }
}

fn unique_keychain_id() -> u64 {
  use std::sync::atomic::{AtomicU64, Ordering};
  static NEXT: AtomicU64 = AtomicU64::new(1);
  NEXT.fetch_add(1, Ordering::Relaxed)
}

fn import_pkcs12(
  pkcs12: &[u8],
  password: Option<&str>,
  keychain: *mut c_void,
) -> Option<*mut c_void> {
  let data = unsafe { NSData::dataWithBytes_length(pkcs12.as_ptr().cast(), pkcs12.len()) };
  let password = NSString::from_str(password.unwrap_or(""));
  let dictionary = import_options(&password, keychain)?;
  let mut items: *mut CFArray = ptr::null_mut();
  let status = unsafe {
    SecPKCS12Import(
      Retained::as_ptr(&data).cast(),
      CFRetained::as_ptr(&dictionary).as_ptr().cast(),
      &mut items,
    )
  };
  if status != 0 {
    if !items.is_null() {
      unsafe { CFRelease(items.cast()) };
    }
    return None;
  }
  let items = NonNullArray::from_raw(items)?;
  unsafe { identity_from_pkcs12_items(&items) }
}

fn import_pem(pem: &str, password: Option<&str>, keychain: *mut c_void) -> Option<*mut c_void> {
  let data = unsafe { NSData::dataWithBytes_length(pem.as_ptr().cast(), pem.len()) };
  let mut format: u32 = kSecFormatPEMSequence;
  let mut item_type: u32 = 0;
  let password = password.map(|password| NSString::from_str(password));
  let mut parameters = SecItemImportExportKeyParameters {
    version: 0,
    flags: 0,
    passphrase: password
      .as_ref()
      .map(|password| Retained::as_ptr(password).cast())
      .unwrap_or(ptr::null()),
    alert_title: ptr::null(),
    alert_prompt: ptr::null(),
    access_ref: ptr::null(),
    key_usage: ptr::null(),
    key_attributes: ptr::null(),
  };
  let mut items: *mut CFArray = ptr::null_mut();
  let status = unsafe {
    SecItemImport(
      Retained::as_ptr(&data).cast(),
      ptr::null(),
      &mut format,
      &mut item_type,
      0,
      &mut parameters,
      keychain,
      &mut items,
    )
  };
  if status != 0 {
    if !items.is_null() {
      unsafe { CFRelease(items.cast()) };
    }
    return None;
  }
  let items = NonNullArray::from_raw(items)?;
  unsafe {
    if let Some(identity) = first_of_type(&items, SecIdentityGetTypeID()) {
      return Some(CFRetain(identity) as *mut c_void);
    }
    let certificate = first_of_type(&items, SecCertificateGetTypeID())?;
    let mut identity: *mut c_void = ptr::null_mut();
    let status = SecIdentityCreateWithCertificate(keychain, certificate, &mut identity);
    if status != 0 || identity.is_null() {
      None
    } else {
      Some(identity)
    }
  }
}

fn import_options(password: &NSString, keychain: *mut c_void) -> Option<CFRetained<CFDictionary>> {
  unsafe {
    let mut keys = [
      kSecImportExportPassphrase as *const c_void,
      kSecImportExportKeychain as *const c_void,
    ];
    let mut values = [ptr::from_ref(password).cast::<c_void>(), keychain.cast()];
    CFDictionaryCreate(
      None,
      keys.as_mut_ptr(),
      values.as_mut_ptr(),
      2,
      &kCFTypeDictionaryKeyCallBacks,
      &kCFTypeDictionaryValueCallBacks,
    )
  }
}

unsafe fn identity_from_pkcs12_items(items: &CFArray) -> Option<*mut c_void> {
  unsafe {
    let count = CFArrayGetCount(items);
    let mut index = 0;
    while index < count {
      let item = CFArrayGetValueAtIndex(items, index) as *const CFDictionary;
      if !item.is_null() {
        let identity = CFDictionaryGetValue(&*item, kSecImportItemIdentity as *const c_void);
        if !identity.is_null() {
          return Some(CFRetain(identity) as *mut c_void);
        }
      }
      index += 1;
    }
    None
  }
}

unsafe fn first_of_type(items: &CFArray, type_id: usize) -> Option<*const c_void> {
  unsafe {
    let count = CFArrayGetCount(items);
    let mut index = 0;
    while index < count {
      let item = CFArrayGetValueAtIndex(items, index);
      if !item.is_null() && CFGetTypeID(item) == type_id {
        return Some(item);
      }
      index += 1;
    }
    None
  }
}

struct NonNullArray(CFRetained<CFArray>);

impl NonNullArray {
  fn from_raw(pointer: *mut CFArray) -> Option<Self> {
    NonNull::new(pointer).map(|pointer| Self(unsafe { CFRetained::from_raw(pointer) }))
  }
}

impl std::ops::Deref for NonNullArray {
  type Target = CFArray;
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
  fn CFRelease(cf: *const c_void);
  fn CFRetain(cf: *const c_void) -> *const c_void;
  fn CFGetTypeID(cf: *const c_void) -> usize;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
  static kSecImportExportPassphrase: *const c_void;
  static kSecImportExportKeychain: *const c_void;
  static kSecImportItemIdentity: *const c_void;

  fn SecCertificateCreateWithData(allocator: *const c_void, data: *const c_void) -> *mut c_void;
  fn SecTrustSetAnchorCertificates(trust: *mut c_void, anchors: *const c_void) -> i32;
  fn SecTrustSetAnchorCertificatesOnly(trust: *mut c_void, only: u8) -> i32;
  fn SecTrustEvaluateWithError(trust: *mut c_void, error: *mut *mut c_void) -> u8;
  fn SecKeychainCreate(
    path: *const i8,
    password_length: u32,
    password: *const c_void,
    prompt_user: u8,
    initial_access: *const c_void,
    keychain: *mut *mut c_void,
  ) -> i32;
  fn SecKeychainDelete(keychain: *mut c_void) -> i32;
  fn SecKeychainGetUserInteractionAllowed(state: *mut u8) -> i32;
  fn SecKeychainSetUserInteractionAllowed(state: u8) -> i32;
  fn SecRandomCopyBytes(random: *const c_void, count: usize, bytes: *mut u8) -> i32;
  fn SecPKCS12Import(data: *const c_void, options: *const c_void, items: *mut *mut CFArray) -> i32;
  fn SecItemImport(
    data: *const c_void,
    file_name: *const c_void,
    input_format: *mut u32,
    item_type: *mut u32,
    flags: u32,
    key_params: *mut SecItemImportExportKeyParameters,
    keychain: *mut c_void,
    out_items: *mut *mut CFArray,
  ) -> i32;
  fn SecIdentityCreateWithCertificate(
    keychain: *mut c_void,
    certificate: *const c_void,
    identity: *mut *mut c_void,
  ) -> i32;
  fn SecIdentityGetTypeID() -> usize;
  fn SecCertificateGetTypeID() -> usize;
}

#[repr(C)]
struct SecItemImportExportKeyParameters {
  version: u32,
  flags: u32,
  passphrase: *const c_void,
  alert_title: *const c_void,
  alert_prompt: *const c_void,
  access_ref: *const c_void,
  key_usage: *const c_void,
  key_attributes: *const c_void,
}

/// `kSecFormatPEMSequence` from `SecImportExport.h`.
#[allow(non_upper_case_globals)]
const kSecFormatPEMSequence: u32 = 10;
