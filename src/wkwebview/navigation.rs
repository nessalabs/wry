use objc2::DeclaredClass;
#[cfg(target_os = "macos")]
use objc2_foundation::MainThreadMarker;
use objc2_foundation::{NSHTTPURLResponse, NSObjectProtocol, NSString, NSURLResponse, ns_string};
use objc2_web_kit::{
  WKNavigation, WKNavigationAction, WKNavigationActionPolicy, WKNavigationResponse,
  WKNavigationResponsePolicy,
};

#[cfg(target_os = "ios")]
use crate::wkwebview::ios::WKWebView::WKWebView;
#[cfg(target_os = "macos")]
use objc2_web_kit::WKWebView;

use crate::{hooks::allow_navigation, PageLoadEvent};

use super::class::wry_navigation_delegate::WryNavigationDelegate;

pub(crate) fn did_commit_navigation(
  this: &WryNavigationDelegate,
  webview: &WKWebView,
  _navigation: &WKNavigation,
) {
  unsafe {
    // Call on_load_handler
    if let Some(on_page_load) = &this.ivars().on_page_load_handler {
      on_page_load(PageLoadEvent::Started);
    }

    // Inject scripts
    let mut pending_scripts = this.ivars().pending_scripts.lock().unwrap();
    if let Some(scripts) = pending_scripts.take() {
      for script in scripts {
        let crate::hooks::PendingScript {
          source,
          world,
          callback,
        } = script;
        let handler = super::javascript_completion_handler(callback);
        if let Some(world) = world.as_deref() {
          // Only macOS has `evaluateJavaScript:inFrame:inContentWorld:`. On iOS the
          // queued world script is skipped; `eval_in_world` already returns
          // `UnsupportedFeature` before queueing.
          #[cfg(target_os = "macos")]
          if let Some(mtm) = MainThreadMarker::new() {
            let content_world = super::cached_content_world(this, world, mtm);
            webview.evaluateJavaScript_inFrame_inContentWorld_completionHandler(
              &NSString::from_str(&source),
              None,
              &content_world,
              handler.as_deref(),
            );
          }
          #[cfg(not(target_os = "macos"))]
          let _ = (world, handler);
        } else {
          webview
            .evaluateJavaScript_completionHandler(&NSString::from_str(&source), handler.as_deref());
        }
      }
    }
  }
}

pub(crate) fn did_finish_navigation(
  this: &WryNavigationDelegate,
  _webview: &WKWebView,
  _navigation: &WKNavigation,
) {
  if let Some(on_page_load) = &this.ivars().on_page_load_handler {
    on_page_load(PageLoadEvent::Finished);
  }
}

// Navigation handler
pub(crate) fn navigation_policy(
  this: &WryNavigationDelegate,
  _webview: &WKWebView,
  action: &WKNavigationAction,
  handler: &block2::Block<dyn Fn(WKNavigationActionPolicy)>,
) {
  unsafe {
    // <https://developer.apple.com/documentation/webkit/wknavigationaction/shouldperformdownload>
    // Available: macOS 11.3+, iOS 14.5+
    let can_download = action.respondsToSelector(objc2::sel!(shouldPerformDownload));
    let should_download: bool = if can_download {
      action.shouldPerformDownload()
    } else {
      false
    };
    let request = action.request();
    // The request URL is nullable: a navigation with no URL cannot be
    // evaluated against the navigation policy, so cancel it.
    let Some(url) = request.URL().and_then(|url| url.absoluteString()) else {
      (*handler).call((WKNavigationActionPolicy::Cancel,));
      return;
    };

    if should_download {
      let has_download_handler = this.ivars().has_download_handler;
      if has_download_handler {
        (*handler).call((WKNavigationActionPolicy::Download,));
      } else {
        (*handler).call((WKNavigationActionPolicy::Cancel,));
      }
    } else {
      let url = url.to_string();
      let top_level_allow = (this.ivars().navigation_policy_function)(url.clone());
      // A missing target frame is treated as the main frame. WebKit uses a nil
      // target frame for window.open navigations, which are not subframes.
      #[cfg(target_os = "macos")]
      let is_main_frame = action
        .targetFrame()
        .map(|frame| frame.isMainFrame())
        .unwrap_or(true);
      #[cfg(not(target_os = "macos"))]
      let is_main_frame = true;
      #[cfg(target_os = "macos")]
      let frame_allow = if is_main_frame {
        None
      } else {
        this
          .ivars()
          .frame_navigation_handler
          .as_ref()
          .map(|frame_handler| frame_handler(url))
      };
      #[cfg(not(target_os = "macos"))]
      let frame_allow = None;
      let allow = allow_navigation(is_main_frame, top_level_allow, frame_allow);
      let policy = if allow {
        WKNavigationActionPolicy::Allow
      } else {
        WKNavigationActionPolicy::Cancel
      };
      (*handler).call((policy,));
    }
  }
}

// Navigation handler
pub(crate) fn navigation_policy_response(
  this: &WryNavigationDelegate,
  _webview: &WKWebView,
  response: &WKNavigationResponse,
  handler: &block2::Block<dyn Fn(WKNavigationResponsePolicy)>,
) {
  unsafe {
    let can_show_mime_type = response.canShowMIMEType();

    // WebKit leaves `Content-Disposition: attachment` to the client and commits a
    // displayable attachment (PDF, image, text...) as a page otherwise, which shows
    // up blank. Download it instead, as browsers and the other backends do.
    if !can_show_mime_type || is_attachment(&response.response()) {
      let has_download_handler = this.ivars().has_download_handler;
      if has_download_handler {
        (*handler).call((WKNavigationResponsePolicy::Download,));
        return;
      }
    }

    (*handler).call((WKNavigationResponsePolicy::Allow,));
  }
}

/// Whether the response is an HTTP response with `Content-Disposition: attachment`.
fn is_attachment(response: &NSURLResponse) -> bool {
  let Some(response) = response.downcast_ref::<NSHTTPURLResponse>() else {
    return false;
  };
  // `valueForHTTPHeaderField:` needs macOS 10.15 / iOS 13, so search `allHeaderFields` manually.
  // The URL loading system should normalize the header name but the NSDictionary look-up is also
  // case-insensitive in obj-c so this matches content-type and Content-Type alike anyway.
  let headers = response.allHeaderFields();
  headers
    .valueForKey(ns_string!("Content-Disposition"))
    .and_then(|value| value.downcast::<NSString>().ok())
    .is_some_and(|disposition| {
      disposition
        .to_string()
        .split(';')
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("attachment"))
    })
}

pub(crate) fn web_content_process_did_terminate(
  this: &WryNavigationDelegate,
  _webview: &WKWebView,
) {
  if let Some(on_web_content_process_terminate) =
    &this.ivars().on_web_content_process_terminate_handler
  {
    on_web_content_process_terminate();
  }
}
