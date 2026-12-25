---
"wry": minor
---

Add `WebViewBuilder::with_media_capture_handler` so the host can allow or deny a frame's camera and microphone request on macOS and iOS. Without a handler every request is still allowed.
