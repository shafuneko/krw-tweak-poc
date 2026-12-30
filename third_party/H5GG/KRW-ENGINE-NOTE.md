# H5GG (vendored)

Source: https://github.com/H5GG/H5GG
Commit: `b47b56676c89124362bd11aa3aaf95b02c07ca22`
License: MIT, Copyright (c) 2023 RootHide (see `LICENSE`).

H5GG is "an iOS Mod Engine with JavaScript APIs & Html5 UI" by RootHide. KRW Engine v0.2
reuses its HTML5 UI (`Index.html`, `Index-en.html`, `jquery.min.js`, `initial.js`, JS API docs)
and the `h5gg.*` JavaScript API contract. The original native dylib/UIWebView layer
(`Tweak.mm`, `FloatMenu.h`, `FloatWindow.h`, `FloatButton.h`, `TopShow.h`, ...) is vendored here
for reference and credits, but is **not compiled** into KRW Engine:

- H5GG's original engine injects a dylib into the game process and uses `task_for_pid` /
  `mach_vm_*` from inside that process. KRW Engine must never inject into the game; it runs as a
  standalone app and accesses target memory only through Terminus kernel R/W from outside.
- H5GG's menu uses UIWebView and private WebKit KVC hooks (`documentView.webView.mainFrame.javaScriptContext`,
  `_setDrawInWebThread:`), which are not suitable on iOS 26/27 SDKs.

KRW Engine therefore keeps H5GG's HTML UI and `h5gg` JS API names/semantics, and replaces the
native layer with:

- `app/web_shell.m`: WKWebView shell + synchronous `prompt()` bridge + `h5gg` JS injection.
- `app/h5gg_engine.m`: H5GG-compatible `h5gg.*` engine (I8..F64, searchNumber/Nearby,
  getResults/getValue/setValue/editAll/getRangesList/getProcList/setTargetProc/...) backed by
  Terminus kernel R/W (`pm_read`/`pm_write`, vm_map regions, Mach-O header scan for modules).
- `app/mcp_server.m`: optional LAN MCP (JSON-RPC 2.0) server exposing the same engine to agents.

The bundled `Index.html` is loaded with `var h5gg_jquery_stub;` replaced by `jquery.min.js`
at runtime, the same trick H5GG's `Tweak.mm` uses to avoid loading jQuery from a CDN.
