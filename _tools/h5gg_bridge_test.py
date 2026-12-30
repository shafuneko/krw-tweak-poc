#!/usr/bin/env python3
"""Host-side checks for the H5GG bridge (G1/G2) assets, wiring and contracts."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
failures = []
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass


def check(name, condition, detail=""):
    if condition:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f": {detail}" if detail else ""))
        failures.append(name)


def read(rel):
    path = ROOT / rel
    if not path.is_file():
        check(f"{rel} exists", False, "missing")
        return ""
    return path.read_text(encoding="utf-8")


h5gg = "third_party/H5GG/"
index_ja = read(h5gg + "Index-ja.html")
doc_ja = read(h5gg + "h5gg-js-doc-ja.js")
initial = read(h5gg + "initial.js")
jquery = read(h5gg + "jquery.min.js")
index_en = read(h5gg + "Index-en.html")
index_zh = read(h5gg + "Index.html")

# --- bundled Japanese H5GG assets ---
check("Index-ja.html exists and is nonempty", len(index_ja) > 20000)
check("Index-ja.html keeps jQuery stub marker exactly once",
      index_ja.count("var h5gg_jquery_stub;") == 1,
      str(index_ja.count("var h5gg_jquery_stub;")))
check("Index-ja.html keeps jQuery fallback URL",
      "https://apps.bdimg.com/libs/jquery/2.1.4/jquery.min.js" in index_ja)
check("Index-ja.html keeps head/body tags",
      index_ja.count("</head>") == 1 and index_ja.count("<body") == 1 and
      index_ja.count("</body>") == 1)
check("jquery.min.js is bundled without </script>",
      len(jquery) > 80000 and "</script" not in jquery.lower())
check("Index-en.html and Index.html are bundled",
      len(index_en) > 20000 and len(index_zh) > 20000)
check("h5gg-js-doc-ja.js is bundled Japanese doc",
      len(doc_ja) > 1000 and "H5GG JavaScript エンジン ドキュメント" in doc_ja and
      "h5gg.searchNumber(" in doc_ja and "h5gg.getRangesList(" in doc_ja)
check("initial.js has Japanese locale branch", "isJa" in initial and "JS エラー" in initial)

required_ui = [
    "検索", "近傍検索", "クリア", "一括変更", "更新", "スクリプト",
    "Tweak作成", "検索結果数", "キャンセル", "対象プロセスを選択",
    "ローカル", "ネットワーク", "符号あり", "符号なし",
    "メモリ開始", "メモリ終了", "数値検索", "近傍範囲", "許容誤差",
    "参照", "読み込み", "JS を読み込む", "HTML を読み込む",
]
for text in required_ui:
    check(f"Index-ja.html UI text: {text}", text in index_ja)

# --- H5GG Index-ja modifications: default/bundled section + network fetch ---
check("Index-ja.html has bundled default section",
      'id="defaultjslist"' in index_ja and "デフォルト（同梱）" in index_ja)
check("Index-ja.html renders default/local split",
      "jsfiles[i].default" in index_ja and "defaultjslist tbody" in index_ja and
      "localjslist tbody" in index_ja)
check("Index-ja.html shows [同梱]/[ローカル] badges",
      "[同梱]" in index_ja and "[ローカル]" in index_ja)
check("Index-ja.html lists Documents/scripts hint",
      "Documents/scripts" in index_ja and "h5gg_script_put" in index_ja)
check("Index-ja.html routes remote URLs through /ui/fetch",
      "/ui/fetch?url=" in index_ja and "h5ggBridge.base" in index_ja)
check("Index-ja.html keeps network tab",
      'id="netjsurl"' in index_ja and "onClickLoadScript($('#netjsurl').val(), 'js')" in index_ja)
check("Index-ja.html keeps JS API calls",
      all(tok in index_ja for tok in [
          "h5gg.getProcList()", "h5gg.getResults(", "h5gg.getResultsCount()",
          "h5gg.searchNumber(", "h5gg.searchNearby(", "h5gg.setTargetProc(",
          "h5gg.setValue(", "h5gg.getValue(", "h5gg.clearResults()",
          "h5gg.setFloatTolerance(", "setLayoutAction(", "setWindowRect(",
      ]))
check("Index-ja.html auto-attaches target and hides process picker",
      "Auto-attach target process" in index_ja and
      'h5gg.setTargetProc(cand)' in index_ja and
      '$("#popup_proclist").hide()' in index_ja and
      "setInterval(function(){" not in index_ja)
check("Index-ja.html title shows auto-attached target small",
      "対象:&nbsp;" in index_ja and 'id="procname"' in index_ja)

# --- injected shim (app/h5gg_shim.js) ---
shim = read("app/h5gg_shim.js")
check("shim is nonempty and has no </script>", len(shim) > 2000 and "</script" not in shim.lower())
check("shim uses sync XHR to POST /h5gg",
      "XMLHttpRequest" in shim and "x.open('POST', BASE + '/h5gg', false)" in shim)
check("shim sets h5gg_internel_version 7.9", "h5gg_internel_version = 7.9" in shim)
for api in ["require", "setFloatTolerance", "searchNumber", "searchNearby",
            "getValue", "setValue", "editAll", "getResults", "getResultsCount",
            "clearResults", "getRangesList", "getProcList", "setTargetProc",
            "getLocalScripts", "setWindowVisible", "setWindowRect",
            "setWindowDrag", "setWindowTouch", "setButtonImage",
            "setButtonAction", "setLayoutAction", "closeMenu", "overlayLog"]:
    check(f"shim defines h5gg.{api}", re.search(r"\b" + re.escape(api) + r"\s*:", shim) is not None)
check("shim getLocalScripts fetches /ui/scripts",
      "GET', BASE + '/ui/scripts'" in shim and "cat.scripts" in shim)
check("shim accepts version-agnostic require", "version-agnostic shim" in shim)
check("shim sends ready beacon and overlayLog", "/ready" in shim and "overlayLog" in shim)
check("shim implements common auto-hide + tick for all pages",
      "__H5GG_AUTO_HIDE__" in shim and "function autoHide" in shim and
      "sessionStorage" in shim and "beacon('/hide'" in shim and
      "beacon('/tick'" in shim and "autoHide('auto_hide')" in shim)
check("shim implements window-level H5GG UI globals",
      "window.setWindowVisible =" in shim and "window.setLayoutAction =" in shim and
      "window.closeMenu =" in shim)
check("shim exposes h5ggBridge raw call/status",
      "window.h5ggBridge =" in shim and "lastError" in shim and "status:" in shim)

# --- HUD / selftest resources ---
hud_html = read("app/h5gg_hud.html")
hud_js = read("app/h5gg_hud.js")
selftest_html = read("app/h5gg_selftest.html")
selftest_js = read("app/h5gg_selftest.js")
check("hud html/js exist and reference each other",
      "h5gg_hud.js" in hud_html and "__HUD_BASE__" in hud_js and
      "/ready" in hud_js and "/tick" in hud_js and "/hide" in hud_js)
check("hud js supports light/heavy + auto hide",
      "__HUD_LIGHT__" in hud_js and "__HUD_AUTO__" in hud_js and "requestAnimationFrame" in hud_js)
check("selftest html loads selftest js", "h5gg_selftest.js" in selftest_html)
for token in ["h5gg.require", "h5gg.getProcList", "h5gg.setTargetProc",
              "h5gg.getRangesList", "h5gg.getValue", "h5gg.searchNumber",
              "h5gg.getResultsCount", "h5gg.getResults", "h5gg.clearResults",
              "h5gg.setFloatTolerance", "/selftest?step=", "writegate",
              "getVmRegions"]:
    check(f"selftest js uses {token}", token in selftest_js)

# --- bundled default ESP scripts ---
esp_html = read("app/default_scripts/esp_default.html")
esp_core = read("app/default_scripts/esp_default_core.js")
esp_overlay = read("app/default_scripts/esp_default_overlay.js")
check("default ESP html exists and references core/overlay",
      "esp_default_core.js" in esp_html and "esp_default_overlay.js" in esp_html and
      "/ui/script?name=esp_default_core.js" in esp_html and
      "/ui/script?name=esp_default_overlay.js" in esp_html)
check("default ESP HTML is a Japanese mod menu sample",
      "デフォルトESP" in esp_html and "esp-canvas" in esp_html and
      "esp-btn-scan" in esp_html and "esp-btn-close" in esp_html)
check("default ESP core uses h5gg.* API",
      all(tok in esp_core for tok in ["h5gg.getProcList", "h5gg.setTargetProc",
                                      "h5gg.getRangesList", "h5gg.getValue",
                                      "h5gg.searchNumber", "h5gg.getResults",
                                      "h5gg.getResultsCount", "h5gg.clearResults"]))
check("default ESP overlay draws on canvas and is replaceable",
      "getContext('2d')" in esp_overlay and "setEntities" in esp_overlay and
      "requestAnimationFrame" in esp_overlay)
check("H5GG official icon.png is bundled with pin credit",
      (ROOT / "third_party" / "H5GG" / "icon.png").is_file() and
      (ROOT / "third_party" / "H5GG" / "icon.png").stat().st_size > 100000 and
      (ROOT / "third_party" / "H5GG" / "icon_50.png").is_file() and
      "icon.png" in read("third_party/H5GG/UPSTREAM.md"))

# --- native sources: Cyanide KRW consistency ---
engine_mem = read("app/engine_mem.m")
engine_process = read("app/engine_process.m")
h5gg_engine = read("app/h5gg_engine.m")
h5gg_ui = read("app/h5gg_ui.m")
http_server = read("app/krw_hud_http_server.m")
mcp = read("app/mcp_server.m")
bridge = read("app/cyanide_minimal_bridge.m")
check("engine_mem uses Cyanide krw_kreadbuf/krw_kwritebuf",
      "krw_kreadbuf" in engine_mem and "krw_kwritebuf" in engine_mem)
check("engine_mem uses Cyanide proc_find/proc_task/task_get_vm_map",
      all(tok in engine_mem for tok in ["proc_find(", "proc_task(", "task_get_vm_map("]))
check("engine_mem reads aperture globals from Cyanide KRWContext",
      "KRWAPIContext" in engine_mem and "socketApertureCountPointer" in engine_mem and
      "socketApertureTablePointer" in engine_mem and "KRWAPILock" in engine_mem)
check("engine_mem uses iOS 27 xnu-13432 vm_map layout",
      "kKREMapHdrNEntriesOffset = 0x28" in engine_mem and
      "kKREEntryNextOffset = 0x08" in engine_mem and
      "kKREEntryFlagsOffset = 0x38" in engine_mem and
      "kKREEntryProtShift = 4" in engine_mem)
check("engine_mem does not use krw-engine standalone aperture/demo layout",
      "krw_physical_aperture_globals(" not in engine_mem and
      '#import "demo_target.h"' not in engine_mem and
      "RCDemoCurrentLayout" not in engine_mem)
check("engine_process uses Cyanide allproc + offsets",
      "terminus_backend_allproc()" in engine_process and
      "off_proc_p_list_le_next" in engine_process and
      "off_proc_p_name" in engine_process and
      "kutils_decode_kernel_ptr" in engine_process)
check("write gate defaults to NO",
      "gKREWriteAccessAllowed = NO" in engine_mem and
      "write access is disabled" in engine_mem)
check("h5gg_engine dispatches normalized commands and pid/name setTargetProc",
      "KREH5GGNormalizeCommand" in h5gg_engine and "KREH5GGNormalizeArgs" in h5gg_engine and
      "strtoll" in h5gg_engine and "h5gg.getVmRegions" in h5gg_engine and
      "krw.pmSelfTest" in h5gg_engine)
check("h5gg_ui serves /ui/scripts, /ui/menu, /ui/script, /ui/selftest, /ui/hud, /ui/fetch",
      all(tok in h5gg_ui for tok in ["/ui/scripts", "/ui/menu", "/ui/script",
                                     "/ui/selftest.html", "/ui/hud.html",
                                     "/ui/fetch", "/ui/assets/"]))
check("h5gg_ui injects shim into index/menu/script/selftest and inlines jQuery",
      "KREH5GGUIInjectShim" in h5gg_ui and "h5gg_jquery_stub" in h5gg_ui and
      "h5gg_selftest.html" in h5gg_ui and "h5gg_shim.js" in h5gg_ui)
check("h5gg_ui lists default_scripts + Documents scripts",
      "default_scripts" in h5gg_ui and "KREH5GGUIScriptCatalog" in h5gg_ui and
      "KREH5GGUIPutScript" in h5gg_ui)
check("loopback server routes /h5gg, /ui/*, /selftest and keeps /ready /tick /hide",
      all(tok in http_server for tok in ["/h5gg", "/ui", "/selftest",
                                         "/ready", "/tick", "/hide",
                                         "KREH5GGCall", "KREH5GGUIHandleGET",
                                         'method isEqualToString:@"PUT"']))
check("loopback server logs [h5gg] and [selftest] via fsync logger",
      "[h5gg] http" in http_server and "[selftest] STEP" in http_server and
      "KRECyanideMinimalLogLine" in http_server)
check("H5GG overlay uses loadRequest: (not loadHTMLString) for overlay path",
      'loadRequest:' in bridge and 'gKRWSBWebViewOverlayPath' in bridge and
      'KRECyanideMinimalSpringBoardH5GGOverlay' in bridge and
      'r_msg2(r_class("NSURLRequest")' in bridge)
check("H5GG overlay keeps C2 transparent/touch-through window recipe",
      "AXUIPassiveWindow" in bridge and "KRECyanideRemoteClickThrough" in bridge and
      "setUserInteractionEnabled:" in bridge)
check("overlay window rotation support (rootViewController + scene bounds)",
      'r_class("UIViewController")' in bridge and
      '"setRootViewController:"' in bridge and
      "r_msg2_main_struct_ret" in bridge and
      "KRECyanideRemoteRectMain" in bridge)
check("WKWebView/scrollView frame=window.bounds + flexible autoresizing",
      "CGRect frame = winBounds" in bridge and
      '"setAutoresizingMask:", 18' in bridge and
      '"setFrame:", &winBounds' in bridge and
      "gKRWSBWebViewRootVC" in bridge)
check("rotation diagnostics logged and returned",
      "scene_orient=%ld" in bridge and "vc_mask=%ld" in bridge and
      "win_mask=%ld" in bridge and "landscape_supported=%d" in bridge and
      "sb_c_rotation_rootvc_set" in bridge and
      "sb_c_window_bounds" in bridge and "sb_c_webview_frame" in bridge)
check("rootViewController released on cleanup/failure",
      "cleanup release(rootVC=" in bridge)
check("interactive floating icon + hidden menu window implemented",
      "KRECyanideRunSpringBoardInteractiveMenuOp" in bridge and
      "KRECyanideMinimalSpringBoardInteractiveMenu" in bridge and
      'r_class("AXUIActiveWindow")' in bridge and
      'r_class("UIViewController")' in bridge and
      "KRECyanideCreateActiveWindow" in bridge and
      "KRECyanideCreateButton" in bridge and
      "makeKeyAndVisible" in bridge and
      "_orderFrontWithoutMakingKey" in bridge and
      '"setHidden:"' in bridge and
      '"addTarget:action:forControlEvents:"' in bridge and
      '"setUserInteractionEnabled:", 1' in bridge and
      "KRECyanideLoadRemoteIconImage" in bridge and
      "icon.png" in bridge and
      "icon_50" in bridge and
      '"dataWithBytes:length:"' in bridge and
      "setBackgroundImage:forState:" in bridge and
      "icon_alpha=0.8" in bridge and "icon_cornerRadius=25" in bridge and
      "menu_hidden_initial" in bridge and
      "icon_shown" in bridge and
      "menu cleanup released" in bridge)
check("interactive menu header + MCP page=menu wiring",
      "KRECyanideMinimalSpringBoardInteractiveMenu" in read("app/cyanide_minimal.h") and
      "interactiveMenu" in mcp and
      "KRECyanideMinimalSpringBoardInteractiveMenu(" in mcp and
      "Floating-On-Screen" in mcp and "icon.png" in mcp)
check("auto-hide value injected into all /ui pages and overlay paths",
      "__H5GG_AUTO_HIDE__" in h5gg_ui and
      "KREH5GGUIAutoHideValue" in h5gg_ui and
      'auto=%d' in h5gg_ui and
      'autoHideSeconds' in h5gg_ui)
check("loopback server records /resize beacons as [hudhttp] RESIZE",
      'isEqualToString:@"/resize"' in http_server and
      "[hudhttp] RESIZE" in http_server and
      "resize_count" in http_server and
      "/resize?" in read("app/krw_hud_http_server.h"))
check("shim reports viewport size on resize/orientationchange",
      "/resize" in shim and "orientationchange" in shim and
      "innerWidth" in shim and "devicePixelRatio" in shim and
      "sendResize('init')" in shim)
check("HUD page reports resize and keeps canvas fitted",
      "orientationchange" in hud_js and "notifyResize" in hud_js and
      "devicePixelRatio" in hud_js and "resize" in hud_js)
for html_name, html_text in [("h5gg_selftest.html", selftest_html),
                             ("h5gg_hud.html", hud_html),
                             ("esp_default.html", esp_html)]:
    check(f"{html_name} has viewport meta", 'name="viewport"' in html_text)
check("ESP overlay handles rotation and exposes normalized coordinate helpers",
      "orientationchange" in esp_overlay and "getViewport" in esp_overlay and
      "screenToNormalized" in esp_overlay and
      "normalizedToScreen" in esp_overlay and
      "devicePixelRatio" in esp_overlay)
check("mcp hud_http_status exposes recent_resize lines",
      'out[@"recent_resize"]' in mcp and "[hudhttp] RESIZE" in mcp)
for tool in ["h5gg_bridge_call", "h5gg_script_put", "h5gg_script_list",
             "h5gg_overlay_start", "h5gg_overlay_stop", "h5gg_write_gate"]:
    check(f"mcp_server defines tool {tool}",
          f'KREMCPTool(@"{tool}"' in mcp and f'isEqualToString:@"{tool}"' in mcp)
for tool in ["list_processes", "attach", "list_regions", "read_memory",
             "write_memory", "get_value", "set_value", "scan_number",
             "get_results", "clear_results"]:
    check(f"mcp_server defines memory tool {tool}",
          f'KREMCPTool(@"{tool}"' in mcp and f'isEqualToString:@"{tool}"' in mcp)
check("memory MCP tools share the H5GG engine functions",
      "KREListProcessesMatching" in mcp and
      'KREH5GGCall(@"h5gg.setTargetProc"' in mcp and
      "KREListRegions" in mcp and "KREH5GGRangesList" in mcp and
      "KREReadMemory" in mcp and "KREWriteMemory" in mcp and
      "KREH5GGGetValue" in mcp and "KREH5GGSetValue" in mcp and
      "KREH5GGSearchNumber" in mcp and "KREH5GGNext" in mcp and
      "KREH5GGGetResults" in mcp and "KREH5GGClearResults" in mcp)
check("engine_status includes target and scan state",
      'out[@"target"] = @{' in mcp and 'out[@"scan"] = @{' in mcp)
check("stop_exploit closes H5GG state/write gate",
      "KREH5GGResetEngineState();" in mcp and "KRESetWriteAccess(NO);" in mcp)

# --- Xcode project wiring ---
pbx = read("KRWEngine.xcodeproj/project.pbxproj")
for src in ["engine_mem.m", "engine_process.m", "engine_bridge.m",
            "engine_log.m", "h5gg_engine.m", "h5gg_ui.m"]:
    check(f"project compiles {src}", f"{src} in Sources" in pbx)
for res in ["h5gg_shim.js", "h5gg_hud.html", "h5gg_hud.js",
            "h5gg_selftest.html", "h5gg_selftest.js", "default_scripts",
            "Index-ja.html", "h5gg-js-doc-ja.js", "jquery.min.js", "initial.js",
            "icon.png", "icon_50.png"]:
    check(f"project bundles {res}", f"{res} in Resources" in pbx)
check("project bundles default_scripts as a folder",
      'lastKnownFileType = folder; path = "default_scripts"' in pbx)

# --- CI wiring ---
workflow = read(".github/workflows/build.yml")
check("CI runs h5gg_bridge_test.py", "python3 _tools/h5gg_bridge_test.py" in workflow)
check("CI triggers on h5gg-bridge", "- h5gg-bridge" in workflow)
check("CI publishes hosted-cyanide-h5gg release",
      'tag="hosted-cyanide-h5gg"' in workflow and "h5gg-bridge" in workflow)
check("CI verifies H5GG bundle resources",
      'Index-ja.html' in workflow and 'h5gg_shim.js' in workflow and
      'test -f "$APP/default_scripts/esp_default.html"' in workflow and
      'icon.png' in workflow)

print(f"h5gg_bridge_test: {len(failures)} failure(s)")
sys.exit(1 if failures else 0)
