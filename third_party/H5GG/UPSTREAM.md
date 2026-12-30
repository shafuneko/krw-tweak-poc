# H5GG upstream pin / 同梱物と改造点（h5gg-bridge）

オーナー質問（H5GG の版）への回答と、本リポジトリで同梱・改造している範囲の記録。

## 1. 上流（upstream）

- リポジトリ: <https://github.com/H5GG/H5GG>（`main` ブランチのスナップショット）
- ピンした最新コミット: `b47b56676c89124362bd11aa3aaf95b02c07ca22`（2023-10-22。リポジトリの最終 push は 2024-06-10）
- タグ / GitHub Release: **なし**（`b47b56676c` をタグではなくコミットで固定）
- ライセンス: MIT（`third_party/H5GG/LICENSE`、Copyright (c) 2023 RootHide）
- 上流の native dylib / UIWebView 層（`Tweak.mm`, `FloatMenu.h`, `FloatWindow.h`, `FloatButton.h`, `TopShow.h`, `MemScan.h`, `makeWindow.h`, `makeDYLIB.h`, `h5gg.h` 等）は参考・クレジット目的で同梱しており、**本ビルドにはコンパイルしていない**。

## 2. 同梱ファイルと版

| ファイル | 版 / 出典 | 用途・状態 |
|---|---|---|
| `Index-en.html` | 上流 `b47b5667`（v7.5 系 UI） | 英語 UI 原本。無改造で同梱 |
| `Index.html` | 上流 `b47b5667`（v7.5 系 UI） | 中国語 UI 原本。無改造で同梱 |
| `Index-ja.html` | `Index-en.html`（v7.5 基準）の**日本語訳 + 本機構向け改造** | 既定 UI（`/ui/index.html` の既定言語 ja）。日本語化は krw-engine-v2 main の `third_party/H5GG/Index-ja.html` を取得したもの。本機構向け改造点は §3 |
| `h5gg-js-doc-en.js` | 上流 `b47b5667`（**v7.5 基準**） | 英語 JS API ドキュメント |
| `h5gg-js-doc.js` | 上流 `b47b5667` | 中国語 JS API ドキュメント |
| `h5gg-js-doc-ja.js` | `h5gg-js-doc`（v7.5 基準）の日本語訳 | 日本語 JS API ドキュメント（v2 main から同梱） |
| `jquery.min.js` | jQuery **v2.1.4**（上流同梱物） | `/ui/index.html` で `var h5gg_jquery_stub;` を置換してインライン化（CDN 不使用） |
| `icon.png` | 上流 `H5GG/H5GG` main ルートの `icon.png`（310,684 bytes、SHA256 `fe90256f05fd1d4b01953c85bbd057a7e3e1474bb64aa8c5a7257874b7353e27`、MIT）。`https://raw.githubusercontent.com/H5GG/H5GG/main/icon.png` から取得 | H5GG GlobalView "Floating On Screen" 風のフローティングアイコン（50×50、cornerRadius 25、alpha 0.8）に使用。`/ui/assets/icon.png` でも配信 |
| `icon_50.png` | `icon.png`（620×620 RGBA）を 50×50 に縮小した派生ファイル（4,853 bytes、SHA256 `3b2e9b7c32e4519d7abd5068f86f1ea12c4860dfaa412acd66a335936326a881`） | フローティングアイコンの `UIButton` 用。SpringBoard へは `NSData dataWithBytes:length:` + `remote_write`（約 5 KB）で渡すため、SpringBoard のファイル/ネットワーク権限に依存しない。元の `icon.png` も同梱・`/ui/assets/icon.png` 配信 |
| `initial.js` | 上流 `b47b5667` + 日本語ロケール分岐（v2 main 版） | JS エラーの日本語表示 |
| `LICENSE`, `README.md`, `KRW-ENGINE-NOTE.md` | 上流 / 参考メモ | クレジット・参考情報 |
| `float`/native 層の `.h` / `Tweak.mm` 等 | 上流 `b47b5667` | 参考のみ（未コンパイル） |

## 3. 本機構向けの改造点（H5GG フロントエンド）

H5GG 本来の構成は「ネイティブ dylib（JSExport で `h5gg` オブジェクトを注入、UIWebView で HTML UI を表示）」だが、本機構（KRW Tweak PoC `h5gg-bridge`）ではゲームへの dylib 注入を行わず、SpringBoard 所有の透明 `WKWebView` + アプリ内ループバック HTTP サーバで動かすため、以下に置き換えている。

1. **`h5gg` ネイティブ JSExport → 同期 XHR shim**
   - `app/h5gg_shim.js` を `Index-ja.html` / 保存済みモッドメニュー HTML / `/ui/selftest.html` の `</head>` 直前に注入（`<script id="h5gg-shim">`）。
   - shim は `XMLHttpRequest` を **同期（`open('POST', BASE + '/h5gg', false)`）** で `http://127.0.0.1:<port>/h5gg` に投げ、`{"cmd":"h5gg.xxx","args":[...]}` → JSON 応答を H5GG 互換の戻り値に変換する。
   - `window.h5gg` の API（`require`, `setFloatTolerance`, `searchNumber`, `searchNearby`, `getValue`, `setValue`, `editAll`, `getResults`, `getResultsCount`, `clearResults`, `getRangesList`, `getProcList`, `setTargetProc`, `getLocalScripts`, `pickScriptFile`, `loadPlugin`, `makeTweak`, `overlayLog` 等）を維持。
   - `h5gg.require` は本機構では **バージョン無視の no-op（常に true）**。ネイティブ側エンジン（`/h5gg` の `h5gg.require`）は互換バージョン **7.9** を返す（§4）。
   - `window.alert` / `confirm` / `prompt` はネイティブダイアログで WebContent をブロックしないよう、ページ内トースト + `[h5gg] ui:` ログに置換。

2. **`/h5gg` ブリッジ + `/ui/*` 配信**
   - 既存のループバック HTTP サーバ（`127.0.0.1:18765..18784`、`/ready` `/tick` `/hide`）を拡張し、`POST /h5gg`、`GET /ui/index.html`、`/ui/assets/<file>`、`/ui/scripts`、`/ui/menu?name=...`、`/ui/script?name=...`、`/ui/selftest.html`、`/ui/hud.html`、`/ui/icon.html`、`/ui/fetch?url=...`、`/selftest` を追加（`app/krw_hud_http_server.m` + `app/h5gg_ui.m`）。
   - ネイティブ側エンジンは Cyanide KRW（`krw_kreadbuf`/`krw_kwritebuf`、`proc_find`/`proc_task`/`task_get_vm_map`、`KRWContext` の aperture グローバル、iOS 27 xnu-13432 `vm_map` レイアウト）に接続（`app/engine_mem.m`, `engine_process.m`, `h5gg_engine.m`, `engine_bridge.m`）。
   - 書き込み（`setValue`/`editAll`/`write_memory`）は既定 OFF のゲート付き（`h5gg_write_gate` で明示的に開くまで拒否）。

3. **スクリプト / モッドメニュー一覧（同梱デフォルト + 第三者スクリプト）**
   - `Index-ja.html` の「スクリプト」ポップアップに **「デフォルト（同梱）」** セクション（`#defaultjslist`）と **「ローカル（Documents/scripts）」** セクション（`#localjslist`）を追加。`[同梱]` / `[ローカル]` バッジ付きでワンタップ読み込み。
   - 一覧は `GET /ui/scripts`（JSON）から取得（`h5gg.getLocalScripts()` も同 JSON を読む）。**アプリ bundle の `default_scripts/`**（サンプル ESP: `esp_default.html`, `esp_default_core.js`, `esp_default_overlay.js`）と **Documents/scripts**（+ Documents/www, Documents）の `.js` / `.html` を列挙。
   - 外部追加: MCP `h5gg_script_put` / HTTP PUT 相当（`h5gg_script_put` が `Documents/scripts/<name>` に原子書き込み）/ Files アプリで置いたファイルが自動反映。MCP `h5gg_script_list` は `/ui/scripts` と同じ内容を返す。
   - ネットワークタブ: 外部 URL からの JS / HTML 読み込みを `/ui/fetch?url=...` 経由に変更（アプリ側で取得し、HTML には shim を注入。JS はループバック origin で実行）。HTML の相対アセットは URL により解決できない場合がある（可能な範囲対応）。

4. **window / UI 関数の扱い**
   - `setWindowVisible` = ページ内メニュー（body）の表示/非表示。
   - `setWindowRect` = Index ページでは `body` をフロート窓として `position:fixed` で位置・サイズ変更。`setLayoutAction` コールバックへ `(innerWidth, innerHeight)` を渡し、resize/orientationchange で再実行。
   - `setWindowDrag` / `setWindowTouch` / `setButtonImage` / `setButtonAction` / `closeMenu` 等はページ内で動く範囲の簡易実装 / no-op（`[h5gg] ui:` ログに残す）。H5GG のネイティブフロートボタン・ウィンドウドラッグ・タッチ制御は本段階（透明オーバーレイ表示専用）では未実装。次段で `AXUIActiveWindow` 小窓 + target/action により実装予定。
   - `h5gg.hud.*` はスタブ（未実装ログ）。

5. **H5GG GlobalView "Floating On Screen" 風 UX（page=menu）**
   - `page="menu"` は1回の Duo セッションで (a) passive 全画面透明 HUD/ESP 窓（`/ui/hud.html?bare=1`）、(b) 50×50 の interactive `AXUIActiveWindow` アイコン（上流 `icon.png`、cornerRadius 25、alpha 0.8、右寄り）、(c) 初期 hidden の interactive `AXUIActiveWindow` メニュー（最大 370×600、`userInteractionEnabled=YES` の `WKWebView` で `/ui/index.html?mode=menu&target=<name>` または `/ui/menu?name=...` を `loadRequest:`）を作成。アイコンの `UIButton` は target=メニュー窓 / action=`makeKeyAndVisible`（`_orderFrontWithoutMakingKey` 等を `respondsToSelector` で probe して選択）、メニュー右上のネイティブ X `UIButton` は target=メニュー窓 / action=`setHidden:`。Duo 停止後も target/action だけで開閉できる（RemoteCall 不要）。
   - `Index-ja.html` はプロセス選択ポップアップ（`#popup_proclist`）を出さず、ページ読み込み時に `?target=` / `?proc=`（既定 `Game`）へ自動 attach してタイトルに小さく対象名を表示（`getProcList` は mod menu 用に維持、1.5 秒ポーリングは停止）。
   - `h5gg_shim.js`（および hud.js）に共通 auto-hide / tick を実装。全 `loadRequest:` ページは `auto`（`auto_hide_sec`）秒後に DOM を空にして透明化し `/hide` ビーコン、5 秒ごとに `/tick` を送る（`/resize` で innerWidth/innerHeight も報告）。
   - ログ: `[h5gg] menu step1 windows ...` / `[h5gg] menu step2 probe ...` に窓ポインタ、`menu_hidden_initial`、`icon_shown`、`icon_image_loaded`、probe 結果、選択セレクタを記録。

## 4. エンジン互換バージョン

- H5GG JS API の互換バージョン番号は **`7.9`** を報告する（`window.h5gg_internel_version = 7.9`、`/h5gg` の `h5gg.require` は `kKREH5GGVersionNumber = 7.9` と比較、`krw.status` の `h5ggVersion` も 7.9）。
- 上流ドキュメントは v7.5 基準だが、krw-engine-v2 と同じ方針で、`h5gg.require(7.9)` を使う既存スクリプトとの互換のため 7.9 とする。実際に実装している API は v7.5 ドキュメントの範囲 + `next` / `searchExact` / `getVmRegions`（本機構拡張）等。
