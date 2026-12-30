# SpringBoard dylib injection PoC — 実装・調査レポート

> **現行構成（2026-12-30 の Test C2 no-hold + heavy/light HTML + HUD cleanup + held heartbeat 追加後）は §22 を参照。§21 は iOS 26/27 API scan + Test A 表示修正 + Test C WKWebView HTML + entitlement borrow、§20 はクラス dlopen + direct-server fallback + Stop/Cleanup、§19 は診断ビルド、§18 は Hosted Window Test 初版（c979bac）。**
> §17 は M1.5c（2c〜2f 一括）と M2 Inject Tweak、§16 は live pump 対応、§15 は M1.5 one-shot 化（pump 未設定）の記録、§14 は M1 init-only（37de8ae）の記録、§1〜§13 は以前の krw-engine ベース構成
> （`cyanide_compat.m` 経由）の記録であり、§13 の混成構成は実機 panic を受けて廃止・
> `cyanide_compat.m` は削除済み。

対象: iPhone 17 (iPhone18,3) / iOS 27.2.1 (24B156) / 非 JB / Terminus kernel R/W + Duo RemoteCall
制約: **注入対象は SpringBoard のみ。ゲームプロセスには一切注入しない**（コード上も SpringBoard 固定）。

---

## 1. 目的と結論サマリ

目的は「Terminus の kernel R/W と Duo RemoteCall を使って、SpringBoard に自作 dylib (`Krwtweak.dylib`) を
`dlopen` し、そのコンストラクタを SpringBoard 内で実行できるか」を実機で検証すること。
本リポジトリはそのための PoC アプリ（unsigned IPA）・dylib 3 バリアント・CI ビルド・ログ収集を実装した。

実機なし環境（Windows）のため、**コンパイルは GitHub Actions、動作はオーナー実機でのみ検証可能**。
以下は「実装済み」「参考実装から判明した知見」「実機で確認すべき点」を分けて記載する。

---

## 2. ベースと構成

`shafuneko/krw-engine` main をそのままベースにコピーし、ビルド設定（Xcode 26.6 / iOS 26.5 SDK、
`HOST_VM_INFO64` workaround、Terminus exploit フロー、runtime-resolved Duo layout）と
overlay/HUD は維持した。主な追加・変更点:

| ファイル | 内容 |
| --- | --- |
| `app/remotecall/duo_milestone.{h,m}` | **Duo general session** を追加。Hvrizxn `TweakCore` の general session を krw-engine の runtime-resolved layout 向けに移植 |
| `app/inject_engine.{h,m}` | 注入フロー本体。dylib 配置 →（必要なら sandbox escape）→ P_PLATFORM → worker I/O + general session → `malloc`/`write`/`dlopen`/`dlerror` 回収 → レポート |
| `app/krw_sandbox.{h,m}` | Vesper の zero-length sandbox extension 方式を krw-engine 向けに移植（任意） |
| `tweak/Krwtweak.m` | 検証 dylib。コンストラクタでログ、56×56 `UIWindow`、1 秒 `NSTimer` |
| `tweak/entitlements.plist` | `entitled` バリアント用 entitlements |
| `_tools/build_tweak.sh` | `unsigned` / `adhoc` / `entitled` の 3 バリアントをビルドして app bundle へ同梱 |
| `_tools/gen_xcodeproj.py` | 新規ソース追加、Bundle ID (`com.shafuneko.krwtweakpoc`)、version 1.0 |
| `app/EngineModel.swift` / `app/ContentView.swift` | メイン画面に Variant 選択・Sandbox escape / P_PLATFORM トグル・**Inject Tweak** ボタン・結果表示 |
| `app/mcp_server.m` | MCP ツール `inject_tweak` / `inject_status` を追加 |
| `.github/workflows/build.yml` | dylib 3 バリアントのビルド・同梱、`KRWTweakPOC.ipa`、SHA256、artifact、`main-latest` Release |

その他の krw-engine 機能（H5GG UI / overlay / HUD / MCP）はそのまま残っている。

---

## 3. Duo general RemoteCall session の実装

### 3.1 参考実装との関係

- krw-engine main の `duo_milestone.m` は Terminus demo 由来の **1 オペレーション = 1 RemoteCall セッション**
  実装（overlay/HUD 用）で、`krw_duo_general_session_start` 等の汎用セッションは持っていなかった。
- Hvrizxn の `duo_milestone.m` は general session を持つが、オフセットが静的テーブル
  （`offsets_24a94425.h`: iPhone19,4/24A94425, iPhone12,3/24B156 等）で、**iPhone18,3/24B156 は対象外**。
  また Terminus 本体の API も krw-engine と異なる。
- したがって Hvrizxn の general session ロジック（状態機械・`RCDuoGeneralSessionLoop`・
  shared-cache load gadget 読み・setjmp spill 書き・512 KiB 代替スタック）を、krw-engine の
  `RCDuoRemoteDispatch` / `RCDuoPACSigner` / runtime-resolved `RCDemoLayout` 上に移植した。
  ターゲットは従来どおり `RCResolveProcByName("SpringBoard")` 固定（ゲームは対象外）。

### 3.2 仕組み

`RCRunDuoRemoteCall(RCDuoRemoteOperationGeneral, ...)` の流れ:

1. 既存の overlay/HUD と同じ手順で SpringBoard の先頭スレッドを `EXC_GUARD` で捕まえ、
   `0x401` リターン番兵で park する（worker I/O 認証済みソケットキャリア必須、`krw_duo_pac_self_test` 必須）。
2. `RCDuoGeneralSessionLoop` に入り、SpringBoard 内で:
   - `malloc(0x100)` のスクラッチと `malloc(0x80000)` の代替スタックを確保。
     general session の全呼び出しは `state.sp = callStackTop` で新しいスタックを使う
     （`dlopen` コンストラクタ内の UIKit 呼び出しが SpringBoard 元のスタックと衝突しないように）。
   - worker read session を開き（対応していれば）、セッションを READY にする。
3. アプリ側スレッドからコマンドを投入し、セッションスレッドが 1 件ずつ実行:
   - **CallName**: アプリ内で `dlsym(RTLD_DEFAULT, name)` → shared-cache slide 差分で SpringBoard 側
     アドレスに変換 → `RCDuoRemoteDispatch` で呼び出し（x0–x7 に 8 引数、戻り値 x0）。
     使用: `malloc`, `dlopen`, `dlerror`, `free`, `memcpy`, `setjmp`（いずれも dyld shared cache 内）。
   - **Read**: shared cache 内の `ldr x0, [xN]; ret` ガジェットを SpringBoard で実行し 8 バイトずつ読む。
   - **ReadCString**: 上記を 8 バイト単位で NUL まで繰り返し、`dlerror()` の戻り文字列を回収。
   - **Write**: ターゲット内 `setjmp` の callee-saved 退避領域 (x19–x28 = 80 bytes) にデータを
     スピルし、SpringBoard の `memcpy` で目的アドレスへコピー。
4. `krw_duo_general_session_stop()` で stop を立てると、ループ終了 → 既存 cleanup が
   SpringBoard の状態復元・例外ハンドラの null-port ローテーション・quarantine 判定を行う。

公開 API（`duo_milestone.h`）:
`krw_duo_general_session_start/stop/active/pid/generation`、
`krw_duo_general_call_name`、`krw_duo_general_read`、`krw_duo_general_read_cstring`、`krw_duo_general_write`。

### 3.3 注入フロー（`KREInjectTweak`）

1. 前提確認: KRW ready、42-bit Duo layout 解決済み、socket carrier、quarantine なし、`krw_duo_remotecall_milestone_is_supported`。
2. `RCDemoPIDForName("SpringBoard")` で SpringBoard pid 取得（唯一のターゲット）。
3. バンドルの `Krwtweak-<variant>.dylib` を候補ディレクトリへコピー（sha256/size をログ）:
   - `Documents/krwtweak/`（アプリコンテナ。最初に試す）
   - `/private/var/tmp/krwtweak-poc/`
   - `/private/var/mobile/Library/Caches/krwtweak-poc/`
   - `/private/var/mobile/Media/krwtweak-poc/`
4. アプリの sandbox で書き込みが拒否された場合、Sandbox escape トグル ON なら
   Vesper 方式（§5）で `/private/var` 系のトークンを得てから再試行。
5. 任意で P_PLATFORM 付与（§4.3）。**worker I/O を attach する前に実行**する。
6. `KREDuoWorkerLock` を保持し、worker I/O サーバ起動 → connect → attach →
   別スレッドで `krw_duo_general_session_start`（240 秒タイムアウト付き）。
7. 配置できた各パスについて順に:
   - `dlerror()` で古いエラーをクリア
   - `malloc(len(path)+1)` → 返り値を検証
   - `krw_duo_general_write(remoteString, path, len)` → `krw_duo_general_read` で readback 検証
   - `dlopen(remoteString, RTLD_NOW=2)`（引数は x0=path, x1=2）
   - 成功（handle != 0）ならその場で終了
   - 失敗なら `dlerror()` を呼び、戻りポインタから `read_cstring` で**全文**を回収し、
     分類（`code_signature_rejected` / `team_id_rejected` / `file_missing_or_unreadable` /
     `sandbox_or_permission_denied` / `dyld_load_failure` / `amfi_rejected` / `other`）を付ける
   - `free(remoteString)`
8. general session を stop → detach → quiesce/close。結果を UI カード・`KRELog`・
   `Documents/krw-tweak-inject.log` に出力。

ログ例（想定）:
```
[inject] === Inject Tweak begin: variant=adhoc sandbox_escape=1 grant_platform=0 ===
[inject] target SpringBoard pid=123 (games are never targeted)
[inject] payload .../Krwtweak/Krwtweak-adhoc.dylib (size=... sha256=...) variant=adhoc
[inject] placed [app Documents] -> /var/mobile/Containers/Data/Application/.../Documents/krwtweak/Krwtweak-adhoc.dylib ...
[inject] placement in /private/var/tmp failed (...); attempting Vesper zero-length sandbox extension escape
[inject] [sbx] ...
[inject] [duo] RC DUO GENERAL_READY pid=123 ...
[inject] dlopen attempt path=/private/var/tmp/krwtweak-poc/Krwtweak-adhoc.dylib
[inject] malloc(58) -> 0x0000000104a1b2c0
[inject] path write readback=OK
[inject] [duo] RC DUO CALL call=general-session:call:dlopen ...
[inject] dlopen(path, RTLD_NOW) dispatch=OK return=0x0000000104a2d3e0 error=none
[inject] dlopen SUCCESS handle=... path=...
```

---

## 4. 署名バリアントとコード署名 (AMFI) の考察

### 4.1 用意した dylib バリアント

| ファイル | 署名 | 内容 |
| --- | --- | --- |
| `Krwtweak-unsigned.dylib` | なし | `codesign --remove-signature` で `LC_CODE_SIGNATURE` を除去 |
| `Krwtweak-adhoc.dylib` | ad-hoc | `ldid -S`（entitlements なし） |
| `Krwtweak-codesign-adhoc.dylib` | ad-hoc (CS_ADHOC) | `codesign --force --sign -`。CodeDirectory flags に `CS_ADHOC` (0x2) が立つ |
| `Krwtweak-entitled.dylib` | ad-hoc + entitlements | `ldid -S tweak/entitlements.plist`：`platform-application`, `com.apple.private.security.no-sandbox`, `get-task-allow`, `run-unsigned-code`, `com.apple.private.skip-library-validation` |

CI は各バリアントの `lipo -info`、`LC_CODE_SIGNATURE` の有無、`codesign -dvvv`、`ldid -e` を
ログ出力し、4 ファイルを app bundle の `Krwtweak/` に同梱する。

### 4.2 参考実装・上流からの知見（なぜ dlopen が拒否され得るか）

- **trust cache は SPTM/TXM 管理で kernel から書けない**（TrollStore-Terminus README）。
  Terminus は kernel R/W のみで SPTM/PPL/TXM バイパスは提供しないため、TrollStore 式の
  パーマサイン（CDHash の trust cache 注入）は **iPhone 18,3 では不可能**。
- SpringBoard は Apple プラットフォーム署名のバイナリ。`dlopen` 時、dyld は Mach-O をマップした後
  AMFI のコード署名検証（主実行ファイルとの Team ID 一致 / trust cache / CS_DEBUGGED 等の
  dyld policy）を通す。ad-hoc / 無署名 / 独自 entitlements の dylib は通常ここで
  `code signature invalid` や `mapped file has no Team ID and is not a platform binary` 等で
  拒否されると考えられる。
- Hvrizxn の `TCInjector.m` は同じ `malloc → write → dlopen` を行い、`TweakCoreHook.dylib` 等を
  `clang` で無署名ビルドして同梱している（ldid 等の署名手順は project.yml に無い）。
  実機で AMFI を通過しているかは未確認だが、通過するケースがあるなら
  「リンカ署名 (ad-hoc)」「プラットフォームプロセスからの `dlopen` の dyld policy」等が
  関係している可能性がある。本 PoC は 3 バリアントを切り替えて**どれが通るか/エラー全文**を
  実機で切り分けられるようにした。
- entitlements 付き ad-hoc 署名は「署名の検証自体」を通るかが別問題。entitlements は
  AMFI が署名を信頼した後に評価されるため、trust cache に無い ad-hoc 署名では
  entitlements だけでは通らない可能性が高い（切り分け用に用意）。

### 4.3 代替手段の実装状況

| 手段 | 状態 | 説明 |
| --- | --- | --- |
| **P_PLATFORM 付与** | 実装済み（実験トグル、既定 OFF） | `proc->p_flag |= 0x80000000`。オフセット `0x454` は TrollStore-Terminus `Profiles/24B156.json` の `off_proc_p_flag` (1108) を使用。8 バイト RMW で書き、書込み前に `p_flag` 高位の sanity check、書込み後に readback 検証。**あくまでアプリ自身の proc** に対する実験で、SpringBoard が dylib を読めるようになるかは別（p_flag はコード署名検証を直接緩めない）。 |
| sandbox escape | 実装済み（既定 ON、必要時のみ実行） | §5。アプリ → `/private/var/tmp` 等への書き込みを可能にする。SpringBoard 自身の sandbox とは独立。 |
| CS_DEBUGGED | 未実装（調査メモ） | プロセスの csflags / `get-task-allow` 相当を付与する案。`p_csflags` の正確なオフセットと、platform バイナリの dyld policy が CS_DEBUGGED で緩むかが未確認。AMFI の `amfi_check_dyld_policy` はプロセス entitlements (get-task-allow 等) を見るため、単純なフラグ書換えでは不十分な可能性が高い。 |
| AMFI バイパス | 未実装（調査メモ） | AMFI kext の `amfi_get_out_of_my_way` 等のグローバルや検証関数のパッチ。krw-engine の kernelcache パーサ (`kernel_layout.c`) は fileset 内の kext を走査できるので、AMFI `__TEXT_EXEC` の文字列/クロスリファレンスから対象グローバルを解決して KASLR 済みアドレスへ書く、というのが次の一手。誤パッチは panic リスクがあるため PoC には入れていない。 |
| trust cache 注入 | 不可 | SPTM/TXM が管理し kernel 書込み不可（TrollStore-Terminus の知見）。 |

### 4.4 dlopen が落ちた場合の原因別・次の一手

- `code_signature_rejected` / `team_id_rejected` / `unsigned_or_adhoc_rejected`:
  AMFI のコード署名検証で拒否。trust cache 注入は不可なので、
  (a) AMFI バイパス（§4.3 の AMFI グローバルパッチ）を kernelcache から実装、
  (b) 既に Apple 署名済みのバイナリ/フレームワークの挙動を RemoteCall で組み合わせる
      既存方式（krw-engine v0.6 の RemoteCall ネイティブ UI が既に動作：HUD + アイコン + HTML メニュー）へ回帰、
  (c) 研究目的で `P_PLATFORM` / CS_DEBUGGED / entitlements の組合せを追加検証。
- `file_missing_or_unreadable`: パスへの SpringBoard からの読み取り権限なし。
  `Documents` は SpringBoard の sandbox で読めない可能性が高いので、`/private/var/tmp` 側の結果を確認。
  sandbox escape が失敗している場合は `/inject` ログの `[sbx] FAIL ...` を確認。
- `sandbox_or_permission_denied`: 置き場所の POSIX 権限/サンドボックス。`/private/var/tmp` は 1777 で
  world-readable のため、トークンが有効なら通常ここで成功する。トークンが効いていない場合は
  `[sbx]` ログの `ucred`/`cr_label`/`extension` 読み出し値を確認（§5 のオフセット検証）。
- `dyld_load_failure` / `other`: dlerror 全文を確認（arch 不一致、依存 framework 欠落、破損など）。
- dlopen が成功しても窓が見えない場合: `krw-tweak.log` の `UIWindow created` / `NSTimer scheduled` /
  `tick #` を確認。SpringBoard 復帰後にタイマーが進むか、`connectedScenes` が取れているかを切り分ける。
  general session 中は SpringBoard のメインスレッドを park しているため、ウィンドウ表示と
  タイマーはセッション stop → SpringBoard 復帰後に反映される点に注意。
- general session は実行中 SpringBoard のメインスレッドを park する。候補パスが多いと park 時間が
  延びるため、watchdog による respring が起きる可能性がある。また `dlopen` した dylib の
  コンストラクタがクラッシュして SpringBoard が respring した場合、Duo セッションは復旧できない
  ことがある（アプリの再起動または端末再起動で復帰）。まず `adhoc` 1 バリアントで試すのが安全。

---

## 5. Sandbox escape（Vesper zero-length extension 方式）

`app/krw_sandbox.m` に実装。参照: Vesper `Vendor/Terminus/krw/sandbox_token.m`。

1. 自プロセスの tmp ディレクトリ（`realpath(NSTemporaryDirectory())`）用の通常 read-write sandbox extension を
   `sandbox_extension_issue_file` → `sandbox_extension_consume` で消費（handle 取得）。
2. kernel R/W で自プロセスの構造を辿る:
   - `proc` は `RCDemoResolveProcByPID(getpid())`（krw-engine の runtime-resolved PID hash）
   - `proc + 0x18` → `proc_ro`（`RCDemoCurrentLayout()->proc_ro` を使用）
   - `proc_ro + 0x30` → `ucred`
   - `ucred + 0x78` → `cr_label`（`struct label *`）
   - `label + 0x10` → `sandbox`（`l_perpolicy[1]`、sandbox MAC policy）
   - `sandbox + 0x10` → extension set
   - 9 個の class bucket（set + 8*i）→ class node（+0x08 が extension リスト）→ extension
     （+0x36 type, +0x40 path, +0x48 length）を走査し、path が自 tmp と一致する extension を特定
3. その extension の **length フィールド (extension + 0x48) のみを 8 バイト 0 で上書き**
   （`krw_kwritebuf` で零書き込み、readback 検証）。zero-length extension は全パスの prefix として
   一致するため、sandbox が全パスに開く。cred / label / リスト / ポインタは一切書き換えない（A19 MTE 安全）。
4.  widened 中に `sandbox_extension_issue_file` で対象パス群
   （`/private/var/tmp`, `/private/var/mobile/Library/Caches`, `/private/var/mobile/Media`）の
   トークンを発行（`com.apple.app-sandbox.read-write`、失敗時は
   `com.apple.security.exception.files.absolute-path.read-write`）。
5. widened な own handle を `sandbox_extension_release` で解放（パッチ済みレコードを残さない）。
6. 発行トークンを `sandbox_extension_consume` で自プロセスに取り込み、
   `Documents/krwtweak/sandbox_tokens.plist` に boot time 付きで保存（同一 boot の再起動後は
   トークンを再 consume するだけで済む）。

オフセット根拠: TrollStore-Terminus `Profiles/24B156.json` の `lara_offsets`
（`off_proc_ro_p_ucred=48`, `off_ucred_cr_label=120`, `off_label_l_perpolicy_sandbox=16`）と
Vesper の sandbox kext レイアウト（extension +0x36/+0x40/+0x48）。
krw-engine 側の `proc_ro` は runtime layout の値（実機で 0x18）を使用。

**未検証**: 上記オフセットが実機 iPhone18,3/24B156 で一致するかはログで確認が必要。
`[sbx] proc=... proc_ro=... ucred=... label=... sandbox=... set=...` が妥当な kernel ポインタを
示すか、`extension 0x... bucket ...` がヒットするかで判断できる。

---

## 6. `Krwtweak.dylib` の内容

`tweak/Krwtweak.m`（ARC、arm64e、iOS 16.0 min、`-framework Foundation -framework UIKit`）:

- `__attribute__((constructor))`:
  - `dladdr` で自分のイメージパス、pid、プロセス名、uid、main thread かどうかを取得。
  - 書けるまで候補を順に試してログ追記:
    `/private/var/tmp/krw-tweak.log` → `/var/mobile/krw-tweak.log` →
    `/var/mobile/Media/krw-tweak.log` → SpringBoard の `NSTemporaryDirectory()/krw-tweak.log`。
    併せて `NSLog`。
  - **UIWindow**: `UIApplication.sharedApplication.connectedScenes` から
    `UIWindowScene`（ForegroundActive 優先）を取得（未取得なら 0.5 秒ごとに最大 30 回リトライ）。
    `initWithWindowScene:` で 56×56、`frame = {screenW - 56 - 8, 130, 56, 56}`、
    `windowLevel = 1000002`、背景は半透明緑 (0, 0.85, 0.25, alpha 0.62)、
    `userInteractionEnabled = NO`、`accessibilityIdentifier = @"KrwtweakWindow"`。
    中央ラベル `KRW-TWEAK\n#N`（8pt bold、2 行、自動縮小）。
  - **1 秒タイマー**: `NSTimer` を `NSRunLoop mainRunLoop` の `NSRunLoopCommonModes` に追加。
    tick ごとにラベルを `#N` に更新し、1–5 回目と 10 回ごとにログへ `tick #N ... hidden=... scene=...` を記録。
  - エクスポート: `krwtweak_probe()` (0x4B525754 "KRWT") と `krwtweak_identifier()`。
- ウィンドウは static 変数で保持。`makeKeyAndVisible` は呼ばず（SpringBoard の key window を奪わない）、
  `hidden = NO` のみ。

---

## 7. 実機テスト手順（オーナー）

1. GitHub Actions の artifact `KRWTweakPOC-ipa` または Release `main-latest` から
   `KRWTweakPOC.ipa` を取得し、普段の方法（TrollStore 等）で署名・インストールする。
   Bundle ID は `com.shafuneko.krwtweakpoc`、表示名 `KRW Tweak PoC`。
   **LiveContainer は使わないこと。** LiveContainer のゲスト実行（LiveProcess）は arm64 (non-PAC)
   プロセスのため `PACIA` が NOP になり、Duo RemoteCall（Inject Tweak / HUD / overlay）は必ず
   `PACIA produced no signature` で失敗する（§10 参照）。IPA を直接インストールして起動する。
2. アプリを起動 → **Run Exploit** → READY まで待つ（初回は kernelcache ダウンロードでネット必要）。
3. メイン画面の「SpringBoard Tweak Injection (PoC)」で:
   - Variant: まず `adhoc` → `codesign-adhoc` → `entitled` → 最後に `unsigned`
   - `Sandbox escape (zero-length extension) if write denied`: ON 推奨
   - `Grant P_PLATFORM to this app (experimental)`: まず OFF で。AMFI 切り分けのため ON でも試す
   - **Inject Tweak** をタップ
4. 結果カード / Log / `Documents/krw-tweak-inject.log`（iTunes ファイル共有 or 共有シート）を確認:
   - どのパスに配置できたか、各 `dlopen` の戻り値、`dlerror` 全文、分類
   - sandbox escape の成否（`[sbx]` 行）
   - P_PLATFORM の before/after
5. Home 画面（または他アプリの上）で、右端 x = 画面幅−64、y = 130 の 56×56 半透明緑窓に
   `KRW-TWEAK` と `#N`（1 秒ごとに増加）が出るか確認。
6. dylib 側ログ `/private/var/tmp/krw-tweak.log`（Filza 等）または `NSLog` を確認:
   `=== Krwtweak constructor running ... ===`、`UIWindow created=...`、`NSTimer scheduled`、`tick #...`。
7. 失敗時は `Documents/krw-tweak-inject.log` と `Documents/krw-engine.log` を共有。

MCP から実行する場合: `inject_tweak` ツール（`variant`, `sandbox_escape`, `grant_platform`）→
結果 JSON（`attempts[].dlerror` 全文含む）が返る。`inject_status` で前回結果。

---

## 8. 未検証事項（実機なしでは確認不能）

- 本リポジトリのコードが GitHub Actions (macos-latest / Xcode 26.x / iOS 26.5 SDK) で警告含めコンパイルできるか
  （特に新規追加した `duo_milestone.m` の general session 部分、`krw_sandbox.m`、`Krwtweak.m`、Swift ブリッジ）。
- general session が iPhone 18,3 / 24B156 の runtime-resolved layout で実際に動作するか
  （`RC DUO GENERAL_READY` まで到達するか、`malloc`/`dlopen`/`dlerror` が返るか）。
- SpringBoard の sandbox がアプリ `Documents` の dylib を読めるか。
- sandbox escape のオフセット (`ucred+0x78`, `label+0x10`, `sandbox+0x10`, extension `+0x48`) と
  zero-length 化が実機 24B156 で成立するか。
- `dlopen` が 3 バリアントのどれで通るか、通らない場合の dlerror 全文（AMFI の正確なメッセージ）。
- P_PLATFORM オフセット `0x454` の妥当性と、付与による挙動変化（sanity check で拒否された場合はログに出る）。
- `dlopen` 成功時、コンストラクタ内の UIWindow 生成・Scene 取得・NSTimer が
  「メインスレッド park 中」に問題なく完了し、セッション終了後に窓が表示されカウンタが進むか。
- dylib が `/private/var/tmp/krw-tweak.log` に書けるか（SpringBoard の sandbox）。
- 連続注入・再起動後の再実行時の安定性（`TerminusDuoCleanupRequiresReboot` / quarantine の挙動）。

---

## 9. セキュリティ / 制約の遵守

- 注入対象は `RCResolveProcByName("SpringBoard")` 固定。ゲームプロセスへの注入・RemoteCall・
  スレッド操作・コードロードは一切行わない。`KREInjectTweak` も pid を SpringBoard から取得するのみ。
- kernel 書き込みは (a) sandbox escape の extension length の零書き込み、(b) 明示トグル時のみの
  P_PLATFORM（自プロセス p_flag）、(c) Duo RemoteCall 既存の TRO/例外処理のみ。
  cred / label / リスト / クラス / パスへの書込みは行わない。
- 参考リポジトリのライセンス: krw-engine (GPL-3.0、上流 Terminus credits 保持)、
  Hvrizxn / Vesper / TrollStore-Terminus のコードは仕組みを参考にした再実装（一部は krw-engine
  互換へ移植）。H5GG は未変更。

---

## 10. 実機ログ（iPhone18,3 / 27.2.1）と LiveContainer 対応

### 10.1 オーナー実機の結果（第 1 回）

- ペイロード配置と Vesper 方式 sandbox escape は成功:
  `/private/var/tmp`、`/var/mobile/Library/Caches`、`/var/mobile/Media` に readable=1 で書き込み成功。
- しかし全バリアント（adhoc / codesign-adhoc / entitled / unsigned）で Duo 開始前に失敗:
  `general session start failed: PACIA produced no signature in this process: 0x0000000000000401`
  → `success=0`。
- ログ内のペイロードパスが
  `/var/mobile/Containers/Data/Application/88CD.../Documents/Applications/com.shafuneko.krwtweakpoc.app/...`
  であり、プロセス一覧に `LiveContainer(522)` / `LiveProcess(746)` が存在 → **LiveContainer 経由で実行**。
- IPA の main binary は thin arm64e（`cputype=0x0100000c`, `cpusubtype=0x80000002` = arm64e ABI v2）。
  `RCLocalPACIA(0x401, 0x7481000000000000)` の結果が `0x401` のまま（署名ビットが付かない）＝
  **実行プロセスが arm64 (non-PAC) モードで動いている**。

### 10.2 原因（LiveContainer ソース確認）

LiveContainer の `LiveProcess` は app extension（`.appex`）で、ゲスト IPA はその**プロセス内に
`dlopen` でロード**される:

- `LiveProcess/main.m`: `LiveProcessMain` → `LiveContainerMain`。
- `LiveContainer/LCBootstrap.m` の `LCRunGuestExtension`:
  `NSBundle.mainBundle` / `_NSGetExecutablePath` / `CFGetProcessPath` をゲストの実行ファイルに
  上書きし、`handle = dlopen_nolock(bundle.executablePath, RTLD_LAZY | RTLD_GLOBAL | RTLD_FIRST)` で
  ゲストの main executable（本 IPA の arm64e バイナリ）を dylib としてロード、`appMain(argc, argv, envp)`
  を呼ぶ。`LP_HOME_PATH` / `LC_HOME_PATH` 環境変数も設定される。
- **arm64e / PAC モードはプロセス単位で、exec 時にカーネルがメインバイナリ（この場合は
  `LiveProcess.appex/LiveProcess`）の cputype/cpusubtype から決める。** ゲストの arm64e イメージを
  後から `dlopen` してもプロセスの CPU モードは変わらず、arm64 モードでは `PACIA` は NOP と
  して実行される（`RCLocalPACIA` が入力をそのまま返す）。これが `0x0000000000000401` の正体。

### 10.3 LiveContainer で arm64e/PAC を有効にできるか

**ゲスト側（本アプリ）からは不可。LiveContainer 側の設定でも切り替え不可**（調査結論）:

- プロセスの CPU/PAC モードは `posix_spawn`/exec 時にメインバイナリのヘッダと署名から
  カーネルが決めるもので、実行中に変更する API はない。
- 必要なら `LiveProcess.appex` 自体を arm64e でビルド・署名して直接起動させるしかない。
  LiveContainer の Xcode プロジェクトは `ONLY_ACTIVE_ARCH = YES` で、通常のビルドは arm64。
  これを arm64e 化するのは LiveContainer 本体の再ビルド＋署名・entitlements の問題であり、
  本 PoC の範囲外。
- したがって本 PoC の検証は **LiveContainer を挟まず IPA を直接インストールして起動**する必要がある。

### 10.4 追加した診断・早期失敗（本コミット）

- `app/krw_runtime_diag.{h,m}` を新設し、`KRERuntimeDiagnostics()` でカーネルに触れずに収集:
  - process: pid / ppid / 親プロセス名・パス / `proc_pidpath`（カーネル側実行パス）/
    `_NSGetExecutablePath` / `NSBundle.mainBundle.bundlePath` / `bundleIdentifier` / argv0
  - arch: `hw.cputype` / `hw.cpusubtype` / `sysctl.proc_cputype` / `sysctl.proc_cpusubtype`、
    dyld image 0（実プロセスのメインバイナリ）の cputype/subtype/名前、
    自イメージ（`dladdr`）の cputype/subtype/名前、arm64e 判定、arch mismatch
  - livecontainer: 検出フラグと理由（bundle path、カーネル実行パス、dyld main image、親プロセス、
    `LP_HOME_PATH`/`LC_HOME_PATH` 等の環境変数、`_NSGetExecutablePath` 上書き、ロード済みイメージ、
    arch mismatch）
  - environment: `LC_*` / `LP_*` / `*LIVECONTAINER*` / `DYLD_*` / `TROLLSTORE*` 等の選択変数
  - pac: `krw_duo_pac_diagnostics()`
- `app/remotecall/duo_milestone.{h,m}` に `krw_duo_pac_diagnostics()` を追加:
  Duo layout 未解決でも PACIA を実行し、`input=0x401` / `signed=0x...` / `low_bits_match` /
  `pac_present` / 追加テスト `high_input=0x100000000` / `high_signed` / `high_pac_present` /
  `layout_supported` / `pass` / `error` を返す。
- `KREInjectTweak`（`app/inject_engine.m`）:
  - 実行直後に runtime diagnostics 全行をログ・`Documents/krw-tweak-inject.log` へ出力。
  - 前提確認後、Duo worker/session を開く**前**に PAC 判定。失敗時は `pac_failure=YES` と
    明確な `message`（LiveContainer 検出時は「LiveContainer ではなく IPA を直接インストール
    （TrollStore / Feather / Sideloadly / AltStore 等）して起動し直してください」）を返して即終了。
    戻り値 dict に `runtime` / `runtime_lines` を含める。
  - 成功・その他失敗時も `runtime` / `runtime_lines` を結果に含める。
- `KRERunExploit`: 開始時に runtime diagnostics 行と LiveContainer/PAC 警告をログへ出力。
- MCP `engine_status`: `runtime` フィールドを追加。`inject_tweak` の結果にも `pac_failure` /
  `message` / `runtime` / `runtime_lines` が入る。
- UI（`EngineModel.swift` / `ContentView.swift`）:
  - Ready 画面の Inject セクションに Runtime diagnostics ボックス（arch / main image / self image /
    LiveContainer 判定理由 / PAC 値）を常時表示。LiveContainer 検出時はオレンジの警告バナー。
  - Inject 結果カード: PAC 失敗時は「FAILED: PACIA NOP — LiveContainer ではなく IPA を直接
    インストールして起動してください」＋ `message` 全文＋ runtime 行を表示。

### 10.5 直接インストールでの再テスト（オーナーへ）

1. LiveContainer を使わず、`KRWTweakPOC.ipa` を直接インストール（TrollStore / Feather /
   Sideloadly / AltStore 等）してホーム画面から起動する。
2. 起動直後〜Run Exploit のログ先頭に `runtime ...` 行が出る。期待値（直接起動時）:
   - `runtime main_image (dyld image 0): arm64e ABI-v2(PAC) cputype=0x0100000c subtype=0x80000002 name=.../KRWEngine.app/KRWEngine`
   - `runtime self_image: arm64e ABI-v2(PAC) ...`
   - `runtime livecontainer: detected=NO reasons=none`
   - `runtime pac: input=0x0000000000000401 signed=0x...（0x401 以外） low_bits_match=1 pac_present=1 ... pass=1 error=`
3. その状態で Run Exploit → READY → Inject Tweak を実行。PAC が通れば general session が開始され、
   各パスの `dlopen ret` と `dlerror` 分類が記録される。
4. もし直接起動でも `pac_present=0` の場合、ログの `runtime main_image` / `sysctl.proc_cputype` /
   `sysctl.proc_cpusubtype` を確認（main image が arm64 になっている、または arm64e でも ABI フラグが
   無い等）。その場合はインストール方法（署名・スライス選択）を切り分ける。

---

## 11. 訂正: ZContainer (non-PAC) でも RemoteCall は可能 — NO_PTRAUTH 変換パスへフォールバック

### 11.1 原因の再整理

オーナーは **Cyanide も ZContainer (LiveContainer/LiveProcess) 上で動かしており、Cyanide の RemoteCall
(TaskRop / 例外ポート方式) は同じ ZContainer(non-PAC) 環境で以前実機成功している**ことが判明した。
つまり ZContainer が RemoteCall 全般を塞いでいるわけではない。

- 我々の従来の Duo RemoteCall は、開始時に `krw_duo_pac_self_test()`（自プロセスで PACIA を実行して
  署名が付くか）を必須ゲートにしており、arm64 の LiveProcess 内では PACIA が NOP のためここで
  即失敗していた（`PACIA produced no signature ... 0x401`）。
- しかし **krw-engine の Duo RemoteCall 本体は既に Cyanide TaskRop / ForceQuit と同じ
  NO_PTRAUTH conversion path を実装済み**だった:
  - `RCDuoEnableNoPtrauthThreadState()` が SpringBoard の対象スレッドの
    `thread_machine_flags` bit 0 (`ARM_MACHINE_THREAD_DISABLE_USER_JOP`) を立てる。
  - 以降の例外スナップショットは `ARM_THREAD_STATE64.flags & NO_PTRAUTH` で返り、
    `RCDuoRemoteDispatch` / 初回 getpid dispatch は PAC 署名をスキップして **raw の pc/lr**
    （`targetFunction` と `0x401` 番兵）をそのまま例外リプライに設定する。
  - 協調 PAC signer（`RCPreparePACSigner`）は NO_PTRAUTH 経路では呼ばれない。
- つまり不足していたのは「開始時のローカル PACIA self-test ゲート」だけだった。

### 11.2 実装したフォールバック（Cyanide TaskRop 互換）

- `app/remotecall/duo_milestone.m` の `RCRunDuoRemoteCall`:
  - `krw_duo_pac_self_test()` が失敗しても中断せず、ログに
    `RC DUO PAC local unavailable ... using NO_PTRAUTH conversion path` を出して続行。
  - ローカル PACIA が使えない場合は `RCPreparePACSigner`（協調 PAC signer スレッド・
    SpringBoard の PAC キー移植）をスキップし、共有キャッシュ slide だけ設定して
    NO_PTRAUTH 経路のみで dispatch する。
  - 対象スレッドが NO_PTRAUTH 状態を返さない場合は既存の error 168 で fail closed。
- `app/inject_engine.m`: PACIA が NOP でも Inject Tweak を中止せず、`pac_fallback=YES` として
  ログ・結果に記録して一般 Duo/TaskRop セッションへ進む。
- `app/krw_runtime_diag.m` / UI の LiveContainer 警告文を「NOP だが NO_PTRAUTH 経路で続行」に更新。

これにより Inject Tweak の `malloc → 文字列書込 → dlopen → dlerror 回収` は、PAC 署名なしで
SpringBoard のスレッドを JOP 無効化して raw pc/lr で実行する経路で動作する（ZContainer のまま
検証可能）。対象は従来どおり SpringBoard 固定。

### 11.3 Cyanide 完全版 TaskRop との差分（未検証・次の一手）

- Cyanide/lara の完全版 TaskRop は **synthetic worker thread** を SpringBoard 内に作成して
  park するため、SpringBoard のメインスレッドを長時間止めない。本フォールバックは既存 Duo と同様に
  SpringBoard の先頭（メイン）スレッドをセッション中 park するため、watchdog の制約は残る
  （dlopen 1 回＋dlerror 回収程度の短いセッションなら実用範囲の想定）。もし実機で watchdog /
  springboard 例外で不安定な場合は、`kolbicz/Cyanide-terminus` の `TaskRop/*` を本リポジトリへ
  移植して synthetic thread 化するのが次の一手。

---

## 12. 自プロセス描画の代替オーバーレイ（cs_blob / OSEntitlements PoC）

### 12.1 24B156 カーネル解析で判明した保護

実機 iOS 27.2.1 (24B156) の kernelcache（`kernelcache.release.v57`、AMFI kext 同梱）を解析:

- `struct cs_blob` は `zalloc_ro(ZONE_ID_CS_BLOB)`（読み取り専用ゾーン）に置かれ、
  `csb_entitlements` / `csb_csm_obj` は RO ブロブのアドレスで PAC 署名される（XNU の
  `ubc_cs_blob_add` コメントどおり kernel R/W attacker 対策済み）。よって cs_blob や
  signature blob を直接書き換える方針は panic リスクが高く採用しない。
- AMFI kext は `amfi.OSEntitlements` ゾーン（0xF0 bytes）を読み取り専用として確保し、
  `OSEntitlements` オブジェクト（0x28 bytes、通常ヒープ）の `+0x10` に
  `OSEntitlementsReadOnly *` を保持する。
  `_OSEntitlementsReadOnly` のレイアウト（AMFI の型エンコーディングから算出、0xF0 bytes）:
  `+0x00 owner(H)` / `+0x08 CEQueryContext`（der_context: runtime +0x08, accel +0x10/+0x18,
  tag +0x20, sorted/valid +0x28/+0x29, der_start +0x30, der_end +0x38, managed +0x40）/
  `+0x48 _CEContext (0x88)` / `+0xD0 _CEContext *` / `+0xD8 identity char *` /
  `+0xE0 SC_GenericBlob *`（XML/DER blob）/ `+0xE8` bool×2。
- `csops(CS_OPS_ENTITLEMENTS_BLOB)` は `csb_entitlements` の OSEntitlements から XML を生成する。

### 12.2 実装した OSEntitlements redirect PoC（`app/hosted_overlay.{h,m}`）

RO ゾーンを書かずに自プロセスの entitlement を差し替える方式:

1. `proc(=self) -> p_textvp(+0x538) -> vnode -> ubc_info(+0x10 / cs_blobs+0x50) -> cs_blob` を
   runtime 解決（vnode 内の ubc_info ポインタは動的スキャンで検証）。
2. cs_blob 内の `csb_mem_kaddr`（superblob 0xfade0cc0）、XML(0xfade7171)/DER(0xfade7172)
   blob ポインタ、`csb_entitlements`（PAC 署名済み → 42-bit VA 復号）を動的検出して
   `OSEntitlements H` と `OSEntitlementsReadOnly R`（`H+0x10 -> R`, `R+0x00 == H`）を特定。
3. ドナー探索: 稼働中プロセス（assistivetouchd / AccessibilityUIServer / axassetsd /
   SpringBoard / backboardd / Preferences 等）の同じ chain を読み、DER/XML に
   `com.apple.springboard.accessibility-window-hosting` を含むプロセスをドナーに選ぶ。
4. ドナーの ReadOnly 0xF0 bytes を、`mmap` したユーザページ
   （`KREPMApertureAliasForUserAddress` で page table walk → physical aperture の kernel VA
   alias を取得）へコピーし、owner を自プロセスの H に書き換えた fake ReadOnly を作る。
5. 自プロセスの `H+0x10` を fake ReadOnly の aperture alias に書き換え、readback と
   `csops(CS_OPS_ENTITLEMENTS_BLOB)` の XML に hosting entitlement が現れることを検証。
6. メインスレッドで `KRWHostedWindow`（`_isSystemWindow=YES`, `_isWindowServerHostingManaged=NO`,
   `_ignoresHitTest=YES`, `_isSecure=YES` 等）を windowLevel `10000010` で作り、`_contextId` を
   NSInvocation で取得、`SBSAccessibilityWindowHostingController`
   `registerWindowWithContextID:atLevel:` を NSInvocation（`v@:Id`）で呼ぶ。
   300×92 の HUD パネル（緑枠・1 秒カウンタ）を root view に載せ、Home/他アプリ上での表示を確認。
7. `KRERestoreEntitlements` / `KREHostedOverlayShutdown` で `H+0x10` を元に戻し fake ページを
   munmap（`KREStopExploit`・アプリ終了時に自動実行）。

API: `KREEntitlementProbe`（読み取り専用診断）、`KREBorrowEntitlements`、
`KREHostedOverlayTest`、`KREHostedOverlayStop`、`KREHostedOverlayStatus`。
UI（Ready 画面の「ZContainer / non-PAC: Hosted Overlay (SBS)」セクション）と MCP
（`entitlement_probe` / `hosted_overlay_test` / `hosted_overlay_stop` / `hosted_overlay_status`）から実行可能。

### 12.3 未検証事項

- ZContainer 実機での NO_PTRAUTH 経路（本フォールバック）の Inject Tweak 成否、dlopen/dlerror。
- ドナー（assistivetouchd 等）が常駐しているか。常駐していない場合、オーナーが AssistiveTouch を
  有効化するか、`hosted_overlay_test` の `donor` に稼働中プロセス名を指定する必要がある。
- `H+0x10` 書き換えが AMFI のバックリファレンス検査やクエリ経路で拒否されないか、
  `csops` XML が本当に hosting key を含むようになるか。
- `SBSAccessibilityWindowHostingController` 登録により Home/他アプリ上に窓が表示されるか、
  非 root (uid=501) のまま安定するか（TrollSpeed は root 必須と記載。ucred は RO ゾーン保護の
  可能性が高く本 PoC では uid 変更を試みていない。必要なら P_PLATFORM / ドナー側の追加
  entitlement（QuartzCore/backboard/jetsam 等）を確認）。

---

## 13. Cyanide beta-7 TaskRop RemoteCall の取り込み（M1: RemoteCall Test / M2: Inject Tweak）

> **注意: この §13 は 08e136c 時点の旧構成（krw-engine KRW + `cyanide_compat.m` 混成、6 ステップ一括 RemoteCall Test）の記録。現在のビルドは §14 を参照。旧 RemoteCall Test は押さないこと。**

### 13.1 スコープ

オーナー指示により、いきなり完成系（HTML メニュー / アイコン / HUD / hosted overlay）を
目指さず、次の順で実機確認する:

- **M1（本ビルドの最優先）**: Cyanide beta-7 の TaskRop RemoteCall 経路を krw-tweak-poc に
  取り込み、SpringBoard 内の `objc_msgSend` が通ることを最小構成で確認する。
  アプリの **RemoteCall Test** ボタンで以下を順に実行し、各ステップの戻り値をログ表示:
  1. `init_remote_call("SpringBoard", false)`（Cyanide beta-7 TaskRop、`useMigFilterBypass=false`）
  2. `getpid()`（関数呼び出し）
  3. `malloc` → `remote_write` → `remote_read`（一致確認）→ `free`（ターゲットメモリ書込）
  4. `r_class("UIApplication")` → `r_msg2(sharedApplication)` → `r_responds(windows)` →
     `r_msg2_main(windows)` → `r_msg2(isKindOfClass:)`（`r_class` / `r_sel` / `r_nsstr` も記録）
  5. `UIView alloc/init` → `setTag:1337` → `tag` → `release`（main-thread msgSend）
  6. `NSProcessInfo processInfo` → `processIdentifier`（main-thread msgSend）
  失敗時はどのステップかを `Documents/krw-engine.log` と `Documents/krw-tweak-inject.log`
  （Cyanide の printf/log_user もここへミラー）に時系列で出す。
- **M2**: 同じ Cyanide TaskRop セッション上で `malloc`/パス書込/`dlopen(path, RTLD_NOW)`/
  `dlerror` 回収を行い、SpringBoard に `Krwtweak-<variant>.dylib` をロードする。
  Inject Tweak の 4 バリアント試験と P_PLATFORM / sandbox escape / 配置処理は従来どおり。
  セッションは Inject Tweak 後も開いたままにし、Disconnect / Stop Exploit で
  `destroy_remote_call()` する。
- **M3（後回し）**: hosted overlay（cs_blob / OSEntitlements）・H5GG HTML メニュー・
  アイコン・長押し・HUD。コードは残しているが Ready 画面の主 UI からは外した。

### 13.2 Cyanide beta-7 の動く経路との対応関係

ベンダリング: `vendor/cyanide/Cyanide/`（tag `beta-7`、commit `43efef8`、GPL-3.0、
`vendor/cyanide/README.md` にファイル一覧と改変点）。

| Cyanide beta-7 の実機動作経路 | krw-tweak-poc での取り込み |
|---|---|
| `Cyanide/TaskRop/{RemoteCall,Exception,PAC,Thread,VM,MigFilterBypassThread}.{h,m}` | 無改変でベンダリング。`init_remote_call("SpringBoard", false)` / `do_remote_call_stable` / `remote_read` / `remote_write` をそのまま使用 |
| `Cyanide/tweaks/remote_objc.{h,m}`（QuickLoader の `r_class` / `r_responds` / `r_sel` / `r_msg2` / `r_msg2_main` / `r_nsstr_retained`） | 無改変でベンダリング。`app/cyanide_bridge.m` の RemoteCall Test・Inject Tweak・M3 overlay が直接呼ぶ |
| Cyanide の KRW 層（`kexploit/krw.m`, `kutils.m`, `ksafe.m`, `offsets.m`, `kernel_session.m`, `terminus_backend.m`） | `vendor/cyanide/Cyanide/cyanide_compat.m` で krw-engine の既存 Terminus KRW（`krw_kreadbuf` / `krw_kwritebuf` / `krw_kmax64` / `krw_kwrite64_exact` / `krw_pid_hash_descriptor`）と runtime `RCDemoLayout` に接続。オフセットは beta-7 の 24B156 / 42-bit wide-VA 値を既定値とし、`RCDemoCurrentLayout()` の runtime 解決値で上書き |
| Cyanide の `rc_layout.m`（実機のレイアウト解決） | krw-engine の `app/demo_target.m`（同じ `RCDemo*` 解決）をそのまま利用 |
| QuickLoader の `overlay-poc.js` v11 | M3 として `app/cyanide_bridge.m` に同じ呼び出し列のネイティブ移植を実装（M1/M2 ビルドでは UI 非表示） |
| Cyanide の Duo general session / A13 legacy / persistence / ksafe snapshot | 使用しない。`krw_duo_general_*` のうち krw-engine が既に持つ 7 シンボルは重複定義を避け krw-engine 側を使い、未定義のものだけ inactive stub。ksafe は permissive stub（`ksafe_available=false`）で、Cyanide のガード付き検査は全てスキップされる |

### 13.3 cceb10c との差分（何が違い、なぜ動くはずか）

- **cceb10c** は krw-engine の **Duo general session**（Terminus Duo の TRO swap / 協調 PAC
  signer 経路）から開始時の PACIA self-test ゲートを外し、NO_PTRAUTH 変換へフォールバック
  する最小変更だった。実機では Inject Tweak が成功しなかった（詳細ログはオーナー確認中）。
  失敗要因として、cceb10c は依然として Duo セッションの初期化・TRO ダンス・worker I/O を
  使っており、Cyanide 実機動作経路（TaskRop の例外ポート / EXC_GUARD / 合成スレッド /
  `useMigFilterBypass=false` / `remote_objc` の main-thread 直列化・settle）とは別物だった。
- **本ビルド** は Cyanide beta-7 で実機動作実績のある **TaskRop RemoteCall 本体と
  remote_objc を無改変でコンパイル**し、`init_remote_call("SpringBoard", false)` をそのまま
  呼ぶ。krw-engine はカーネル R/W プリミティブと既に解決済みの runtime レイアウトだけを
  提供する。Cyanide のアプリが ZContainer 上で QuickLoader + overlay-poc.js v11 を動かした
  ときと、ターゲット側の TaskRop コード・オフセット・objc ブリッジは同一である。
- 画面の **RemoteCall Test** は QuickLoader が `overlay-poc.js` から呼んでいたのと同じ
  `r_class` / `r_sel` / `r_msg2` / `r_msg2_main` / `r_nsstr_retained` / `r_responds` を
  C から順に呼ぶだけで、JS を挟まない。したがって M1 が通れば「Cyanide と同じ経路で
  SpringBoard の objc_msgSend が通った」ことになる。

### 13.4 ビルド / 検証手順

1. `KRWTweakPOC.ipa` をインストール（ZContainer のまま可）→ Run Exploit → READY。
2. **M1**: 「M1: Cyanide beta-7 TaskRop RemoteCall Test」の **RemoteCall Test** を押す。
   - PASS 表示になれば `[1]`〜`[6]` の各戻り値が summary とログに出る。
   - 失敗時は summary のどのステップが FAILED か、`Documents/krw-engine.log` /
     `Documents/krw-tweak-inject.log` の `[cyanide]` / `[M1]` 行を共有。
3. **M2**: 下の Inject Tweak セクションで 4 バリアントを順に実行（セッションは
   RemoteCall Test と共有）。`[cyanide] dlopen(...)` の戻り値・`dlerror` 全文・
   `attempts[].classification` を確認。Home に戻り `KRW-TWEAK` 窓が出れば成功。
4. **Disconnect** または Stop Exploit で `destroy_remote_call()` とセッション後始末。

### 13.5 未検証事項

- ZContainer 実機での M1 RemoteCall Test 成否（init_remote_call の戻り・TaskRop 各ステップ）。
- M2 `dlopen` の戻り値・`dlerror`（署名検証で拒否される場合は classification を確認）。
- `init_remote_call` 中に失敗する場合の `RemoteCallInitFailure` / ログ（`[cyanide]` 行）の解析。

---

## 14. Minimal M1: Cyanide beta-7 丸ごと取り込み — SpringBoard RemoteCall init-only 検証

### 14.1 目的と経緯

- 旧 PoC（08e136c / `cyanide_compat.m`）は Cyanide の TaskRop RemoteCall を krw-engine の KRW / runtime layout に混成したため、実機の RemoteCall Test で
  **Kernel tag check fault**（expected `0xf3fffe261933ca30` / fault addr `0xf4fffe261933ca30` / pc = kernel text + 0x5284 / panicked task pid 1003 LiveContainer / tid 54708、
  panic 19:32:46）→ カーネルパニック再起動を起こした。
- 一方、**Cyanide beta-7（tag `beta-7`, commit `43efef8`）に QuickLoader JS（`overlay-poc.js` v11）を入れた構成は同じ ZContainer (LiveContainer) 実機で動作実績がある**。
- オーナー指示: **Cyanide をクローンして丸ごと取り込み、Cyanide の動く経路をそのまま使う。混成は禁止。**
  今回の最小合格ラインは **Run Exploit → READY → 「RemoteCall Init Test」1 回 → SpringBoard の RemoteCall セッション初期化が PASS すること**。
  dylib 注入や `getpid`/`malloc`/`objc_msgSend` は init 成功が確認できるまで実行しない。

### 14.2 Cyanide beta-7 から取り込んだ範囲

`vendor/cyanide/Cyanide/` に **112 ファイルを upstream tag `beta-7` (commit `43efef8`) から無改変でコピー**した
（GitHub tarball と SHA-256 比較、改行コード正規化で全ファイル一致を確認）。
旧 `vendor/cyanide/Cyanide/cyanide_compat.m` は **削除**し、krw-engine の KRW / `RCDemo*` runtime layout への差し替えは一切していない。

| 区分 | パス（`vendor/cyanide/Cyanide/` 配下） | 内容 |
| --- | --- | --- |
| kexploit 一式 | `kexploit/`（30 ファイル） | `terminus_backend.{h,m}`（Terminus backend 初期化・ready・helper プロトコル）、`offsets.{h,m}`（27 / 24B156 offsets、`gKernelUsesMTE` / `device_has_mte` / `offsets_init`）、`krw.{h,m}`、`kutils.{h,m}`（MTE 対応 `kutils_decode_kernel_ptr` / `kread64` / `kwrite64` / `proc_*`）、`ksafe.{h,m}`、`kernel_session.{h,m}`（`kernel_session_start`）、`terminus_duo_selftest.{h,m}`、`terminus_a13_legacy.{h,m}`、`terminus_prober.{h,m}`、`terminus_sbx.{h,m}`、`terminus_proc_lookup.h`、`terminus_beta_build.h`、`machine_info.h`、`os_version_gate.h`、`persistence.{h,m}`、`vnode.{h,m}`、`apfs_fsnode.h`、`xpaci.h`（`kptr_strip` / `kptr_untag_for_range_check`） |
| TaskRop 一式 | `TaskRop/`（12 ファイル） | `RemoteCall.{h,m}`、`Exception.{h,m}`、`PAC.{h,m}`、`Thread.{h,m}`、`VM.{h,m}`、`MigFilterBypassThread.{h,m}` |
| remote_objc / QuickLoader 相当 | `tweaks/remote_objc.{h,m}`（2 ファイル） | QuickLoader JS が使う `r_class` / `r_sel` / `r_msg2` / `r_msg2_main` / `r_nsstr_retained` / `r_responds` / memory helper。ネイティブから同じ API をそのまま呼べる。 |
| Terminus KRW / KASLR | `terminus/sources/krw/`（31 ファイル）、`terminus/sources/kaslr/`（7 ファイル） | KRW 本体・ANE read/write/bulk・socket carrier・transport・target / target_profile（iPhone18,3 / 24B156 を含む 108 行 manifest）・hwx_layout・rc_layout・**duo_milestone（Duo general session 本体）**・duo_worker_io・KASLR slide / kernel_layout |
| リソース | `terminus/resources/`（11 `.hwx`） | Cyanide beta-7 が `target.m` で参照する 11 テンプレート（`zero_s9` は upstream Cyanide 自身が除外） |
| third_party | `terminus/third_party/libgrabkernel2/`（7）、`partial/`（4） | カーネルキャッシュ取得・部分ダウンロード（ヘッダ/ソース/ライセンス） |
| ログ / ユーティリティ | `LogTextView.h`, `VPhoneDebug.h`, `utils/process.h`, `utils/sandbox.h` | Cyanide ヘッダ |
| ライセンス / 由来 | `vendor/cyanide/LICENSE`（AGPL-3.0）、`BETA7_RELEASE_NOTES.md`、`terminus/LICENSE-Terminus-GPL-3.0.txt`、`NOTICE-Terminus.txt`、`PROVENANCE.txt`、`README-terminus.md` | すべて保持。**Cyanide 本体コードは AGPL-3.0、Terminus 由来部分は GPL-3.0**。詳細は `vendor/cyanide/README.md`。 |

`LogTextView.h` の logging surface（`log_write` / `log_user` / `printf` マクロ等）は
アプリ側の `app/cyanide_minimal_log.m` が実装する（Cyanide の LogViewController はベンダリングしない）。
また `terminus_backend.m` が helper handoff からのみ参照する `terminus_backend_install_helper_with_handoff()` は
アプリ側の no-op stub（ログを出して `false` を返す）で満たしており、persistent helper はインストールしない。
これらは KRW / offsets / layout / MTE 処理の差し替えではない。

### 14.3 krw-tweak-poc 側に残したもの

- **アプリ最小土台（新規）**:
  - `app/CyanideMinimalApp.swift` — SwiftUI 最小 UI。Step 1 **Run Exploit**、Step 2 **RemoteCall Init Test** の 2 操作のみ。
    init 成功後にだけ cleanup 用の **Stop RemoteCall Session (cleanup)** ボタンが現れる（通常は非表示）。6 ステップ一括テストは持たない。
  - `app/cyanide_minimal_bridge.{h,m}` — Step 1 `kernel_session_start()` 呼び出し、Step 2 RemoteCall session init only、
    cleanup / status、init 前後のオフセット・MTE・pid ログ。
  - `app/cyanide_minimal_log.m` — Cyanide の logging surface 実装 + 1 行ごとの `write(2)` + `fsync(2)` 永続ログ。
  - `app/cyanide_minimal.h`, `app/cyanide_minimal_bridging.h`, `app/info.plist`, `app/Assets.xcassets`。
- **リソース**: `resources/*.hwx`（旧 krw-tweak-poc 由来）。Cyanide が参照する 11 テンプレートは `vendor/.../terminus/resources/` と同一。
  旧 `zero_s9_template.hwx` は Cyanide からは参照されない余剰コピー。
- **ビルド / CI**:
  - `_tools/gen_xcodeproj.py` — M1 用の Xcode プロジェクトを生成。**コンパイル対象は `app/cyanide_minimal*` + `CyanideMinimalApp.swift` + vendored Cyanide ソースのみ**。
  - `.github/workflows/build.yml` — `macos-latest`（Xcode 26.6 / iOS 26.5 SDK、旧 krw-tweak-poc の設定を流用）、
    unsigned IPA、Krwtweak 4 バリアント、SHA256、artifact、Release `main-latest` 更新。
  - `_tools/build_tweak.sh`, `tweak/Krwtweak.m`, `tweak/entitlements.plist` — 次段の dylib 注入用に保持。M1 では未使用・未注入。
- **旧 krw-tweak-poc ソース（リポジトリに残すが、Xcode ターゲットに含めず未コンパイル・未リンク）**:
  - `sources/{kaslr,krw}/`（旧 krw-engine KRW）、`app/` の旧 Swift/ObjC ファイル群
    （`ContentView.swift`, `EngineModel.swift`, `cyanide_bridge.{h,m}`, `engine_*`, `hosted_overlay.*`, `inject_engine.*`,
    `mcp_server.*`, `h5gg_engine.*`, `hud_engine.*`, `web_shell.*` 等）、`app/remotecall/`、`third_party/H5GG/`。
  - これらは M1 バイナリにリンクされない（リリース IPA のバイナリに `cyanide_compat` / 旧 objc ブリッジ等の文字列が無いことを確認済み）。

### 14.4 アプリ UI と Step 1 / Step 2 の動作

**Step 1: Run Exploit (`KRECyanideMinimalKernelStart`)**

- `terminus_backend_target_supported()` / `terminus_backend_profile_name()` をログした後、
  Cyanide 自身の `kernel_session_start()` を呼ぶ（`offsets_init()` → `terminus_backend_start()` の Terminus ANE chain・KASLR →
  `g_kernel_base` / `g_kernel_slide` 確定 → `krw_init` 相当 → `kutils` / `ksafe` が使える状態）。
- 完了後に `kernel_session_ready()`、`terminus_backend_is_active()`、`ksafe_available()`、`krw_info()` の kernel base/slide、
  `[offsets]` 全テーブル、読み取り専用の `TerminusDynamicLayoutSelfTest()` 結果をログし、画面に `Step 1 OK — READY: …` を出す。

**Step 2: RemoteCall Init Test (`KRECyanideMinimalRemoteCallInitOnly`)**

- `kernel_session_ready()` を確認し、`[M1] pre-init state:` として
  `target=SpringBoard useMigFilterBypass=false kernel_ready kernel_base kernel_slide gKernelUsesMTE device_has_mte profile ksafe remote_call_pid local_state t1sz_boot smr_base`
  と `[offsets]` 全テーブルを記録する。
- **この機種（iPhone18,3 / 24B156、42-bit Duo）では Cyanide beta-7 自身と同じ経路を使う**:
  - upstream `Cyanide/SettingsViewController.m` の `settings_ensure_springboard_remote_call_locked()` は
    `TerminusDuoRemoteCallSupported()` が真のとき `TerminusDuoGeneralSessionStartWithLogger(...)` を呼び、
    `init_remote_call("SpringBoard", false)` は Duo 非対応ターゲット用のフォールバックである。
  - 本ビルドも `TerminusDuoRemoteCallSupported()` が真なら `TerminusDuoGeneralSessionStartWithLogger()` を実行する。
    内部では `RCDuoWorkerIOServer()` + `krw_duo_general_session_start()` で SpringBoard の general session を開き、
    `remote_call_set_duo_session(pid)` で RemoteCall 層に登録する。ここまでで **リモート関数は一切呼ばない**（init only）。
  - ログ: `[M1] path=terminus-duo-general-session …`、`[duo] …`、`TerminusDuoGeneralSessionStart=… error=… duoSessionActive=… remoteCallDuoActive=… localState=… duoPID=… generation=… remote_call_pid=…`、
    `[M1] post-init state (duo-general): …`。
- `TerminusDuoRemoteCallSupported()` が偽のターゲットでは Cyanide のフォールバックと同じ設定
  （`remote_call_set_next_init_target_threads("SpringBoard", 3)`、first-exception timeout 5000 ms → 12000 ms、最大 2 回）で
  **`init_remote_call_with_first_exception_timeout("SpringBoard", false, timeoutMS)`**（= `init_remote_call("SpringBoard", false)` と同一実装）を呼ぶ。
  結果は `RemoteCallInitFailure` / failure description / failure pid / local_state / target pid / generation とともにログする。
- どちらの経路でも **getpid / malloc / remote_read / remote_write / free / r_class / r_msg2 / objc_msgSend は呼ばない**。
  セッション初期化に成功したかどうかは `ok` / `rc`、`krw_duo_general_session_active()` / `remote_call_duo_session_active()` / `remote_call_has_local_state()` で判定して画面に表示する。
- MTE タグ処理は **Cyanide の `gKernelUsesMTE` / `kptr_strip` / `kptr_untag_for_range_check` をそのまま使用**し、
  アプリ側でポインタのタグを落とす・付け替える処理は一切書いていない。
- cleanup（init 成功後のみ表示）は `TerminusDuoGeneralSessionStop()`（TaskRop フォールバック時は `destroy_remote_call()`）を呼ぶ。

### 14.5 ログ（1 行ごとに即 fsync、画面ミラー）

- `app/cyanide_minimal_log.m` が `Documents/krw-engine.log` と `Documents/krw-tweak-inject.log` を
  `open(O_WRONLY | O_CREAT | O_APPEND, 0644)` で開き、**1 行ごとに `write(2)` ループ + `fsync(2)`** を実行する
  （mutex で直列化、タイムスタンプはミリ秒付き、stderr と画面のログ表示にもミラー）。
- Cyanide の `printf` マクロ（`LogTextView.h`）と `log_user` / `log_write` はすべてこの `log_write` に集約されるため、
  Cyanide 側の `[KRW]` / `[TERMINUS]` / `[RC]` / `[duo]` ログも同じ 2 ファイルへ永続化される。
- 画面は `Documents/krw-engine.log` の末尾 48 KiB を 0.6 秒ごとに読んで表示する。
- M1 の主要ログ:
  - `[M0] === kernel_session_start begin/end …`、terminus target_supported / profile、offsets、kernel_base/slide、ksafe、`TerminusDynamicLayoutSelfTest=…`
  - `[M1] pre-init state: target=SpringBoard useMigFilterBypass=false … gKernelUsesMTE=… device_has_mte=… profile=… ksafe=… remote_call_pid=… local_state=… t1sz_boot=… smr_base=…`
  - `[offsets] t1sz_boot=… smr_base=… | thread_t_tro=… thread_ro_proc=… … ipc_port_kobject=…`（init 前後の両方で記録）
  - `[M1] path=…`、`[duo] …`、`TerminusDuoGeneralSessionStart=…`、`[M1] post-init state (…): …`、`[M1] === Cyanide RemoteCall session init end: … ===`
- 画面とログの両方に「使用したオフセット・MTE 判定・カーネル base/slide・対象プロセス (SpringBoard)・初期化後の pid/generation/結果」が残る。

### 14.6 ビルド・CI・Release

- `.github/workflows/build.yml` は `macos-latest`（実体 macos-26-arm64、Xcode 26.6 / iOS 26.5 SDK）で実行。
  旧 krw-tweak-poc のホスト単体テスト（`pm_walk_test`, `hud_stage_test`）と Krwtweak 4 バリアントビルドを流用しつつ、
  `KRWEngine.xcodeproj` を unsigned Release ビルド → `Payload/` に包んで **unsigned `KRWTweakPOC.ipa`** を生成する。
- `KRWTweakPOC.ipa.sha256` / `tweak-dylibs.sha256` を生成し、Actions artifact **`KRWTweakPOC-ipa`**（30 日保持）へアップロード、
  同 run で Release **`main-latest`**（tag 移動 + asset clobber + notes 更新 + `--latest`）を更新する。
- 確認済みの IPA 内容: `Payload/KRWEngine.app/{KRWEngine, Info.plist, 12 *.hwx, Krwtweak/Krwtweak-{unsigned,adhoc,codesign-adhoc,entitled}.dylib}`。
  `KRWEngine` は Mach-O arm64e（cpusubtype `0x80000002`）で、`kernel_session_start` / `TerminusDuoGeneralSessionStart` / `init_remote_call` を含み、
  `cyanide_compat` 等の旧混成コードを含まない。
- 最新の Release `main-latest` の commit・IPA SHA256・artifact URL は worker_done の報告および Release 本文を参照。

### 14.7 未検証項目

- **実機（iPhone18,3 / iOS 27.2.1 24B156 / ZContainer LiveContainer）での本ビルドの Step 1（`kernel_session_start`）成否**。
  旧ビルドは krw-engine の KRW / layout を使っていたが、本ビルドは Cyanide 自身の Terminus ANE chain / KASLR / offsets / kutils に置き換えている。
  Cyanide アプリ本体では実績があるが、本アプリ（bundle id `com.shafuneko.krwtweakpoc`、署名・起動コンテキストが異なる）での再現は未確認。
- **Step 2 の RemoteCall init PASS 成否**（`TerminusDuoGeneralSessionStartWithLogger` が ZContainer 内の本アプリで成功するか、
  `duoPID` / `remote_call_pid` が SpringBoard の pid と一致するか、`local_state=1` になるか）。
- Duo worker I/O の socket / token 準備（`RCDuoWorkerIOPrepareLocalToken` / `RCDuoWorkerIOServer`）が LiveContainer の sandbox 内で問題なく動くか。
- Step 1 / Step 2 の所要時間、watchdog 余裕、init 後の cleanup（`TerminusDuoGeneralSessionStop`）の挙動。
- `Documents/krw-engine.log` / `Documents/krw-tweak-inject.log` が Files アプリから見えるか、panic 再起動後も残るか（fsync 実装は済み）。
- 次段（getpid → malloc/remote read/write/free → objc_msgSend）の各ステップは未実装・未検証。

### 14.8 次段の手順（init PASS 後、1 ステップずつ）

init PASS（画面 `Step 2 INIT PASS`、ログ `localState=1`、`duoPID`/`remote_call_pid` が SpringBoard）を確認できたら、
**同じ Duo general session を維持したまま**、以下を 1 つずつ別ボタン（または段階フラグ）として追加する。
各ステップは実行前に `remote_call_has_local_state()` とセッション pid を確認し、失敗したらそこで止めてログを残す（自動で連続実行しない）。
基本的に Cyanide の vendored `remote_objc` / `RemoteCall` API をそのまま使う。

1. **getpid**: `do_remote_call_stable(5, "getpid", 0,0,0,0,0,0,0,0)` を呼び、戻り値が `krw_duo_general_session_pid()`（SpringBoard pid、`remote_call_current_pid()`）と一致することを確認。
2. **malloc → remote_write → remote_read → free**: `do_remote_call_stable(5, "malloc", 0x40, …)` → `remote_write(buf, pattern, 0x40)` → `remote_read(buf, readback, 0x40)` → memcmp → `do_remote_call_stable(5, "free", buf, …)`。
   `remote_call_last_call_ok()` / `remote_call_current_success()` も記録。
3. **objc class / sharedApplication / windows**: `r_class("UIApplication")` → `r_msg2(cls, "sharedApplication", 0,0,0,0)` → `r_msg2(app, "windows", 0,0,0,0)`。
   `r_sel` / `r_nsstr_retained` / `r_responds` のログも取る（`overlay-poc.js` v11 が実機で通した呼び出し列と同じ）。
4. **UIView setTag:**: `r_class("UIView")` → `r_msg2_main(cls, "alloc", …)` → `r_msg2_main(obj, "init", …)` → `r_msg2_main(view, "setTag:", 1337, …)` → `r_msg2(view, "tag", …)` が 1337 を返すか確認 → `r_msg2(release)`。
   main-thread 呼び出しは `r_msg2_main`（Cyanide の main-thread 直列化・settle 経路）を使う。
5. **NSProcessInfo processIdentifier**: `r_class("NSProcessInfo")` → `r_msg2(cls, "processInfo", …)` → `r_msg2(info, "processIdentifier", …)` が SpringBoard の pid と一致するか確認。
6. **M2 dylib 注入（上記 1〜5 が PASS 後）**: 同じ session で `malloc(pathLen)` → パス文字列（例：アプリ Documents 内の `Krwtweak-adhoc.dylib`）を `remote_write` →
   `do_remote_call_stable(5, "dlopen", pathPtr, RTLD_NOW, …)` → `dlerror` を `remote_read`/C string 回収 → 戻り値と全文をログ。
   CI で生成済みの `Krwtweak-*.dylib` 4 バリアントをそのまま使う。SpringBoard 固定、ゲームプロセスには注入しない。

**制約（次段でも維持）**: 対象は SpringBoard のみ / ゲームプロセス禁止 / krw-engine KRW・runtime layout との混成禁止 /
MTE タグの自前 strip・retag 禁止（Cyanide の `kptr_strip` 等をそのまま使う）/ init PASS 前に次段を実行しない。
Duo worker は 1 プロセス 1 セッションのため、失敗後の再試行はアプリ再起動が必要（`TerminusDuoSessionUsedUp()` のログを確認）。

### 14.9 実機確認手順（オーナー向け）

1. Release `main-latest` の新しい `KRWTweakPOC.ipa` を署名・インストール（旧 08e136c の RemoteCall Test は押さない）。
2. 起動 → **1. Run Exploit (Cyanide kernel_session_start)** → `Step 1 OK — READY` を待つ。
3. **2. RemoteCall Init Test (Cyanide path)** を 1 回押す。`Step 2 INIT PASS: path=… rc=0, target_pid=…, duo_pid=…, local_state=…` または `Step 2 INIT FAILED: …` が画面とログに出る（getpid/malloc/objc は未実行）。
4. `Documents/krw-engine.log`（同一内容：`Documents/krw-tweak-inject.log`）を共有する。init PASS なら §14.8 の次段へ進む。

---

## 15. M1.5: Duo general session を hold しない one-shot 化（37de8ae 実機ログ対応）

> **注: この §15 の後にオーナー補足で「21:17 の TARGET_GONE は SpringBoard クラッシュではなく、pump 未設定で端末が重くなり電源ボタンで画面オフしたため」と判明。live main loop pump の対応は §16 を参照。**

### 15.1 37de8ae の実機ログで確認できたこと

- **M1（RemoteCall init）は PASS した**:
  - 21:15:16 Step 1 `kernel_session_start()` rc=0, ready=1, profile=`iphone18,3-24B156`, KRW ready（base=`0xfffffe004d2c8000`, slide=`0x462bc000`）。
  - 21:15:25 Step 2 → `[duo] RC DUO PAC_SELF_TEST fallback=no-ptrauth` → `RC DUO GENERAL_READY pid=37` →
    `[M1] TerminusDuoGeneralSessionStart=1 error=none duoSessionActive=1 remoteCallDuoActive=1 localState=1 duoPID=37 generation=… remote_call_pid=37` → `started=1`。
  - **no-ptrauth フォールバックで SpringBoard の Duo general session が実機で通った。**
- **その後、セッションを保持したまま放置すると SpringBoard が落ちた**:
  - `general-session:release-run-loop … remote-run-loop seconds=3` が周期的に出続けた（21:15:26, 21:15:41, 21:15:56, 21:16:08 …）。
  - 21:17:11 に `RC DUO TARGET_GONE phase=general-session:release-run-loop target=SpringBoard pid=37 held_s=75.3` → `GENERAL_LOST` →
    `CLEANUP dummy_quarantined=1 reboot_required=1` → SpringBoard が落ちた（respring した可能性が高い）。
  - 21:17:23 の再 Init は `TerminusDuoGeneralSessionStart=0 error=Close Cyanide and open it again before the next run`（`usedUp=1`）で失敗。

### 15.2 原因と Cyanide beta-7 本体の使い方（vendored code の確認結果）

**hold の仕組み（`vendor/cyanide/Cyanide/terminus/sources/krw/duo_milestone.m`）**

- general session は SpringBoard のメインスレッドを `0x401` の return trap で park し、`RCDuoGeneralSessionLoop` が
  コマンド待ちの間もそのスレッドを保持する。
- hold 管理の定数（~1727 行）: `RCDuoHoldBudgetSeconds = 12`, `RCDuoHoldReleaseSeconds = 3`, `RCDuoHoldReleaseTries = 3`,
  `RCDuoHoldLimitSeconds = 45`, `RCDuoReturnWaitLimitSeconds = 75`。
- release 可能なターゲットでは **12 秒 hold するごとに 3 秒だけ** SpringBoard の main run loop を実行し、NSOperation の probe で main queue が
  実際に動いたかを確認する（`RCDuoGeneralReleaseHold`）。serve されなければ hold 時間はリセットされず、45 秒の hard limit で抜けるか、
  それ以前に SpringBoard が watchdog に殺される。今回の `held_s=75.3` の `TARGET_GONE` は後者で、**「何もせずセッションを持ち続ける」用途は想定外**。
- 長期保持用の API として `krw_duo_general_set_live_pump(BOOL enabled, unsigned sliceMs)`（`remote_call_set_live_main_loop_pump` 経由、
  25–200 ms スライス）は存在するが、これは **live tweak**（StatBar / NSBar 等）のためのもので、Cyanide 本体も
  `settings_terminus_live_pump_needed()` が真になる場合（live loop 実行中・ツールが run loop を必要とする時・アプリが background/inactive の時）だけ有効にする。
  今回のように「init しただけで何もしない」場合は使うべきでない。

**Cyanide 本体はどう使っているか（upstream `Cyanide/SettingsViewController.m` / `terminus_duo_selftest.m`）**

- 非 live の run は `settings_ensure_springboard_remote_call_locked()` で session を開き、tweaks / QuickLoader を適用し、
  `settings_has_persistent_springboard_remote_call_user()` が偽なら
  `settings_destroy_springboard_remote_call_locked_internal_ex("non-live run complete", YES, YES)` → `TerminusDuoGeneralSessionStop()` で**即終了**する（~12077 行）。
  ログにも `[OK] SpringBoard channel released — no persistent hooks.` を出す。
- Duo の `r_*` セルフテスト（`TerminusDuoObjCTest`, ~11228–11250 行）は
  `TerminusDuoGeneralSessionStart` → `r_class("SBIconController")` / `r_msg2` / `r_msg2_main` を数回 → `TerminusDuoGeneralSessionStop()` を**即実行**する。
- セッションを開いたままにするのは permanent な live tweak だけで、その場合も live pump を有効にする。
  QuickLoader / overlay-poc も「run の中で session を開き、JS を実行し、run 終了時に non-live なら閉じる」流れで動いている。
- したがって今回の正しい形は **「1 操作ごとに Init → 操作 → 即 Stop（hold しない）」** であり、Cyanide 本体の非 live 実行と同じ。

**`usedUp` の意味（`vendor/cyanide/Cyanide/kexploit/terminus_duo_selftest.m`）**

- `gTerminusDuoWorkerUsed` は `TerminusDuoStartWorker()`（`RCDuoWorkerIOServer()` を 1 回だけ起動）で `YES` になり、**二度とリセットされない**。
  worker は 1 connection を処理して終了する設計（コメント: "The worker accepts one connection and then ends, so a process gets one session."）。
- `TerminusDuoSessionUsedUp() = !terminus_backend_is_helper_client() && gTerminusDuoWorkerUsed && !TerminusDuoGeneralSessionActive()`。
- よって **同一アプリプロセス内では、graceful stop 後も GENERAL_LOST 後も再 Init は不可**で、
  `Close Cyanide and open it again before the next run` が返る（21:17:23 のログと一致）。
  解決はアプリの force-quit → 再起動（新プロセス = 新 worker）。clean stop なら `TerminusDuoCleanupRequiresReboot()=0` なので**端末再起動は不要**。
  GENERAL_LOST 時は cleanup が `dummy_quarantined=1 reboot_required=1` を出したが、SpringBoard が再起動して旧 pid が消えていれば
  `TerminusDuoCleanupRequiresReboot()` は旧 pid の ESRCH を検出して自動的に false になる。新ビルドは stop 後の値をログに出すので実機で確認できる。

### 15.3 実装（M1.5: すべて one-shot、hold なし）

`app/cyanide_minimal_bridge.m` / `app/cyanide_minimal.h` / `app/CyanideMinimalApp.swift` を変更（vendored Cyanide は無改変のまま）。

- **共通ドライバ `KRECyanideRunOneShot(step)`**:
  1. `KRECyanideStartRemoteSession()` — M1 と同じ経路で session を開く（iPhone18,3/24B156 では `TerminusDuoGeneralSessionStartWithLogger`、
     Duo 非対応時のみ TaskRop `init_remote_call_with_first_exception_timeout("SpringBoard", false, …)`）。
     pre-init の offsets / `gKernelUsesMTE` / session state をログ。
  2. init PASS なら **高々 1 操作**を実行（step に応じて）。
  3. 直後に **必ず `TerminusDuoGeneralSessionStop()`**（TaskRop fallback 時は `destroy_remote_call()`）を呼ぶ。
     init 失敗時も Duo path なら防御的に stop を呼ぶ。`hold_ms = init 戻り → stop 呼び出し` を計測・ログ・画面表示。
  4. stop 後の lifecycle（`duoActive`, `duoMgrActive`, `remoteCallDuo`, `localState`, `usedUp`, `requiresReboot`, `reopenSuffices`, `loss`）と
     `springboard_alive_after_stop`（`kill(pid, 0)`）をログ。
  5. **同一プロセス再 Init probe**: `usedUp=1` のときだけ `TerminusDuoGeneralSessionStartWithLogger` を 1 回呼び、
     想定どおり `started=0 error=Close Cyanide and open it again before the next run` になることをログ（worker 起動・target 操作は行われない）。
     万一成功した場合は即 stop して `stop_ok=0` にする。
  6. **`POST_STOP_CHECK`**: stop 後に +30 秒 / +60 秒の `dispatch_after` を予約し、SpringBoard pid が生きているか
     （`kill(pid,0)` が 0/EPERM）、session が active でないか、`usedUp` をログ。respring していなければ `alive=1`。
- **6 つの one-shot ボタン（各 1 回の押下で Init → op → Stop を完結）**:
  | ボタン | 操作 | 実装（Cyanide 無改変 API） |
  | --- | --- | --- |
  | 2a. Init → Stop | リモート操作なし | start 直後に `TerminusDuoGeneralSessionStop()` |
  | 2b. Init → getpid → Stop | `getpid` 1 回 | `do_remote_call_stable(5, "getpid", …)`、`krw_duo_general_session_pid()` と一致確認、`remote_call_last_call_ok()` |
  | 2c. Init → malloc/write/read/free → Stop | ターゲットメモリ R/W | `do_remote_call_stable(5,"malloc",0x40)` → `remote_write(0x5a×0x40)` → `remote_read` → `memcmp` → `do_remote_call_stable(5,"free")` |
  | 2d. Init → sharedApplication/windows → Stop | `UIApplication` 照会 | `r_class("UIApplication")` → `r_msg2_main(sharedApplication)` → `r_msg2_main(windows)` → `r_msg2_main(count)`（`remote_objc` の main-thread 規則に従う） |
  | 2e. Init → UIView setTag:1337 → Stop | `UIView` 生成 + `setTag:` + `tag` | `r_class("UIView")` → `r_msg2_main(alloc/init/setTag:1337)` → `r_msg2(tag)` == 1337。ビューは off-main release せず 1 個だけリーク（one-shot / respring で回収） |
  | 2f. Init → NSProcessInfo processIdentifier → Stop | processIdentifier 照会 | `r_class("NSProcessInfo")` → `r_msg2(processInfo)` → `r_msg2(processIdentifier)` が SpringBoard pid と一致 |
- **画面**: Step 1 の下に上記 6 ボタン。押すと `INIT PASS — <label>: <detail> — STOPPED (hold X ms, no hold kept; stop Y ms, springboard_pid=37 alive=1)` のように表示。
  init 失敗 / op 失敗 / stop 異常を区別して表示し、`reinit probe` の想定拒否と `usedUp` も表示。
  `usedUp=1` になった時点で 6 ボタンを無効化し、「Duo session consumed (1 per app launch) — force-quit & reopen the app」と明示（旧 hold 用ボタンは削除）。
- **ログ**: すべて従来どおり 1 行ごとに `write(2)` + `fsync(2)`（`Documents/krw-engine.log` / `Documents/krw-tweak-inject.log`、画面ミラー）。
  新規の主要ログ:
  - `[M1] === ONE-SHOT begin: step=… (Init -> op -> immediate Stop; session is NEVER held) ===`
  - `[M1] pre-init state: …` / `[M1] pre-init session state: …`
  - `[M1] TerminusDuoGeneralSessionStart=1 …` / `[M1] init PASS step=… session_pid=37 init_ms=…; running op now (no hold wait)`
  - `[M1] op result: step=… ran=… ok=… ms=… detail=…`
  - `[M1] STOP requested step=… hold_ms=… (init return -> stop call; NOT held after this)`
  - `[M1] STOP done: duoActive=0 … usedUp=1 requiresReboot=0 reopenSuffices=0 loss=0`
  - `[M1] post-stop session state: …`
  - `[M1] STOPPED step=… stop_ok=1 stop_ms=… hold_released=1 hold_ms=… springboard_pid=37 alive_after_stop=1 usedUp=1 requiresReboot=0`
  - `[M1] same-process REINIT probe (expected refusal by design): … started=0 error=Close Cyanide and open it again before the next run`
  - `[M1] POST_STOP_CHECK +30s/+60s … alive=1 …`
  - `[M1] === ONE-SHOT RESULT: step=… init_ok=1 op_ran=… op_ok=… stop_ok=1 hold_ms=… ok=1 used_up=1 requires_reboot=0 error=none ===`
- **注意**: `TerminusDuoGeneralSessionStop()` の内部 cleanup は `RC DUO RESTORE verified=1` / `RC DUO PASS function=general-session …` /
  `RC DUO HANDLER … restored=1` 等を出す。これらは vendored Cyanide のログがそのまま fsync ログに入る。

### 15.4 実機確認手順（オーナー向け、1 ステップずつ）

1. 新ビルドの `KRWTweakPOC.ipa` をインストール → 起動 → **1. Run Exploit** → `READY`。
2. **2a. Init → Stop (no remote call)** を 1 回押す。
   - 画面: `INIT PASS — Init → Stop (no remote call): no remote call — STOPPED (hold … ms, no hold kept; … alive=1)`。
   - そのまま 60〜90 秒アプリを前面で放置し、`POST_STOP_CHECK +30s` / `+60s` が `alive=1`、`TARGET_GONE` / `GENERAL_LOST` が無いこと、respring しないことを確認。
   - `same-process REINIT probe … started=0 error=Close Cyanide and open it again before the next run` は仕様どおり（1 プロセス 1 セッション）。
     `requiresReboot=0` を確認。
3. **再 Init の確認（アプリ再起動）**: アプリを force-quit → 再起動 → **1. Run Exploit** → `READY` になること（`requiresReboot=0` なら端末再起動不要）。
   ここで **2b. Init → getpid (1x) → Stop** を押す。
   - 期待: `INIT PASS — Init → getpid (1x) → Stop: getpid=37 expected_pid=37 match=1 call_ok=1 — STOPPED (hold … ms … alive=1)`。
   - そのまま 60 秒放置し `+30s/+60s alive=1`、respring なしを確認。
4. 2a / 2b が PASS したら、2c → 2d → 2e → 2f を**1 テスト 1 アプリ起動**で順に確認する
   （各回: force-quit → 再起動 → Run Exploit → READY → ボタン 1 つ → stop 後 60 秒放置 → ログ共有）。
5. 取得した `Documents/krw-engine.log`（同一内容 `Documents/krw-tweak-inject.log`）を共有する。

### 15.5 未検証項目

- 新ビルド実機での **2a（Init → 即 Stop）**: clean stop のログ（`RC DUO RESTORE verified=1`、`RC DUO HANDLER … restored=1`、
  `STOP done … duoActive=0 usedUp=1 requiresReboot=0`）、respring しないこと、`POST_STOP_CHECK +30/+60 alive=1`、
  アプリ再起動後の再 Init 成功。
- **2b（getpid 1 回）**: `getpid` の戻り値と SpringBoard pid 一致、hold 時間、stop 後 alive、respring 有無。
- **2c〜2f** の各操作の成否・所要時間（特に `r_msg2_main` を使う 2d / 2e は RemoteCall 往復が多く、hold budget 12 秒に収まるか）。
- 同一プロセス再 Init が本当に `usedUp` で拒否されること（新ビルドの自動 probe ログで確認予定）。
- 2a の stop 後に `requiresReboot=1` が出るか（clean stop なら 0 の想定）。1 が出た場合は端末再起動が必要。
- 次段: 2c〜2f が PASS した後の dylib 注入（`malloc`+パス書込+`dlopen`+`dlerror`）を同じ one-shot 方式で 1 操作にする。

---

## 16. M1.5b: live main loop pump の有効化（オーナー補足 2 対応）

### 16.1 追加補足と原因の訂正

- **21:17 の `TARGET_GONE` は SpringBoard のクラッシュ / respring ではない**。試験中に端末が非常に重くなって固まったため、
  オーナーが電源ボタンで画面をオフにし、その結果 SpringBoard が target gone になったとのこと（`held_s=75.3` はその時刻）。
- **重さ・フリーズの原因は live main loop pump 未設定**。Cyanide 本体は local Duo session 中に
  `remote_call_set_live_main_loop_pump(true, 25)` を呼び、SpringBoard の main run loop を 25ms スライスで回している
  （upstream `Cyanide/SettingsViewController.m` 7564–7590 の `settings_terminus_live_pump_refresh`。
  コメント: "The local Duo session traps SpringBoard's main thread. A session that stays open for a live tweak lets that thread run the main run loop between remote calls.
  ... would otherwise answer only in the hold limit's breaks (3 s in every 15)."）。
  実体は `RemoteCall.m` 976–981 → `krw_duo_general_set_live_pump(enabled, sliceMs)`（`duo_milestone.m` 13041）。
  我々の M1/M1.5 は pump を有効にしておらず、`remote-run-loop seconds=3` の hold/release だけだったため SpringBoard がほぼ固まり、
  端末が重くなって電源ボタン画面オフ → `TARGET_GONE` になった説明がつく。
- QuickLoader の `overlay-poc.js` v11 が軽かったのは、Cyanide が local Duo session で live pump を有効にしていたため。
- なお §15 の one-shot 化（1 操作ごとに Init → 操作 → 即 Stop）は引き続き有効であり、今回の変更でも 2a〜2f は
  init 直後に pump ON → 操作 → pump OFF → 即 Stop のまま。pump は「保持している短い間」だけ springboard を回すために使う。

### 16.2 実装（M1.5b）

`app/cyanide_minimal_bridge.m` / `app/cyanide_minimal.h` / `app/CyanideMinimalApp.swift` を変更（vendored Cyanide は無改変）。

- **init 直後の pump ON**: `KRECyanideStartRemoteSession()` 内で `TerminusDuoGeneralSessionStartWithLogger` が `started=1` を返した直後に
  `remote_call_set_live_main_loop_pump(true, 25)` を呼ぶ。`remote_call_duo_session_active()` が真・helper client でない local session なので有効。
  `[M1] live_main_loop_pump=on slice_ms=25 (remote_call_set_live_main_loop_pump(true,25) right after init; Cyanide live-pump behavior)` をログ。
  TaskRop fallback（Duo 非対応ターゲット）では pump は Duo 専用なので呼ばない（`live_pump=0`）。
- **stop 前の pump OFF**: `KRECyanideStopDuoSession()` の先頭で `remote_call_set_live_main_loop_pump(false, 25)` を呼び、
  `[M1] live_main_loop_pump=off requested slice_ms=25 before stop` をログしてから `TerminusDuoGeneralSessionStop()`。
  Cyanide も idle 時や live tweak 終了時は pump を OFF にする。
- **2a〜2f は従来どおり one-shot**: pump ON の短い window で 1 操作だけ実行し、pump OFF → 即 stop。画面の summary に
  `pump ON 25 ms → OFF before stop` を表示。`live_pump` フラグも返却 dict に追加。
- **2g（任意・pump 保持の軽さ確認用）を追加**:
  `KRECyanideMinimalOneShotHoldPump()` = Init → pump ON (25ms) → 20 秒保持（1 秒刻みで session active / SpringBoard pid alive を確認し、
  5 秒ごとに `[M1] LIVE_PUMP_HOLD t=5/20 active=1 remote_call_duo=1 springboard_pid=37 alive=1` をログ）→ pump OFF → 即 stop。
  20 秒間で `active=0` または `alive=0` になったら break。UI では 2a/2b PASS 後の任意チェックとして 2g を表示。
- **pump が実際に回った証拠**: vendored `RCDuoGeneralSessionLoop` は live pump のスライス実行回数を stop 時に
  `RC DUO GENERAL_PUMP slices=%llu early=%llu` として logger に出す。2b や 2g のログで `slices > 0` を確認できる
  （`early` は run loop が期待時間より早く返った回数）。`RC DUO GENERAL_RELEASE …` の 3 秒 release ループに頼らずに
  SpringBoard が軽く動くことが期待値。
- CI / Release: 既定は `macos-latest`（Xcode 26.6 / iOS 26.5 SDK）のまま、unsigned IPA、SHA256、artifact、Release `main-latest` 更新。
  arm64 ランナーの capacity queue が 15 分でキャンセルされる事象が発生したため、`workflow_dispatch` に `runner` 入力
  （既定 `macos-latest`、フォールバック `macos-15-intel`）を追加し、Release 更新条件に `workflow_dispatch` も含めた。
  Intel では `_tools/build_tweak.sh` が `brew install ldid`（OpenSSL ソースビルドで長時間）を試みず、
  既存の codesign フォールバックを即使用する。

### 16.3 実機確認手順（オーナー向け）

1. 新ビルドの `KRWTweakPOC.ipa` をインストール → 起動 → **1. Run Exploit** → `READY`。
2. **2a. Init → Stop (no remote call)** を 1 回押す。hold はほぼ 0 ms（pump ON 直後に pump OFF・stop）。
   - `[M1] live_main_loop_pump=on slice_ms=25` → `[M1] live_main_loop_pump=off requested` → `STOP begin` → `STOP done … duoActive=0 usedUp=1 requiresReboot=0`
     → `STOPPED … hold_released=1` を確認。
   - 画面 `INIT PASS — … STOPPED (pump ON 25 ms → OFF before stop; hold … ms … alive=1)`。
   - 60〜90 秒放置で `POST_STOP_CHECK +30s/+60s alive=1`、`TARGET_GONE` / `GENERAL_LOST` が無いこと、端末が重くならないこと。
   - `same-process REINIT probe … started=0 error=Close Cyanide and open it again before the next run` は仕様どおり。
3. アプリを force-quit → 再起動 → **1. Run Exploit** → `READY` → **2b. Init → getpid (1x) → Stop**。
   - `getpid=37 expected_pid=37 match=1 call_ok=1`、`STOP done … requiresReboot=0`、60 秒放置で `+30/+60 alive=1`。
     2b は操作直後に stop するため `RC DUO GENERAL_PUMP` が出ない場合がある（pump の実効確認は 2g で行う）。
4. 2a / 2b が PASS したら **2g. Init → live pump hold 20s → Stop** を 1 回（アプリを force-quit → 再起動 → Run Exploit 後）。
   - 20 秒間、端末が重くならないこと（pump 25ms スライスで SpringBoard が動くため）。ログに `LIVE_PUMP_HOLD t=5/20 … t=20/20 alive=1`、
     `RC DUO GENERAL_PUMP slices=… early=…`、その後の `STOP done` と `+30/+60 alive=1`。
   - もし 2g でも重い場合は無理に操作を続けず、ログの `GENERAL_PUMP slices/early` と `GENERAL_RELEASE` 行を共有する。
5. その後 2c → 2d → 2e → 2f を **1 テスト 1 アプリ起動**で順に確認（各回: force-quit → 再起動 → Run Exploit → 1 ボタン → stop 後 60 秒放置）。
6. 取得した `Documents/krw-engine.log`（同一内容 `Documents/krw-tweak-inject.log`）を共有する。

### 16.4 未検証項目

- 新ビルド実機での `remote_call_set_live_main_loop_pump(true, 25)` の効き（2g の `RC DUO GENERAL_PUMP slices > 0` と 20 秒保持で端末が重くならないか）。
- 2a（Init→即 Stop）、2b（getpid 1 回）の成否、stop 後 `requiresReboot=0`、`POST_STOP_CHECK +30/+60 alive=1`、再起動後の再 Init。
- 2c〜2f の各操作の成否と所要時間（pump 有効により `r_msg2_main` 多用時はスライス待ちが入るため、実際の hold_ms を確認）。
- pump ON 時の `RC DUO GENERAL_PUMP slices/early` の値と、`early` が多い場合に hold/release へ落ちないか（20 秒 2g で確認）。
- 次段: 2c〜2f PASS 後の dylib 注入（`malloc`+パス書込+`dlopen`+`dlerror`）を one-shot 方式で 1 操作にする。

---

## 17. M1.5c: 2c〜2f 一括 one-session 実行 + M2 Inject Tweak（Cyanide Duo general session 経由）

### 17.1 実機結果（057edfc）と今回の追加

- オーナー報告: **057edfc で 2a（Init → Stop only）と 2b（getpid 1x）が実機で PASS**。重さ・フリーズ・`TARGET_GONE` も出ず、pump を含む one-shot 化が効いた。
- 今回の追加:
  1. **2h: 「Run 2c–2f in ONE session」** ボタン — 1 回の Duo session で getpid → malloc/write/read/free → UIApplication.sharedApplication/windows/isKindOfClass: → UIView alloc/init/setTag:1337/tag/release → NSProcessInfo processInfo/processIdentifier を順に実行し、各ステップの戻り値をログ、最後に pump OFF → 即 stop。失敗しても stop は必ず実行。既存の個別ボタン 2c〜2f も残す。
  2. **M2: Inject Tweak（4 バリアント、one session）** ボタン — Cyanide の `terminus_sbx_escape()` で dylib を SpringBoard から読める場所へ配置した後、Duo general session を 1 回開き、adhoc → codesign-adhoc → entitled → unsigned の順に `dlopen(path, RTLD_NOW)` を試し、戻り値・試したパス・dlerror 全文をログ、最後に pump OFF → 即 stop。
- vendored Cyanide は引き続き無改変。krw-engine 側の KRW / runtime layout / Duo 実装 / `krw_sandbox` はコンパイル・リンクしていない（混成禁止を維持）。

### 17.2 2h: 2c〜2f 一括（1 セッション）の実装

- 新規 C API: `KRECyanideMinimalOneShotBatch2c2f()` / enum `KRECyanideOneShotStepBatch2c2f`。
- 共通 one-shot ドライバ（`KRECyanideRunOneShotWithContext`）の上で、init（Duo general session）→ `remote_call_set_live_main_loop_pump(true, 25)` → 次の 5 ステップを **同じセッション内で順に実行** → pump OFF → 即 `TerminusDuoGeneralSessionStop()`:
  1. `getpid`: `do_remote_call_stable(5, "getpid", …)`、期待 pid（`krw_duo_general_session_pid()` = SpringBoard）と一致確認。
  2. `malloc(0x40)` → `remote_write`（0x5a×0x40）→ `remote_read` → memcmp → `free`。
  3. `r_class("UIApplication")` → `r_msg2_main(sharedApplication)` → `r_msg2_main(windows)` → `r_msg2_main(count)` → `r_msg2_main(isKindOfClass: NSArray)` → `r_msg2_main(firstObject)` → `r_msg2_main(first isKindOfClass: UIWindow)`。
  4. `r_class("UIView")` → `r_msg2_main(alloc)` → `r_msg2_main(init)` → `r_msg2_main(setTag: 1337)` → `r_msg2(tag)` == 1337 → **`r_msg2_main(release)`**（main thread で release）。
  5. `r_class("NSProcessInfo")` → `r_msg2(processInfo)` → `r_msg2(processIdentifier)` が SpringBoard pid と一致。
- 各ステップは前のステップが失敗しても可能な範囲で続行し、`[M1] batch step=N/5 <name> ok=… detail=…` を必ずログする。
  `op_detail` には `batch getpid=… memory=… app_windows=… view_setTag=… processInfo=…` の要約を入れ、画面の status にも表示。
  init 失敗時は操作を実行せず、Duo path なら防御的に stop を呼ぶ。stop 後に `+30s/+60s POST_STOP_CHECK` と同一プロセス再 Init probe（想定拒否）も従来どおり実行。
- 個別ボタン 2d / 2e も同じ拡張（2d は `isKindOfClass:` チェック、2e は main thread での `release_ok`）を含む。

### 17.3 M2: Inject Tweak（Cyanide Duo general session 経由）の実装

新規 C API: `KRECyanideMinimalInjectTweakAllVariants()` / enum `KRECyanideOneShotStepInjectTweak`。

**1) 配置（session を開く前）** — `KRECyanidePrepareInjectPayloads()`

- まず vendored Cyanide の **`terminus_sbx_escape()`**（`vendor/cyanide/Cyanide/kexploit/terminus_sbx.{h,m}`、無改変）を呼ぶ。
  これは Cyanide 自身の `terminus_backend_*` KRW（kread/kwrite64_exact 等、Cyanide の kutils/offsets/MTE 処理そのまま）と
  `sandbox_extension_issue_file/consume` を使って "/" と "/private/var" の read-write sandbox extension token を取得する。
  Cyanide の token キャッシュ（NSUserDefaults `TerminusRootFileTokens`）もそのまま利用。ログ: `[M2] terminus_sbx_escape=… is_escaped=… ms=… error=…`、`[SBX-T] …`。
  **旧 krw-engine の `krw_sandbox.{h,m}` / `KRESandboxEscape` は使用しない**（未コンパイルのまま）。
- アプリ bundle の `Krwtweak/Krwtweak-{adhoc,codesign-adhoc,entitled,unsigned}.dylib` を 4 つとも、可能な候補ディレクトリへコピー（chmod 0644、readable 確認）:
  `/private/var/tmp/krwtweak-poc/`（第一候補）、`/private/var/mobile/Media/krwtweak-poc/`、`<app Documents>/krwtweak/`、
  `/private/var/mobile/Library/Caches/krwtweak-poc/`。
  各バリアント/ディレクトリの配置成否を `[M2] placed variant=… [label] -> path readable=1` / `[M2] placement failed …` でログ。
- 配置は **Duo session を開く前** に完了させる（sandbox escape の KRW 操作と、SpringBoard を park した session を重ねないため。session の hold 時間も dlopen 試行だけに短縮される）。
  配置先が 1 つも得られなかった場合は session を開かずに abort（`usedUp` を消費しない）。

**2) dlopen 試行（1 回の Duo general session 内）** — `KRECyanideRunInjectTweakOp()`

- `KRECyanideStartRemoteSession()` で Duo general session を開き、直後に `remote_call_set_live_main_loop_pump(true, 25)`。
- バリアント順は **adhoc → codesign-adhoc → entitled → unsigned**。各バリアントについて、配置済みパスを第一候補（`/private/var/tmp`）から順に試す。
- パスごとに `KRECyanideAttemptDlopenPath()`（旧 `KRECyanideDlopenPath` と同じ Cyanide `remote_objc` 手順を Duo session 用に移植）:
  1. `r_dlsym_call(R_TIMEOUT, "dlerror", …)` で stale dlerror をクリア。
  2. `r_dlsym_call(R_TIMEOUT, "malloc", length, …)` でターゲット内にパス文字列バッファを確保。
  3. `remote_write(remoteString, cpath, length)` → `remote_read` で内容一致を readback 確認（mismatch は失敗扱い、read 不能はログのみで継続）。
  4. **`r_dlsym_call(10, "dlopen", remoteString, 2 /* RTLD_NOW */, …)`** を呼ぶ。
     `r_dlsym_call` は Cyanide `remote_objc.m` の `r_call_stable` → `do_remote_call_stable` の Duo 分岐 → `krw_duo_general_call_name` →
     session loop の `dlsym(RTLD_DEFAULT,"dlopen")` + shared-cache slide 変換 → `RCDuoRemoteDispatch` の実績経路。
     `r_last_call_ok()` と戻り値 handle を `[M2] dlopen(path, RTLD_NOW) variant=… call_ok=… return=0x…` でログ。
  5. `call_ok=1 && handle!=0` なら **SUCCESS**（`record[@"success"]=YES`, `handle`）。`[M2] dlopen SUCCESS variant=… path=… handle=… (Krwtweak constructor should run; check KRW-TWEAK 56x56 window)` をログし、そのバリアントで打ち切り。
  6. 失敗なら `r_dlsym_call("dlerror")` のポインタを取得し、`remote_read_string`（失敗時は 64 バイトずつ `remote_read` フォールバック）で **dlerror 全文** を回収（最大 2047 バイト）。
     `[M2] dlerror ptr=… len=… -> <全文>`、分類（`path_or_image_missing` / `code_signature` / `library_validation` / `sandbox_or_permission_denied` / `dyld_load_failure` / `other`）とともに
     `[M2] dlopen FAILED variant=… path=… classification=… dlerror=…` をログ。
  7. 最後に `r_dlsym_call("free", remoteString)` でバッファ解放。
- 全バリアント失敗時は `[M2] variant <name> failed on all placed paths` を各バリアントにログし、結果を返す。
- すべて終わったら `remote_call_set_live_main_loop_pump(false, 25)` → 即 `TerminusDuoGeneralSessionStop()`（成功・失敗に関わらず必ず実行）。
  `hold_ms`、`STOP done …`、`POST_STOP_CHECK +30s/+60s alive=1`、同一プロセス再 Init 拒否 probe も従来どおりログ。
- 結果 dict には `inject_success` / `inject_variant` / `inject_handle` / `inject_attempts`（各試行の path, variant, label, dlopen_ret, call_ok, dlerror, classification, success）を含める。

**3) ペイロード（既存の `tweak/Krwtweak.m`、無改変ではなく前段の成果物）**

- CI が 4 バリアント `Krwtweak-{unsigned,adhoc,codesign-adhoc,entitled}.dylib` をビルドし、`KRWEngine.app/Krwtweak/` に同梱。
- `dlopen` 成功でコンストラクタが SpringBoard 内で実行され、56×56 の緑ウィンドウ（`KRW-TWEAK` + 1 秒カウンタ、y=130, windowLevel 1000002）を前景 UIWindowScene に作成する。
  ログは `/private/var/tmp/krw-tweak.log`（フォールバック `/var/mobile/krw-tweak.log`, `/var/mobile/Media/krw-tweak.log`, SpringBoard tmp）と NSLog。
- 対象は SpringBoard のみ。ゲームプロセスには一切注入しない。

### 17.4 実機確認手順（オーナー向け）

1. 新ビルドの `KRWTweakPOC.ipa` をインストール → 起動 → **1. Run Exploit** → `READY`。
2. **2h. Run 2c–2f in ONE session** を 1 回押す（1 アプリ起動 1 テスト）。
   - 期待: 画面 `INIT PASS — 2c–2f batch …: batch getpid=1 memory=1 app_windows=1 view_setTag=1 processInfo=1 … — STOPPED (pump ON 25 ms → OFF before stop; hold … ms … alive=1)`。
   - ログに `[M1] batch step=1/5 getpid ok=1 …` 〜 `5/5 NSProcessInfo processIdentifier ok=1 …`、`STOP done … usedUp=1 requiresReboot=0`、`POST_STOP_CHECK +30s/+60s alive=1`。
   - 失敗したステップがあっても stop は実行されている（`STOPPED` 行を確認）。詳細を共有。
3. アプリを force-quit → 再起動 → Run Exploit → READY → **M2. Inject Tweak (4 variants, one session)** を 1 回押す。
   - ログ順序: `[M2] payload prepare begin` → `[SBX-T] …` / `[M2] terminus_sbx_escape=… is_escaped=…` → `[M2] placed variant=…` × 各バリアント → `[M2] payload prepare done` → `[M2] === ONE-SHOT begin: step=inject-tweak-all-variants` → `live_main_loop_pump=on` → `[M2] === variant adhoc …` → `dlerror(clear)` → `malloc` → path readback → `dlopen(path, RTLD_NOW) … return=0x…`（失敗なら `dlerror ptr=… -> 全文` と `classification=…`）→ 次バリアント … → `live_main_loop_pump=off` → `STOP` → `POST_STOP_CHECK`。
   - いずれかのバリアントで `dlopen SUCCESS` が出たら、ホーム画面/他アプリ上に **KRW-TWEAK 56×56 窓（1 秒カウンタ）** が出るか確認。
   - `Documents/krw-engine.log`（および成功時は `/private/var/tmp/krw-tweak.log`）を共有する。

### 17.5 未検証項目

- 新ビルド実機での **2h（2c〜2f 一括）** の各ステップ成否、特に `r_msg2_main` 多用時の所要時間と `hold_ms`、UIView `release_ok`、`isKindOfClass:` の戻り値。
- **M2 配置**: 本アプリ（LiveContainer 内）で Cyanide `terminus_sbx_escape()` が成功するか、`/private/var/tmp/krwtweak-poc` 等へのコピーが readable=1 になるか、SpringBoard から実際に読めるパスはどれか。
- **M2 dlopen**: 4 バリアントのうちどれが `dlopen(path, RTLD_NOW)` に成功するか（未署名/adhoc/codesign-adhoc/entitled のコード署名・library validation 判定）、失敗時の dlerror 全文と分類。
- `dlopen` 成功後に Krwtweak コンストラクタが走り、56×56 窓と 1 秒カウンタが表示されるか、`/private/var/tmp/krw-tweak.log` に dylib 側ログが書けるか（SpringBoard の sandbox 依存）。
- dlopen 後に SpringBoard が安定しているか（2h と同様に stop 後 +30/+60 秒の alive、重さ・フリーズ・respring の有無）。
- `terminus_sbx_escape()` の token キャッシュが 2 回目以降のアプリ起動で有効に使えるか。

### 17.6 次段（dlopen の結果に応じた手順）

- 全バリアントが `code_signature` / `library_validation` で失敗する場合: `entitled` の entitlements（platform-application / no-sandbox / get-task-allow / run-unsigned-code / skip-library-validation）や `codesign-adhoc`/`adhoc` の付け方、SpringBoard 側の AMFI 制約をログから切り分ける。必要なら P_PLATFORM 相当の検討（ただし krw-engine 混成は禁止、Cyanide 側 KRW で完結）。
- `sandbox_or_permission_denied` の場合: 配置ディレクトリ（`/private/var/tmp` の 1777、`/private/var/mobile/Media`、`/private/var/mobile/Library/Caches`）とコンテナ権限を確認し、Cyanide の `terminus_sbx_grant_path` / 候補ディレクトリ追加で対応。
- `dyld_load_failure` の場合: アーキテクチャ（arm64e）・install_name・ビルド SDK・依存フレームワークを確認。
- `dlopen` 成功後は QuickLoader 相当の overlay-poc.js v11 相当（既存 old `cyanide_bridge.m` のネイティブ移植コードは未コンパイルで残っている）や、`Krwtweak` の UI を目的の HUD/注入対象へ拡張する。

---

## 18. Hosted Window Test: 自アプリ UIWindow を SpringBoard 内から SBSAccessibilityWindowHostingController でホスト（Cyanide-wholesale / Duo RemoteCall）

### 18.1 目的と経路

- 背景: Cyanide beta-7 の Duo general session + remote_objc で SpringBoard 内の `objc_msgSend` は通る（M1/M2 ビルド、live pump 25ms で軽い）。一方 dylib の `dlopen` は AMFI に拒否され（`mapping process is a platform binary, but mapped file is not`）、entitlement 借用（cs_blob/OSEntitlements パッチ）は PoC の probe で panic 中（別ワーカーが修正中）。
- 近道: **自アプリ側で `UIWindow` を描画して `_contextId` を取り、SpringBoard の中から `SBSAccessibilityWindowHostingController -registerWindowWithContextID:atLevel:` を呼ぶ**。呼び出し元が SpringBoard（platform 権限あり）になるので、自アプリに `com.apple.springboard.accessibility-window-hosting` entitlement がなくても通る可能性がある。窓の描画は自アプリプロセス側（60fps、RemoteCall 不要、WKWebView/HTML へ拡張可能）。今回の最小検証 UI はラベル + 1 秒カウンタ + 背景 keep-alive オーディオ。
- 参照実装: TrollSpeed（Lessica）`sources/HUDMainApplicationDelegate.mm`（`SBSAccessibilityWindowHostingController` を alloc/init、`unsigned int _contextId = [window _contextId]`、`double windowLevel = 10000010.0`、NSInvocation で `registerWindowWithContextID:atLevel:`）、`sources/HUDMainWindow.mm`（`+_isSystemWindow YES`、`-_isWindowServerHostingManaged NO`、`-_ignoresHitTest`、`-_isSecure`/`-_shouldCreateContextAsSecure`）、`headers/UIWindow+Private.h`（`- (unsigned int)_contextId;`）、`headers/SBSAccessibilityWindowHostingController.h`。
- 動作原理の裏付け（iOS 18.2 のリバース済み実装 `EthanArbuckle/iPhone17-1_18.2_22C152_Restore` より。iOS 27.2.1 実機では未確認）:
  - `SBSAccessibilityWindowHostingController` は `SpringBoardServices.framework` のクライアント側ラッパ。`init` で serial dispatch queue を作り、`registerWindowWithContextID:atLevel:` は `dispatch_sync` で BSServiceConnection を（初回に）作成・activate し、`remoteTarget` へ one-way の `registerWindowWithContextID:atLevel:` を送る。
  - サーバは SpringBoard 内の `SBAccessibilityWindowHostingControllerServer`。`[[FBServiceClientAuthenticator alloc] initWithEntitlement:@"com.apple.springboard.accessibility-window-hosting"]` で audit token を認証するが、`FBServiceClientAuthenticator` の実装は **クライアント pid == 自プロセス pid の場合 entitlement 検査をスキップ**する（`v17 == getpid()` → 成功）。SpringBoard 内から呼ぶ本経路では SpringBoard 自身がクライアントになるため、この same-process 例外で認証を通過する見込み。iOS 17 の SpringBoard の entitlements dump には当該キーが見当たらないため、この例外が効いていることが前提。
  - サーバは `_beginHostingWindowWithContextID:atLevel:` で `FBSceneManager createSceneWithDefinition:` により scene を作成し、`FBSSceneContext initWithCAContextID:level:` を `attachSceneContext:` する（level は引数の double、負なら 0 に丸める）。`[FBSceneManager mainConfiguration]` の display bounds を frame に使うため、こちらの UIWindow は**フルスクリーン**（クリア背景 + 左上に 140×140 緑パネル）にしてある。
  - クライアント側 controller は SpringBoard 内に **あえて leak（+1 のまま保持）**する。controller が dealloc されると BSServiceConnection が invalidate され、サーバが `_handleDisconnectForServiceConnection:` でその接続の全ホスト context を `_endHostingWindowWithContextID:` してしまうため。保持した controller の `unregisterWindowWithContextID:` で明示解除できる（keep-session モードの Stop で使用）。
  - 登録は one-way なので、`invoke` が成功してもサーバ側で認証拒否・scene 作成失敗が起きた場合は自アプリのログにはエラーとして現れない。パネルが出ない場合は `[hosted] op result ok=1` でも SpringBoard 側で拒否された可能性がある（§18.4）。
- 混成禁止の維持: krw-engine 側の RemoteCall / KRW / layout 実装は不使用。vendored Cyanide beta-7 の `remote_objc`（無改変）と既存の `TerminusDuoGeneralSessionStartWithLogger` + `remote_call_set_live_main_loop_pump(true, 25)` のみを使う。旧 08e136c の TaskRop 経路も不使用（既存の非 Duo ターゲット向け TaskRop fallback はそのまま）。

### 18.2 実装

**1) ローカル窓: `app/krw_hosted_window.{h,m}`（新規、app target に追加）**

- `KRWHostedTestWindow : UIWindow` — TrollSpeed と同じプライベート上書き:
  - `+ (BOOL)_isSystemWindow { return YES; }`
  - `- (BOOL)_isWindowServerHostingManaged { return NO; }` — 自アプリの WindowServer scene ではなく、外部（SpringBoard）でホストできる独自 CAContext を得るため。
  - `- (BOOL)_ignoresHitTest { return YES; }` — タッチ透過（フルスクリーン窓でも Stop ボタンやゲーム操作を奪わない）。
  - `_isSecure` / `_shouldCreateContextAsSecure` は**上書きしない**。TrollSpeed は両方 YES で `com.apple.QuartzCore.secure-mode` を持っているが、本アプリには entitlement がないので通常の non-secure context にする。
- `KRWHostedWindowShow()`（main thread 必須）:
  1. `UIApplication.sharedApplication.connectedScenes` から foreground active の `UIWindowScene` を選択（全 scene の class/activation をログ）。無ければ失敗をログして 0 を返す。
  2. 既存の key window を記憶。`[[KRWHostedTestWindow alloc] initWithWindowScene:scene]`、`frame = scene.coordinateSpace.bounds`（空なら `UIScreen.mainScreen.bounds`）、`windowLevel = 10000010.0`、`backgroundColor = clearColor`、`opaque = NO`。
  3. `UIViewController` を root にし（clear、`userInteractionEnabled = NO`）、左上 `(12, 96)` に 140×140 の明るい緑パネル（`RGB(0.28, 0.95, 0.36)`、cornerRadius 14）を追加。`UILabel "KRW HOSTED #0"`（monospacedDigit bold 17、1 行、縮小可）と小さい status ラベル（monospaced 10、最大 4 行）。
  4. `hidden = NO` → `makeKeyAndVisible`。`respondsToSelector:@selector(_contextId)` を確認し、IMP を `unsigned int (*)(id, SEL)` にキャストして `-[UIWindow _contextId]` を取得（0 なら 2 回目を試し、さらに 0.25 秒後に retry をログ）。`[hosted] local step3 … _contextId=0x…` を記録。
  5. 1 秒 `NSTimer`（`repeats:YES`、`NSRunLoopCommonModes`）で `gTickCount++`、ラベルを `KRW HOSTED #N` に更新し、毎秒 `[hosted] tick #N app_state=…(active/inactive/background) window_hidden=… ctx=0x… bg_time_remaining=…` を fsync ログへ出す（＝ビジュアルの #N が止まってもプロセスの main run loop が生きているかをログで切り分けられる）。
  6. `KRWHostedWindowSummary()`（visible/hidden/ctx/ticks/level/app_state）をアプリ UI とログに表示。`KRWHostedWindowSetStatus()` でパネル内 status を更新（登録結果・ticks）。
- `KRWHostedWindowHide()`（Stop）: timer invalidate、`hidden = YES`、status 更新、記憶した前の key window を `makeKeyWindow` で復元。`[hosted] local hide: …` / `local hide done: hidden=1 timer=off tick_count=… (window object kept alive; CAContext not destroyed)` をログ。CAContext を破棄しないので「SpringBoard 側 unregister なしでもローカル非表示だけで消えるか」を確認できる。

**2) SpringBoard 側登録: `app/cyanide_minimal_bridge.{h,m}`**

- 新規 C API:
  - `KRECyanideMinimalHostedWindowRegister(unsigned int contextId, BOOL keepSessionAlive)`
  - `KRECyanideMinimalHostedWindowStopSession(void)`
  - enum `KRECyanideOneShotStepHostedWindow`（step 名 `hosted-window-register`）、共通ドライバ `KRECyanideRunOneShotWithContext(step, injectVariants, hostedContextId, hostedKeepSession)` に引数追加。既存の 2a〜2h / M2 は `(0, NO)` を渡すだけで挙動不変。
- `KRECyanideRunHostedRegisterOp()`（すべて `[hosted]` ログ）:
  1. **class lookup** `KRECyanideHostedLookupClass("SBSAccessibilityWindowHostingController")`:
     `r_class` → 0 なら `r_alloc_str` + `r_dlsym_call(R_TIMEOUT, "objc_getClass", …)` → 0 なら `r_alloc_str("/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices")` + `r_dlsym_call(10, "dlopen", …, 2 /*RTLD_NOW*/)` の後ふたたび `objc_getClass`。各試行の戻り値と `call_ok` をログ。
  2. `alloc = r_msg2(ctrlCls, "alloc")`、`ctrl = r_msg2(alloc, "init")`（alloc/init の各 `call_ok` をログ）。controller は解放せず保持。
  3. `r_responds(ctrl, "registerWindowWithContextID:atLevel:")` と `r_responds(ctrl, "unregisterWindowWithContextID:")` を確認・ログ。
  4. `sel = r_sel("registerWindowWithContextID:atLevel:")`。
  5. `sig = r_msg2(ctrl, "methodSignatureForSelector:", sel)`。0/失敗なら `NSMethodSignature` クラスに `signatureWithObjCTypes:"v@:Id"` をフォールバック（`sig_source` をログ）。`numberOfArguments`（期待 4）と `methodReturnLength`（期待 0）をログ。signature は retain し、retain に成功した場合のみ最後に release。
  6. `invCls = r_class("NSInvocation")`、`inv = r_msg2(invCls, "invocationWithMethodSignature:", sig)`（retain、`inv_retain` をログ）。
  7. SpringBoard 内メモリ: `r_dlsym_call(R_TIMEOUT, "calloc", 1, 16, …)` を 2 回呼び `ctx_buf` / `level_buf` を確保。`ctxBits = (uint64_t)contextId`（リトルエンディアンで下位 32bit が unsigned int 引数、8 バイト zero-extended）、`levelBits = bit pattern of double 10000010.0 = 0x416312d140000000`。`remote_write` で各 8 バイトを書き、`remote_read` で readback が一致するか確認（`ctx_match=1 level_match=1`）。
  8. `setTarget:`（ctrl）、`setSelector:`（sel）、`setArgument:atIndex:`（`ctx_buf`, 2）と（`level_buf`, 3）を `r_msg2` で設定し、各 `r_last_call_ok()` を記録。double は FP レジスタ渡しのため `r_msg2` の x 引数では渡せず、TrollSpeed と同じく NSInvocation + setArgument ポインタ方式にしている。
  9. **invoke**: `r_msg2_main(inv, "invoke")` で SpringBoard main thread 上で `-[NSInvocation invoke]` を実行し、`r_last_main_ok()` / `r_last_main_sent()` をログ。`main_ok=0` なら `r_msg2(inv, "invoke")` を off-main フォールバックとして 1 回試す（`invoke_main_sent` もログし、二重実行の可能性を記録）。invoke 後に arg buffer を再読出し。
  10. cleanup: `r_dlsym_call("free", bufCtx/bufLevel)`、retain 済みの invocation / signature を release（buffer → inv → sig の順）。controller は保持したまま。最後に `[hosted] op result ok=… detail=…` を出す。
- **既定（keepSessionAlive=NO）**: 登録 op の後、既存ドライバどおり `remote_call_set_live_main_loop_pump(false, 25)` → `TerminusDuoGeneralSessionStop()` → `KRECyanideLogSessionState` → 同一プロセス再 Init probe（想定拒否） → `POST_STOP_CHECK +30s/+60s`。hold 時間・stop 時間・alive・usedUp・requiresReboot をログ。
- **keep-session（keepSessionAlive=YES かつ op 成功）**: 停止せず live pump ON 25ms のまま session を維持（`[hosted] KEEP SESSION …`, `[hosted] SESSION HELD … usedUp=0(pending stop)`）。`ok` は init/op 成功で 1、`session_held=YES`、`stop_ok=YES`（未停止）。再 Init probe と POST_STOP_CHECK は Stop 時まで遅延。op 失敗時は通常どおり即 stop。
- **Stop（`KRECyanideMinimalHostedWindowStopSession()`）**: アクティブな Duo session が無ければ no-op を返す。あれば、保存済み `gKRWHostedCtrl` / `gKRWHostedContextId` / `gKRWHostedCtrlPID` を確認し、現在の remote pid と一致しかつ `unregisterWindowWithContextID:` に応答する場合だけ `r_msg2(ctrl, "unregisterWindowWithContextID:", contextId)` を呼ぶ（`call_ok` をログ）。その後に pump OFF → `TerminusDuoGeneralSessionStop()` → 状態ログ → 再 Init probe → `POST_STOP_CHECK`（step 名 `hosted-window-keep-stop`）。保存 state をクリア。注意: session が inactive なら controller ポインタは使わずスキップ（SpringBoard が respring した場合の dangling 回避）。
- 結果 dict には既存キー（ok / init_ok / path / op_ran / op_ok / op_detail / stop_ok / hold_ms / init_ms / stop_ms / session_pid / alive / used_up / requires_reboot / reinit_* / error / live_pump）に加えて、`session_held`, `hosted_context_id`, `hosted_cls_found`, `hosted_ctrl`, `hosted_ctrl_cls`, `hosted_register_ok`, `hosted_invoke_ok`, `hosted_invoke_main_ok`, `hosted_invoke_main_sent`, `hosted_invoke_offmain_ok`, `hosted_invoke_mode`, `hosted_sig_from_fallback`, `hosted_nargs`, `hosted_retlen`, `hosted_unregister_supported` を追加。StopSession は `session_was_active`, `unregister_attempted`, `unregister_ok`, `stop_ok`, `stop_ms`, `springboard_pid`, `springboard_alive_after_stop`, `used_up`, `requires_reboot`, `reinit_*` を返す。

**3) アプリ UI / keep-alive: `app/CyanideMinimalApp.swift`**

- 新しいセクションを READY 直下に配置: **Hosted Window Test** ボタン（緑）、**Stop** ボタン（赤）、**Keep Duo session alive after register (pump ON 25 ms; Stop unregisters + stops)** トグル（既定 OFF）、`ctx=0x… held=… audio=… | KRWHostedWindowSummary()` の状態行。既存の one-shot ボタン群（2a–2h, M2）は `DisclosureGroup`（既定閉）に折りたたみ、機能・ロジックは不変（`hostedSessionHeld` 中は押せないガードを追加）。
- `runHostedWindowTest()`: ガード（busy / exploitReady / sessionConsumed / hostedSessionHeld / hostedWindowVisible）→ `startAudioKeepAlive()` → main thread で `KRWHostedWindowShow()` → contextId が 0 なら中断（session を開かない）→ `KRWHostedWindowSetStatus("ctx 0x…\nregistering…")` → workQueue で `KRECyanideMinimalHostedWindowRegister(ctx, keep)` → main で結果を status / パネル / model に反映（`hostedSessionHeld`, `sessionConsumed`）。画面 status は成功・失敗・keep-session・stop 失敗を区別し、invoke モード・ctrl ポインタ・unregister 対応・alive・再 Init 拒否・session 消費を表示。
- `stopHostedWindow()`: main thread で `KRWHostedWindowHide()` → ローカル非表示・timer 停止・ticks をログ。keep-session だった場合は workQueue で `KRECyanideMinimalHostedWindowStopSession()` を呼び、`STOP OK … unregister attempted=… ok=… pump OFF + stop … ms alive=…` を表示。one-shot モードだった場合は「local hide only; SpringBoard-side unregister は session 消費済みで未実行」と表示。
- **silent audio keep-alive**: `AVAudioSession` を `.playback` / `.default` / `.mixWithOthers` で active にし、無音 1 秒 WAV（44.1kHz mono 16bit、既存 `EngineModel.swift` と同一の生成コード）を `AVAudioPlayer`（`numberOfLoops = -1`, `volume = 0.0`）で再生。`info.plist` の `UIBackgroundModes audio` は既存。開始結果・失敗理由を `[keepalive]` でログ。Stop 後も audio は止めず、force-quit までプロセスを維持する（Stop 後に背景でホスト窓が消えるかを観察できるようにするため）。
- **scenePhase ログ**: `.onChange(of: scenePhase)` → `[hosted] scene_phase=active/inactive/background app_state=… bg_time_remaining=… audio_keepalive=… audio_playing=… session_held=… window=…` を fsync ログへ。`.active` / `.background` で `player.play()` を再開（止まっていた場合）。

**4) ログとビルド**

- すべての新規ログは `KRECyanideMinimalLogLine` 経由（`open(O_APPEND)` + `write(2)` + `fsync(2)` を `Documents/krw-engine.log` と `Documents/krw-tweak-inject.log` に即時実行し、stderr と画面ログビューにもミラー）。1 秒 tick も同様に fsync される。
- `_tools/gen_xcodeproj.py` に `krw_hosted_window.h/.m` を追加して `KRWEngine.xcodeproj/project.pbxproj` を再生成（`validate_project.py` で未定義 ID・欠落ファイルなしを確認）。
- CI（`.github/workflows/build.yml`）: pushes to `shafuneko/bobtail` でもビルドし、テスト用 Release タグ **`hosted-cyanide-latest`**（assets: `KRWTweakPOC.ipa`, `.sha256`, `tweak-dylibs.sha256`, 4 dylib variants）を更新する。main への push は従来どおり `main-latest`。workflow_dispatch で `runner=macos-15-intel` フォールバックも既存どおり。
- vendored Cyanide（`vendor/cyanide/Cyanide/**`）は今回も無改変。旧 krw-engine ファイル（`app/EngineModel.swift` 等）は未コンパイルのまま。

### 18.3 実機確認手順（オーナー向け）

1. Release **`hosted-cyanide-latest`**（または main 統合後の `main-latest`）から `KRWTweakPOC.ipa` を取得して署名・インストール。
2. 起動 → **1. Run Exploit** → `READY — KRW ready`。
3. **Keep トグル OFF** のまま **Hosted Window Test** を押す。
   - 画面 status 期待値: `HOSTED REGISTERED (ctx=0x…, invoke=main, ctrl=0x…, unregister_supported=1) — Duo session stopped immediately (pump OFF; hold … ms, stop … ms, springboard_pid=… alive=1). Look for the green KRW HOSTED #N panel; … Duo session consumed (1 per app launch) …`
   - ログ期待値（抜粋）: `[keepalive] enabled: UIBackgroundModes audio …` → `[ui] Hosted Window Test pressed: keep_session=0 …` → `[hosted] local step1 main_thread=1 app_state=0(active) connected_scenes=1 …` → `step2 scene=UIWindowScene activation=2 bounds=@(0,0 …) previous_key_window=…` → `local step3 window=KRWHostedTestWindow frame=… window_level=10000010.0 hidden=0 key=1 responds_contextId=1 _contextId=0x… panel=@(12,96 140x140) panel_color=bright_green` → `step4 timer=on interval=1.0s(common_modes) …` → `[ui] Hosted Window Test local window: contextId=0x…` → `[M1] … TerminusDuoGeneralSessionStart=1 … live_main_loop_pump=on slice_ms=25` → `[hosted] class lookup r_class("SBSAccessibilityWindowHostingController")=0x… call_ok=1` → `op step2 ctrl_cls=0x… alloc=0x… call_ok=1` → `step3 ctrl=0x… init_ok=1` → `step4 responds registerWindowWithContextID:atLevel:=1 unregisterWindowWithContextID:=1` → `step5 selector=0x… ok=1` → `step6 methodSignatureForSelector -> 0x… call_ok=1` → `step6c sig=0x… sig_source=methodSignatureForSelector retain=0x… retain_ok=1` → `step6d sig numberOfArguments=4 call_ok=1 methodReturnLength=0 call_ok=1 (expect 4 / 0 for v@:Id)` → `step7 NSInvocation=0x… call_ok=1` → `step7b invocationWithMethodSignature -> 0x… call_ok=1` → `step7c inv=0x… retain_ok=1` → `step8 calloc ctx_buf=0x… call_ok=1` / `calloc level_buf=0x… call_ok=1` → `step8b arg buffers ctx_bits=0x00000000XXXXXXXX level_bits=0x416312d140000000 write_ctx=1 write_level=1 read_ctx=1 … ctx_match=1 … level_match=1` → `step9 NSInvocation setup ctrl=0x… setTarget_ok=1 setSelector_ok=1 setArgument_ctx_index2_ok=1 setArgument_level_index3_ok=1` → `step10 invoke via r_msg2_main(inv, "invoke") main_ok=1 main_sent=1` → `step11 after invoke arg buffers …` → `op cleanup free(ctx_buf=0x…) call_ok=1` → `free(level_buf=0x…) call_ok=1` → `release(inv=0x…) call_ok=1` → `release(sig=0x…) call_ok=1` → `[hosted] op result ok=1 detail=ctx=0x… cls_found=1 ctrl_cls=0x… ctrl=0x… sig_source=methodSignatureForSelector nargs=4 retlen=0 invoke_mode=main invoke_ok=1 invoke_main_ok=1 invoke_main_sent=1 invoke_offmain_tried=0 invoke_offmain_ok=0 unregister_supported=1 registered=1` → `live_main_loop_pump=off requested` → `STOP done … usedUp=1 requiresReboot=0` → `[hosted] === Hosted Window Test end: ok=1 …` → `POST_STOP_CHECK +30s/+60s … alive=1`。その間に `[hosted] tick #1 app_state=0(active) window_hidden=0 ctx=0x…` が毎秒出る。
   - 画面確認: 左上に 140×140 の明るい緑パネル、`KRW HOSTED #N` の #N が毎秒増える、status 行に `ctx 0x… / REG OK (main) / session stopped / ticks …`。パネルが出れば SpringBoard が自アプリの CAContext をホストできている。
4. **Home に戻る / 他アプリ（ゲーム等）を前面にする**。パネルが他アプリの上に残るか、#N が毎秒増え続けるかを確認。ログでは `[hosted] scene_phase=background app_state=2 … audio_playing=1 window=…` と `[hosted] tick #N app_state=2(background) window_hidden=0 ctx=0x… bg_time_remaining=…` が続くかを確認（tick ログは続くのに #N が止まるなら、プロセスは生きているが CoreAnimation の描画が止まったケース）。
5. アプリに戻り **Stop** を押す。ログ: `[ui] Stop Hosted Window pressed: window_visible=1 session_held=0 …` → `[hosted] local hide: ctx=0x… tick_count=… was_hidden=0 app_state=0(active)` → `[hosted] local hide: previous key window restored` → `local hide done: hidden=1 timer=off tick_count=… (window object kept alive; CAContext not destroyed)`。画面からホスト窓が消えるか確認。one-shot モードでは SpringBoard 側 unregister は未実行（session 消費済みのため）。消えない場合は下記 keep-session モードで確認。
6. **Keep-session モード**（任意・Stop の unregister 検証）: force-quit → 再起動 → Run Exploit → READY → トグル ON → **Hosted Window Test**。
   - ログ: `[ui] Hosted Window Test pressed: keep_session=1` → … → `[hosted] op result ok=1 … registered=1` → `[hosted] KEEP SESSION: step=hosted-window-register keep_session=1 op_ok=1 -> pump stays ON slice_ms=25 and Duo session stays ACTIVE (not stopped yet) …` → `[hosted] SESSION HELD … springboard_pid=… alive=1 usedUp=0(pending stop) requiresReboot=0 active=1`。画面 status は `SESSION HELD` を表示。
   - Home / 他アプリでパネル・#N・端末の軽さを確認（live pump ON 中の負荷確認）。**force-quit せず、必ずアプリに戻って Stop を押す**。
   - Stop ログ: `[ui] Stop Hosted Window pressed: window_visible=1 session_held=1 …` → `[hosted] local hide …` → `[hosted] stop session: unregisterWindowWithContextID(0x…) ctrl=0x… call_ok=1`（応答しない場合は `does not respond` ログ） → `live_main_loop_pump=off requested` → `STOP done … usedUp=1 requiresReboot=0` → `post-stop session state …` → `[hosted] stop session done: unregister_attempted=1 unregister_ok=1 stop_ok=1 … alive_after_stop=1 usedUp=1 requiresReboot=0` → 同一プロセス再 Init 拒否 → `[hosted] POST_STOP_CHECK scheduled +30s/+60s …`。画面 status は `STOP OK — local window hidden … unregister attempted=1 ok=1, pump OFF + stop … ms, springboard_pid=… alive=1 …`。
7. live pump ON 中（keep-session）と Stop 後の端末の軽さ、重さ・フリーズ・respring の有無、`TARGET_GONE` の有無を記録。再テストは force-quit → 再起動（1 アプリ起動 1 Duo session）。
8. `Documents/krw-engine.log`（同一内容の `Documents/krw-tweak-inject.log`）を共有。パネルが出ないのに `op result ok=1 … invoke_main_ok=1` の場合は、one-way 呼び出しのためサーバ側拒否の可能性があり、ログだけでは原因が分からないので SpringBoard の syslog（`AccessibilityWindowHosting` ログ）も取得できると切り分けが早い。

### 18.4 未検証項目

- **iOS 27.2.1 / iPhone18,3 / ZContainer での `_contextId`**: `KRWHostedTestWindow`（`_isWindowServerHostingManaged=NO`）で `-[UIWindow _contextId]` が non-zero を返すか、`makeKeyAndVisible` 後に即取得できるか（0 の場合は `step3b retry` を確認）。`_isSystemWindow` / `_isWindowServerHostingManaged` / `_ignoresHitTest` の上書きが iOS 27 でも有効か。
- **class lookup**: SpringBoard 内に `SBSAccessibilityWindowHostingController` がロード済みで `r_class` が返すか。0 の場合の `r_dlsym_call("objc_getClass")`、`dlopen(SpringBoardServices)` フォールバックも未検証。
- **認証**: same-process exemption で `FBServiceClientAuthenticator` の entitlement 検査を通過するか。iOS 18.2 の実装からの推測であり、iOS 27.2.1 の実機では未確認。SpringBoard 側で拒否された場合、`registerWindowWithContextID:atLevel:` は one-way のためアプリ側ログは `invoke` 成功（`ok=1`）のままパネルが出ない、という症状になる見込み。その場合は SpringBoard の syslog（`SBLogAccessibilityWindowHosting`）または `SBAccessibilityWindowHostingControllerServer` の認証結果を確認する必要がある。
- **描画**: `_contextId` が実際にサーバの `FBScene`（`FBSSceneContext initWithCAContextID:level:`）に描画されるか、位置・スケール（フルスクリーン context + 左上 (12,96) の 140×140 パネル）が期待どおりか、レベル 10000010.0 が他アプリ（ゲーム等）より上に来るか。iOS 27 でサーバ実装が変わっていないかも未確認。
- **session stop の影響**: 登録直後に pump OFF → `TerminusDuoGeneralSessionStop()` してもホストが維持されるか（controller 保持と BSServiceConnection 継続で維持される想定）、keep-session との差、Stop の `unregisterWindowWithContextID:` が効くか、ローカル `hidden=YES` のみで SpringBoard 側ホスト表示が消えるか（CAContext は破棄していない）。
- **背景時の描画更新**: Home / 他アプリ前面時に silent audio keep-alive でプロセスが生きても、自アプリの CAContext（CoreAnimation）の描画更新が続くか。`[hosted] tick` ログは main run loop の継続を示すが、画面の #N が増えるかは別問題。止まる場合の対策候補（次段）: background 中の CA transaction / `CATransaction` フラッシュ、`_accessibilityInit` 系の非公開初期化、`com.apple.private.kernel.jetsam` 等の entitlement、`com.apple.QuartzCore.displayable-context` / `com.apple.backboard.client` の有無、UIView の `setNeedsDisplay` を background で回す方法、WKWebView 描画の挙動。
- **タッチ / 操作**: `_ignoresHitTest=YES` でホスト窓がタッチを奪わないか（アプリ UI の Stop ボタン、ゲーム操作）。SpringBoard 側の hosting scene が別途タッチを吸う可能性も含めて未確認。
- **keep-session の安定性**: live pump ON 25ms で session を保持した状態での端末の軽さ、長時間保持時の挙動、Stop 後の `+30s/+60s alive=1`、不要な respring がないか。**keep-session のまま force-quit した場合**に Duo worker 終了 → `GENERAL_LOST` / cleanup がどう働くかは未検証（リスクがあるため手順では Stop 必須としている）。
- **アプリ側 entitlements との関係**: 本経路は自アプリに `com.apple.springboard.accessibility-window-hosting` や QuartzCore 系 entitlement を要求しない想定（`_isSecure` 等は上書きしない）。もし CAContext 作成自体が entitlement を要求する場合、`step3 _contextId=0` または `step3b` の結果から判明する。
- **セキュリティ / 制約の遵守**: 対象は自アプリの CAContext と SpringBoard のみ。ゲームプロセスへの注入・呼び出しは行わない。dylib dlopen 経路・entitlement 借用経路は使わず、krw-engine の RemoteCall 実装も使わない（混成禁止維持）。

### 18.5 次段（実機結果に応じた手順）

- パネルが出て #N が増える（前景）: 背景（Home / 他アプリ）でも残るか・増えるかを確認。背景で止まる場合は 18.4 の描画更新対策を検討し、最終的に WKWebView / HTML の HUD へ拡張する。
- パネルが出ないが `op result ok=1` の場合: (a) `_contextId` が real な CAContext か（`local step3` の値、`CAContext` 系の追加診断）、(b) SpringBoard 側の受理（syslog の `AccessibilityWindowHosting` ログ、サーバの `createSceneWithDefinition` / `attachSceneContext` 失敗）、(c) level/frame の扱いを切り分ける。必要なら `SBSAccessibilityWindowHostingController` の `registerWindowWithContextID:atLevel:` 呼び出しを main ではなく controller の connection queue 直呼びにしてみる等のバリエーションを追加する。
- クラス不在 / invoke 失敗: フォールバックログ（`class lookup fallback …`、`sig_source`、`invoke_main_sent`）を確認し、必要なら `SBSAccessibilityWindowHostingSpecification` 周辺の別 API や SpringBoard 内の既存 hosting controller インスタンスの利用を検討する。
- Stop の unregister が効かない: keep-session モードで Stop を押したときの `call_ok` と、ローカル hidden のみでの消失有無を比較。必要なら `invalidate` 呼び出しや controller release の追加（ただし release はサーバ側 disconnect → 全解除になる）。

---

## 19. Hosted Window Test 診断ビルド: オーナー実機結果（c979bac）の切り分け — 登録状態の検証、Test A（SpringBoard 窓）、Test B（自アプリ直接呼び出し）、displayable-context 疑い

### 19.1 オーナー実機結果（hosted-cyanide-latest / c979bac）と仮説

- 実機結果:
  - **`KRW HOSTED #N` はアプリ内では表示され、N は毎秒進む**。
  - **Home や他アプリ（ゲーム等）に行くと描画されない（アプリ内描画のみ）**。
  - **バックグラウンドでも N（1 秒タイマー）は進み続けている**（自アプリプロセス生存・タイマー動作中）。
  - ログはオーナーへ依頼中（本ビルドで検証項目を大幅追加）。
- 仮説（この順で切り分ける）:
  1. **登録自体が SpringBoard の hosting サーバに届いていない / 拒否されている**。`SBSAccessibilityWindowHostingController` の `registerWindowWithContextID:atLevel:` は BSServiceConnection の one-way 送信なので、`invoke` が例外なく返ってもサーバ側で認証拒否・scene 作成失敗している可能性がある。§18.1 で「same-process exemption（クライアント pid == サーバ pid なら entitlement 検査をスキップ）」を確認したが、iOS 27.2.1 で実装が変わっていないか、あるいは SpringBoard 内の *別の* インスタンス/サーバが使われていないかは未検証。
  2. **自アプリの CAContext が SpringBoard の hosting scene に描画されない（所有プロセスの entitlement 不足）**。TrollSpeed / SkydiveiOS / codex-music の 3 実装はいずれも `com.apple.QuartzCore.displayable-context` と `com.apple.QuartzCore.secure-mode`（および `com.apple.springboard.accessibility-window-hosting` / `platform-application` 等）を entitlements に持つ。iOS 27.2（24B5089g）の QuartzCore 解析（`adamsjack711-ux/tapp-ios` の研究資料）では:
     - `CA::Render::Server::audit_token_cache_lookup` が 17 エントリの entitlement テーブル（index **1** = `com.apple.QuartzCore.displayable-context`）を引き、audit token ごとにビットマスクをキャッシュする（最大 16 エントリ、溢れると古いものを追い出す）。
     - `__XRegisterClient` がそのマスクのビット 1/2 をコンストラクタ権限ビット 0/1 に変換し、`CA::Render::Context` に渡す。
     - コンストラクタは `displayable` オプションを要求しても、権限ビット 0 が無ければ displayable フラグ（context flag `0x4000`）を立てない。
     - `CA::WindowServer::Server::context_created` はこのフラグを確認してからディスプレイを選び context を追加する。
     - 通常の developer-signed アプリ（displayable-context なし）は `CAContext remoteContextWithOptions:` で valid なオブジェクトを返すが **displayId は 0 のまま** で描画されない、と報告されている（iPhone18,4 / iOS 27.2。本機は iPhone18,3 / iOS 27.2.1 なので同様の見込みだが未検証）。
     - **注意**: この権限ビットは audit token 単位でキャッシュされるため、起動後に OSEntitlements を差し替えても、既に WindowServer に登録済みの CA クライアントの権限ビットが即座に更新されるとは限らない（テスト B の CAContext probe で、差し替え前後の挙動を確認する必要がある）。
  3. **自アプリの UIWindow・CAContext が背景で描画停止/非表示になる**。タイマーは動いていても、アプリが background になると CoreAnimation の描画更新や context の表示が止まる/occlude される可能性。monitor のタイマー継続は `[hosted] tick … app_state=2(background)` で確認できるが、フレームが出るかは別。今回のビルドでは毎 tick で明示的に `CATransaction commit` + `flush` し、パネル内に黄/青のインジケータを追加してフレーム更新を可視化する。
  4. **`_isWindowServerHostingManaged=NO` 等の上書きが iOS 27 / `initWithWindowScene:` の窓で意図通り効いていない**。c979bac でアプリ内にパネルが見えたのは、実際には自アプリの通常ウィンドウとして描画されていた可能性がある（ホスト登録は無関係）。今回、`_isWindowServerHostingManaged` / `_isSecure` / `_shouldCreateContextAsSecure` / `_hasContext` / `_hostingHandle` の実際の戻り値と、`_contextId` を order 前後でログする。
  5. **SpringBoard 側の登録状態を直接確認する**。`SBSAccessibilityWindowHostingController` の ivar `_registeredWindowContextIDsToLevel`（登録済み context → level 辞書）と、SpringBoard の server インスタンス（`SpringBoard` の ivar `_accessibilityWindowHostingController` = `SBAccessibilityWindowHostingControllerServer`）の ivar `_contextIDToScene` / `_connectionToHostedContextIDs` / `_activeConnections` を RemoteCall で読み、登録がサーバまで届いて FBScene が作られたかを判定する。
  6. **登録呼び出しの型・例外**。`methodSignatureForSelector:` の返り値型・引数型エンコーディング（期待 `v @ : I d`）、`numberOfArguments=4`、`NSInvocation` の invoke 成否、SpringBoard 側での例外有無をログする。

### 19.2 実装（診断ビルド）

**1) 登録検証ログ（`app/cyanide_minimal_bridge.m`）**

- `KRECyanideRegisterContext()` を新設し、`KRECyanideRunHostedRegisterOp()` と Test A で共用:
  - `sig` の `methodReturnType`（`strcmp` で `"v"` と比較）と `getArgumentTypeAtIndex:` 0〜3（`@`, `:`, `I/Q/L/i/l`, `d/f` と比較）をログ（共有キャッシュ文字列を `remote_read` せず、SpringBoard 内 `strcmp` で判定）。`numberOfArguments` / `methodReturnLength` もログ。
  - 既存どおり `alloc`/`init`、`respondsToSelector:`、`NSInvocation` retain、`calloc`×2、uint32 contextId / double level bit pattern の write+readback、`setTarget:`/`setSelector:`/`setArgument:atIndex:` 2/3、`r_msg2_main(inv,"invoke")`（失敗時 off-main fallback）、invoke 後の buffer 再読出し。
  - invoke 成功後 **300 ms sleep**（live pump 25 ms スライスで SpringBoard main queue が回る）→ `KRECyanideInspectHostingClient()` と `KRECyanideInspectSpringBoardServer()`。
    - **client 側**: `SBSAccessibilityWindowHostingController` の ivar を `class_copyIvarList` で列挙（名前変更に耐えるため substring fallback あり）し、`_connection` のポインタ/description、`_registeredWindowContextIDsToLevel` の `count`、`objectForKey:@(contextId)`（level NSNumber）の有無、dict description をログ。`[hosted] verify client …` / `[hosted] verify client dict[…]` 行。
    - **server 側**: `[UIApplication sharedApplication]`（SpringBoard プロセスでは `SpringBoard : UISystemShellApplication` シングルトン）の ivar 一覧をログし、`_accessibilityWindowHostingController`（substring fallback: `ccessibilityWindowHosting` → `Hosting`）を取得。server のクラス名（`object_getClass` + `class_getName`）、`_activeConnections` count、`_connectionToHostedContextIDs`（NSMapTable）count、`_contextIDToScene` の count / description / `objectForKey:@(contextId)` の scene ポインタ、scene の `isActive` / `isValid` / `identifier` / description をログ。`[hosted] verify server …` 行。
    - 集約: `[hosted] VERIFY context_id=0x… register_ok=… client_conn=… client_dict_count=… client_has_ctx=… server=0x… server_class=… srv_active=… srv_connmap=… srv_scenes=… srv_has_ctx=… scene=0x… scene_active=… scene_valid=…`。
  - 結果 dict に `hosted_client_dict_count` / `hosted_client_has_context` / `hosted_client_connection` / `hosted_server_ptr` / `hosted_server_active_connections` / `hosted_server_connection_map_count` / `hosted_server_scene_count` / `hosted_server_has_context` / `hosted_scene_ptr` / `hosted_scene_active` / `hosted_scene_valid` を追加。

**2) Test A: SpringBoard 自身の窓で同じ登録を試す（`KRECyanideMinimalSpringBoardWindowTest()` / `KRECyanideRunSpringBoardWindowOp()`）**

- 1 回の Duo session（pump ON 25 ms）内で:
  1. SpringBoard の `UIApplication sharedApplication` → `windows` を走査して `windowScene` を持つ窓を探し（fallback `connectedScenes.anyObject`）、SpringBoard の `UIWindowScene` を取得。
  2. **A1**: `AXUIPassiveWindow`（無ければ `UIWindow`）を `alloc` + `initWithWindowScene:`（main thread）で作成。`setFrame:`（raw CGRect 32B）で `(170,140,140,140)`、`setWindowLevel:`（raw double）で `10000010.0`、`[UIColor greenColor]` を背景色、`setHidden:NO`（**makeKeyAndVisible はしない** — overlay-poc v11 の注意どおり SpringBoard の key window を保つ）。`_isWindowServerHostingManaged` / `_ignoresHitTest` / `_contextId` を取得・ログ。`_contextId` が 0 でなければ保持。
  3. **A2**: `UIWindow` を `alloc` + `initWithFrame:`（**windowScene なし**、raw CGRect）で作成し、`(170,300,140,140)`、level `10000010.5`、`[UIColor cyanColor]`、`setHidden:NO`。`windowScene`（取得できれば）・`_isWindowServerHostingManaged`・`_contextId` をログ。シーンに属さない窓なので、通常の SpringBoard 描画では出ないはずで、**A2 が hosting で表示されるなら「hosting が SpringBoard の非シーン context を描画できる」直接証拠**になる（contextId が 0 ならログに `ctx_ok=0` と出る）。
  4. `SBSAccessibilityWindowHostingController` を lookup/alloc/init し、A1・A2 の contextId を順に `KRECyanideRegisterContext()` で登録（各々 300 ms 待って client/server 検証）。
  5. A1/A2 の窓は SpringBoard 内に保持し、**Duo session + live pump は Stop まで保持**する（`keepHostedSession` を Test A では常に有効化。1 回の session で Stop による後始末を可能にするため）。
  6. **Stop（`KRECyanideMinimalHostedWindowStopSession()`）**: A1/A2 の contextId を `unregisterWindowWithContextID:` で解除 → `KRECyanideCleanupSpringBoardTestWindows()` が SpringBoard main thread で A1/A2 を `setHidden:YES` + `release` → pump OFF → `TerminusDuoGeneralSessionStop()` → 再 Init probe → +30/+60 s `POST_STOP_CHECK`。
  7. **失敗時**: セッションを保持できないので、その場で A1/A2 を main thread で `setHidden:YES` + `release` し、登録済み context を unregister してから即 stop（`[hosted] testA fail cleanup …`）。
- ログ: `[hosted] testA step0 … scene lookup … step1 A1 configured … step2 A2 configured … step3 ctrl …`、`testA result ok=… detail=A1(green,scene,AXUIPassiveWindow) ctx1=0x… reg1=… client1=has:…/count:… server1=has:…/scenes:… scene1=0x…(active:… valid:…); A2(cyan,sceneless,UIWindow) …`。結果 dict に `sb_ctx1`, `sb_ctx2`, `sb_reg1_ok`, `sb_reg2_ok`, `sb_client1_count`, `sb_client1_has_ctx`, `sb_server1_has_ctx`, `sb_scene1_count`, `sb_scene1_ptr`, `sb_scene1_active`, `sb_scene1_valid`（と 2 系）を追加。
- 注意: Test A の A1 は SpringBoard 所有の通常 UIWindow でもあるため、A1（緑）が Home/他アプリ上に見えること自体は hosting の証明にはならない（SpringBoard の高レベル窓は通常描画でも出る）。**判定は server 検証（srv_has_ctx / scene_active）と A2（シアン）で行う**。

**3) Test B: 自アプリからの直接呼び出し + entitlement / CAContext probe（`app/krw_hosted_diag.{h,m}`）**

- `KRWHostedEntitlementSummary()`: `csops(CS_OPS_ENTITLEMENTS_BLOB)` で XML を取得（rc/errno/len/hosting・displayable キー有無）し、`Security.framework` の `SecTaskCreateFromSelf` / `SecTaskCopyValueForEntitlement`（dlsym）で `com.apple.springboard.accessibility-window-hosting`, `com.apple.QuartzCore.displayable-context`, `com.apple.QuartzCore.secure-mode`, `com.apple.QuartzCore.global-capture`, `com.apple.QuartzCore.system-layers`, `com.apple.backboard.client`, `platform-application`, `com.apple.private.kernel.jetsam`, `com.apple.private.security.no-sandbox` の値をログ。Hosted Window Test の local 窓作成時にも呼ばれる。
- `KRWHostedCAContextDisplayableProbe()`: `dlopen(QuartzCore)`、`CAContext` クラス、`dlsym` で `kCAContextDisplayable` / `kCAContextDisplayId` / `kCAContextIgnoresHitTest` / `kCAContextDisplayName` 定数を取得し、`{displayable:YES, ignoresHitTest:YES, displayId:1}` で `+[CAContext remoteContextWithOptions:]` を `@try/@catch` で実行。返った context の `valid`, `contextId`, `displayId`, `commitId`, description をログし、`invalidate` で後始末。`displayable-context` が無い場合、`created=1` でも `valid=0` / `displayId=0` になる見込み（tapp-ios 研究の iOS 27.2 実測と同様なら、この機種では QuartzCore の権限ゲートが効いている直接証拠）。
- `KRWHostedSelfCallDiagnostics(contextId)`: `dlopen(SpringBoardServices)` → `SBSAccessibilityWindowHostingController` alloc/init → `methodSignatureForSelector:`（型・引数型をログ、fallback `v@:Id`）→ `NSInvocation` で `registerWindowWithContextID:atLevel:10000010.0` を `@try/@catch` で invoke。自プロセスの controller なので `class_copyIvarList` で ivar 名を列挙し、`_connection` と `_registeredWindowContextIDsToLevel` を invoke 前 / invoke 直後 / **1.2 秒後**に読み、`_connection` が nil にクリアされたか（サーバが接続を invalidate したか）を `connection_cleared` としてログ。想定: 自アプリは hosting entitlement を持たない & サーバ pid != getpid() なので、サーバの `FBServiceClientAuthenticator` が接続を拒否 → client 側 invalidation handler が `_connection=0` → `connection_cleared=1`。例外は出ない見込み（one-way のため）。
- この Test B は **Duo session を使わない**（session 消費なし、いつでも実行可）。ローカル窓が無ければ `KRWHostedWindowShow()` を先に作る。

**4) ローカル窓の追加診断（`app/krw_hosted_window.m`）**

- 窓クラス variant: `KRWHostedWindowSetVariant(0|1)`。0 = 従来の `KRWHostedTestWindow`（`_isWindowServerHostingManaged NO`, `_ignoresHitTest YES` のみ）、1 = `KRWHostedSecureTestWindow`（TrollSpeed/SkydiveiOS と同じく `_isSecure YES` / `_shouldCreateContextAsSecure YES` も上書き）。UI の Toggle「TrollSpeed secure overrides」で切替（既定 OFF）。
- 窓作成時・order 後に、`_isSystemWindow`, `_isWindowServerHostingManaged`, `_ignoresHitTest`, `_isSecure`, `_shouldCreateContextAsSecure`, `_hasContext`, `_hostingHandle` description, `window.layer` description を実際にメソッドを呼んでログ（`local step2b before_order` / `local step3c after_order`）。`_contextId` は order 前（`_contextId_before_order`）と後（`_contextId`）をログ。
- 毎 tick（1 秒）で `[CATransaction begin]` → `setDisableActions:YES` → ラベル更新 + 14×14 インジケータ色を黄/青交互 → `commit` → **`flush`**。ログは `[hosted] tick #N app_state=… window_hidden=… ctx=0x… bg_time_remaining=… dt_ms=… ca_flush=1 indicator=yellow|blue`。背景でタイマーが進みつつ描画が止まるのか、flush でフレームが進むのかを可視化する。

**5) UI（`app/CyanideMinimalApp.swift`）**

- Hosted セクションに以下を追加:
  - Toggle **TrollSpeed secure overrides**（`_isSecure` / `_shouldCreateContextAsSecure`）。
  - ボタン **Test A: SpringBoard window**（purple）— Test A 実行、session は Stop まで保持。
  - ボタン **Test B: self-call + probe**（blue）— Duo session 不使用。ローカル窓が無ければ作成。
  - 既存の **Hosted Window Test / Stop** と keep-session toggle はそのまま。Stop は Test A の保持 session もまとめてクリーンアップ（両 context unregister + 窓 hide/release + pump OFF + stop）。
- ステータス/ログ表示に Test A（A1/A2 の ctx/reg/client/server/scene 状態）・Test B（entitlement summary、CAContext probe 結果、connection_cleared、client dict count）を表示。

**6) ビルド/リリース**

- `_tools/gen_xcodeproj.py` に `krw_hosted_diag.{h,m}` を追加し pbxproj 再生成。
- ブランチ `shafuneko/bobtail` push で CI が回り、テスト Release `hosted-cyanide-latest` を更新（本ビルドの SHA256 は Release の `KRWTweakPOC.ipa.sha256` を参照）。
- vendored Cyanide は無改変。krw-engine の RemoteCall 実装は不使用（混成禁止維持）。

### 19.3 実機確認手順（オーナー向け、詳細は README）

1. 最新の `hosted-cyanide-latest` を署名・インストール。
2. **Test B（Duo session 不使用）**: 起動 → Run Exploit → READY → **Test B: self-call + probe**。ログの `[hosted] entitlements …`、`[hosted] ca_probe …`、`[hosted] selfcall …`（before/after/after 1.2s）を確認。ローカル窓が出たら Stop で非表示。ここで (a) hosting/displayable entitlement が missing か、(b) CAContext displayable probe の `displayId`/`valid`、(c) サーバが app 接続を invalidate したか（`connection_cleared`）が分かる。
3. force-quit → 再起動 → Run Exploit → READY → **Test A: SpringBoard window**（1 session、session は Stop まで HELD）。Home / 他アプリ上で **緑（170,140）** と **シアン（170,300）** の四角を確認し、ログの `[hosted] VERIFY` / `[hosted] testA result`（A1/A2 の `srv_has_ctx`, `scene_active`, `scene_valid`, `scene_id`）を確認。**必ずアプリに戻り Stop** でクリーンアップ（四角が消え、`alive_after_stop=1`, `requiresReboot=0`, `+30/+60 POST_STOP_CHECK alive=1`）。Test A が失敗した場合は自動で窓を隠して停止する。
4. force-quit → 再起動 → Run Exploit → READY → **Hosted Window Test**（keep OFF, secure OFF）。新ログ（`local step2b/step3/step3c`、`op step6d arg_types`、`VERIFY`、`tick … ca_flush=1`）を確認し、アプリ内 → Home/他アプリでパネルと #N の増加を確認、Stop。必要なら次の起動で **secure overrides ON** を試す（`_contextId` が 0 になるなら secure-mode entitlement 不足で失敗）。
5. `Documents/krw-engine.log` を共有。

### 19.4 結果の読み方（切り分け）

- **Test A の A1（SpringBoard 窓）で `srv_has_ctx=1` かつ `scene=0x… scene_active=1 scene_valid=1`**:
  - hosting サービス・same-process 認証・server の scene 作成・attach は機能している。A2（cyan）の `_contextId` が non-zero で画面に出れば、SpringBoard 所有の sceneless context は hosting で描画できる。
- **Hosted Window Test の VERIFY を比較**:
  - `client_dict_count=1 client_has_ctx=1` だが `srv_has_ctx=0` / `srv_scenes=0`: クライアントは送信したが SpringBoard の server が scene を作っていない（server 側 `_accessibilityWindowHostingController` の ivar 名/インスタンスが違う、または別サーバ/別プロセス、あるいは接続が未 activate のまま session を止めた等）。ログの `server=0x… server_class=…` と `ivars=[…]` を確認。
  - `client_dict_count=1 client_has_ctx=1` かつ `srv_has_ctx=1 scene_active=1`: 登録は成功している。なのに Home/他アプリで描画されないなら、**自アプリの CAContext が背景で描画されていない/displayable でない**可能性が高い（Test B の CAContext probe と entitlement 結果、`tick` の `app_state=2` / `ca_flush=1` を突き合わせる）。`com.apple.QuartzCore.displayable-context` の関与が濃厚。
  - `client_dict_count=0` / `client_has_ctx=0` または `register_ok=0`: invoke が実際には走っていない（`invoke_main_ok` / `main_sent` / `offmain_ok`、`setArgument` 成否、`methodSignature` の引数型を確認）。
  - `local step3 _contextId=0` や `_contextId_before_order=0` → 窓の CAContext 自体が作られていない（UIKit/QuartzCore の権限や `_isWindowServerHostingManaged` の扱い）。`local step2b/step3c` の private override 戻り値も確認。
- **Test B の解釈**:
  - `hosting=missing` / `displayable=missing` は想定どおり（本アプリは unsigned/ZContainer で entitlement なし）。
  - CAContext probe が `created=1 valid=0 displayId=0`（または `created=0`）→ QuartzCore の displayable-context 権限ゲートが実機で効いている強い証拠。
  - `selfcall … invoked=1 exception=none … after 1.2s _connection=0x0 cleared=1` → サーバが非 SpringBoard クライアント接続を拒否した（entitlement 検査）。`cleared=0` なら接続が生きたまま（認証通過 or 接続未成立）で、ログの `_connection` と dict の変化を確認。
- **`[hosted] tick` が background で続くのに画面が増えない**: プロセスは生きているが CA 描画/表示が止まっているケース。explicit flush を入れてもなお止まるなら、displayable-context / background CA / secure-mode / `_accessibilityInit` / plugin 起動 / jetsam 等の検討へ。

### 19.5 未検証項目と次段

- 本診断ビルドの実機結果（上記ログ）は未取得。Test A の A1/A2 の可視性・server 検証、Test B の connection_cleared / CAContext probe、Hosted Window Test の VERIFY が揃って初めて原因を確定できる。
- **`com.apple.QuartzCore.displayable-context` の関与**: 3 つの既存実装（TrollSpeed / SkydiveiOS / codex-music）が同 entitlement を持つこと、および iOS 27.2 QuartzCore の解析から、自アプリの CAContext を SpringBoard の hosting scene で描画するには所有プロセス側の displayable-context（と secure-mode を使うなら secure-mode）が必要な可能性が高い。必要なら **cetacean ワーカーの `hosted_overlay` 実装（`app/hosted_overlay.{h,m}` の OSEntitlementsReadOnly 差し替え）を Cyanide KRW（`kreadbuf`/`kwritebuf`/`proc_find_by_name` 等）へ移植**し、donor（SpringBoard は displayable-context/secure-mode を持つが hosting キーは無い、assistivetouchd / AccessibilityUIServer は hosting も持つ）から `OSEntitlementsReadOnly` を借用して Test B / Hosted Window Test を再試行する。
  - **重要な注意**: QuartzCore の `audit_token_cache_lookup` は audit token ごとに権限ビットを WindowServer 内でキャッシュする（最大 16 件）。自アプリは起動時に既に CA クライアント登録済みのため、**実行時の OSEntitlements 差し替えだけでは既存 CA クライアントの権限ビットが更新されない可能性**がある。借用後は Test B の CAContext probe で `displayId` が変わるかを必ず確認し、変わらなければ (a) 新しい CA クライアント/コンテキスト接続を強制する方法、(b) キャッシュされた権限マスクの書き換え（WindowServer プロセスメモリへのカーネル RW、要 pmap/physical aperture 相当）を検討する。
- **Test A の server ivar 名**: iOS 17/18 の runtime headers に基づく `_accessibilityWindowHostingController` / `_contextIDToScene` 等の名前を想定しているが、iOS 27.2.1 で変わっていれば `class_copyIvarList` の列挙ログから判明する。server インスタンスが `[UIApplication sharedApplication]` 上に無い場合は、SpringBoard の別 ivar / 別シングルトンを探す必要がある。
- **A2（sceneless UIWindow）が `_contextId=0` の場合**: シーンに属さない UIWindow では UIKit が CAContext を作らない可能性。その場合 A1（SpringBoard scene 所有）の server 検証が主な切り分けになる。
- **背景描画**: explicit `CATransaction commit`+`flush` で背景のフレーム更新が続くかは実機次第。止まる場合の対策（displayable-context 借用、background CA transaction / `_accessibilityInit` / plugin 起動 `__completeAndRunAsPlugin`、`_shouldCreateContextAsSecure` + secure-mode、jetsam entitlement 等）は次段。
- **keep-session / Test A の運用**: session を保持したまま force-quit しないこと（Stop / Cleanup を必ず押す）。Test A の Stop で両 context の unregister が効くか、窓が消えるか、+30/+60 秒 alive が維持されるかは実機確認待ち。
- **代替経路（displayable-context が借用不可の場合）**: SpringBoard 所有の UIWindow（Test A の A1 が表示できる前提）に、アプリのローカル HTTP サーバから WKWebView / HTML を読み込ませる、またはネイティブビューを RemoteCall で構築する方式（旧 overlay-poc v11 の延長）。自アプリの CAContext を跨プロセス表示する権限問題を回避できる見込み。ただし RemoteCall の操作量・HTML/HUD 更新経路・セッション保持/停止の設計が必要。

---

## 20. 原因判明（c979bac 実機ログ）: SpringBoard に SBSAccessibilityWindowHostingController クラスが無い → dlopen + direct-server fallback + Stop/Cleanup

### 20.1 オーナー実機ログ（c979bac / hosted-cyanide-latest）で判明したこと

- local window は正常: `KRWHostedTestWindow frame=@(0,0 402x874) window_level=10000010.0 hidden=0 key=1 responds_contextId=1 _contextId=0xcabd1083 panel=@(12,96 140x140) panel_color=bright_green`。
- Duo init PASS: `TerminusDuoGeneralSessionStart=1 ... duoPID=37`（650 ms）。
- 登録ステップで即失敗:
  - `[hosted] class lookup r_class("SBSAccessibilityWindowHostingController")=0x0 call_ok=1`
  - `[hosted] class lookup fallback r_dlsym_call("objc_getClass", "SBSAccessibilityWindowHostingController")=0x0 call_ok=1`
  - `[ui] Hosted Window Test result: INIT PASS, HOSTED REGISTER FAILED (ctx=0xcabd1083): ctx=0xcabd1083 cls_found=0 ctrl_cls=0x0 ctrl=0x0 sig_source=none nargs=0 retlen=0 invoke_mode=none invoke_ok=0`
  - `=== ONE-SHOT RESULT: step=hosted-window-register ... op_ok=0 ... error=op failed`
- **結論: SpringBoard プロセスに SpringBoardServices.framework のクライアントクラス `SBSAccessibilityWindowHostingController` がロードされていない**ため、`objc_getClass` が nil を返し、登録処理は `invoke` に到達する前に abort していた。Home/他アプリでパネルが出なかったのは「単に登録されていなかった」ため。`_contextId`・ローカル窓・1 秒タイマー（背景含む）・silent audio keep-alive は正常（背景で tick 継続、audio_keepalive=1 / audio_playing=1、bg_time_remaining は巨大値）。
- 前回 c979bac の fallback は `dlopen(SpringBoardServices, RTLD_NOW=2)` を 1 回だけ試し、`dlerror` をログしていなかった（ログ抜粋にも dlopen の成否が出ていなかった）。SkydiveiOS（2026-12 更新）は `dlopen(path, RTLD_LAZY)` → `NSClassFromString` を使っている。RTLD_NOW のシンボル解決失敗や別クラス名・別フレームワークの可能性を潰す必要がある。
- 追加要望（オーナー）: Stop / クリーンアップで端末再起動なしに再 Exploit できるように（Cyanide kernel session / Duo usedUp の扱い）。

### 20.2 修正内容

**1) クラス取得の強化（`KRECyanideHostedLookupClass` / `KRECyanideLookupClassOnce` / `KRECyanideProbeHostingClasses`）**

- 3 経路で取得: `r_class` → `r_dlsym_call("objc_getClass", …)` → `NSClassFromString`（`r_nsstr_retained` で作った NSString を渡す）。
- pre-dlopen で候補クラスを probe（存在有無を 1 行でログ）: `SBSAccessibilityWindowHostingController`, `SBSAccessibilityWindowHostingSpecification`, `SBAccessibilityWindowHostingController`, `SBAccessibilityWindowHostingControllerServer`, `SBAccessibilityWindowHostingSpecification`, `AXUIPassiveWindow`, `SBHUDWindow`, `UIWindow`。
- `dlopen("/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices", flags)` を **flags = 0x101 (RTLD_LAZY|RTLD_GLOBAL), 1 (RTLD_LAZY), 0x102 (RTLD_NOW|RTLD_GLOBAL), 2 (RTLD_NOW)** の順に試し、各試行の handle と `dlerror`（`r_dlsym_call("dlerror")` の戻り文字列を readback）をログ。成功したら break。
- dlopen 後（失敗時も）に同じ 3 経路と候補 probe を再実行し、ログに残す。

**2) Direct-server fallback（`KRECyanideDirectServerRegister` / `KRECyanideDirectServerEnd` / `KRECyanideSpringBoardServerObject`）**

- クライアントクラスが無い / alloc-init 失敗 / `respondsToSelector:` 無し / クライアント登録が server で確認できない（`server_has_ctx=0`）場合の fallback。
- SpringBoard の `[UIApplication sharedApplication]`（`SpringBoard : UISystemShellApplication` シングルトン）の ivar `_accessibilityWindowHostingController`（=`SBAccessibilityWindowHostingControllerServer`）を取得。ivar 名・全 ivar 一覧・クラス名をログ。`class_copyIvarList` の substring fallback 付き。
- `require` するのは server インスタンスの **`_beginHostingWindowWithContextID:(unsigned int) atLevel:(double)`**（private）。`respondsToSelector:` で `_beginHostingWindowWithContextID:atLevel:`, `_endHostingWindowWithContextID:`, `registerWindowWithContextID:atLevel:`, `unregisterWindowWithContextID:` を確認・ログ。
- 呼び出しは **SpringBoard の main thread** 上で `r_msg2_main_raw(server, "_beginHostingWindowWithContextID:atLevel:", &ctx(4B), sizeof, &level(8B), sizeof, NULL, 0, NULL, 0)`。iOS 18.2 のリバース実装ではこのメソッドが `FBSceneManager createSceneWithDefinition:` → `FBSSceneContext initWithCAContextID:level:` → `attachSceneContext:` を行い、`dispatch_assert_queue_V2(main)` があるので main 実行が必須。BSServiceConnection / `FBServiceClientAuthenticator`（entitlement 検査）を完全に回避し、SpringBoard 内の既存 server オブジェクトを直接使う。
- 呼び出し後に 300 ms 待ち（live pump で main queue が回る）、`KRECyanideInspectSpringBoardServer()` で `_contextIDToScene` / scene の `isActive` / `isValid` を再確認。成功なら `gKRWHostedServerObj` / `gKRWHostedUseDirectServer` / `gKRWHostedCtrlPID` を保存し、op_detail に `direct_server=1 server=… main_ok=1 srv_has_ctx=… scene=…` を記録。
- Stop / Test A cleanup では `_endHostingWindowWithContextID:` を main thread で呼んで解除（クライアント経路の `unregisterWindowWithContextID:` も併用可）。
- Hosted Window Test (`KRECyanideRunHostedRegisterOp`) と Test A (`KRECyanideRunSpringBoardWindowOp`) の両方を「クライアント経路 → 必要なら direct-server fallback」の順に変更。op_detail は `client{...} direct{...}` の両方を残す。Swift の status は `backend=direct-server` / `backend=client-controller` を表示。
- 結果 dict に direct fallback の検証値（`hosted_server_*`, `hosted_scene_*` など既存キー）が入る。Test A では `sb_*` に加え `direct_used` を detail に表示。

**3) 背景描画・状態の観測強化（`app/krw_hosted_window.m`）**

- 毎秒 tick ログに追加: `window_hidden`, `window_alpha`, `layer_hidden`, `layer_opacity`, `ctx`, `bg_time_remaining`, `dt_ms`, `ca_flush=1`, `indicator=yellow|blue`。背景で window の hidden/alpha/layer が変わらないか、CA flush 後のフレームが進むかをログで追える。

**4) Stop / Cleanup Exploit（`KRECyanideMinimalStopExploit()` + UI）**

- 新 C API `KRECyanideMinimalStopExploit()`:
  1. アクティブな Duo/RemoteCall session（`TerminusDuoGeneralSessionActive` / `krw_duo_general_session_active` / `remote_call_duo_session_active` / `remote_call_has_local_state`）があれば `KRECyanideMinimalHostedWindowStopSession()` を先に実行（unregister / direct end → Test A 窓 hide/release → pump OFF → `TerminusDuoGeneralSessionStop` → 再 Init probe → +30/+60 POST_STOP_CHECK）。
  2. `kernel_session_shutdown()` を呼ぶ（Cyanide `kernel_session.m`: `terminus_backend_shutdown()` → `krw_deinit()`（`KRWAPICleanupContext`: bulk 終了 → transport quiesce → carrier teardown/restore → `gContext=nil`）、gTerminusBackendMode/g_kernel_base/slide クリア）。
  3. 前後状態と teardown 結果を `[stop]` ログで fsync: `before(ready/active/krw_ready)`, `after(ready/active/krw_ready)`, `needs_restart`（`terminus_backend_needs_restart()` = cleanup incomplete/KASLR/requires reboot 系）, `needs_reopen`（`terminus_backend_needs_reopen()` = helper でなく Duo usedUp なら true）, `duo_used_up_before/after`, `requires_reboot`（`TerminusDuoCleanupRequiresReboot()`）, `reopen_suffices`（`TerminusDuoCleanupReopenSuffices()`）, `shutdown_rc`, `krw_error`。`[stop] RESULT: ok=… safe_to_close_app=… can_reexploit_kernel_same_process=… can_reexploit_same_process=…` を出す。
- UI: Run Exploit の直下に **Stop / Cleanup Exploit (krw_deinit; safe exit, no reboot)** ボタン（赤）。押下時は main thread で `KRWHostedWindowHide()` → `stopAudioKeepAlive()`（AVAudioPlayer stop, AVAudioSession deactivate, `[keepalive] stopped by Stop / Cleanup`）→ workQueue で `KRECyanideMinimalStopExploit()` → 結果を status に表示。`exploitReady=false`, `exploitStopped=true`, `hostedSessionHeld=false`, `sessionConsumed=duo_used_up` に更新。ヘッダは `STOPPED — safe to close (no reboot)` を表示。Run Exploit ボタンは再び有効になり、同プロセス再 Exploit を試せる。
- 期待される画面 status: `EXPLOIT STOPPED — kernel_session_shutdown ok=1 (krw_deinit / carrier restore), ready_after=0 active_after=0 krw_ready_after=0, needs_restart=0, requiresReboot=0. Safe to force-quit / relaunch the app without a device reboot.` + Duo 使用済みなら `Duo worker usedUp=1 → force-quit & reopen the app for another Duo session (device reboot NOT needed; needs_reopen=1 reopen_suffices=1)`。`needs_restart=1` のときのみ `STOP WARNING … reboot the device` を表示。
- 同プロセス再 Exploit の根拠: `krw_api.m` の `krw_init()` は `krw_deinit()` 後 `gContext=nil` から新しい `KRWContext` を初期化できる（`KRWAPICleanupContext` が bulk/transport/carrier を順に復元）。一方 Duo worker は `gTerminusDuoWorkerUsed` がプロセス寿命でリセットされないため、Duo セッション使用後はアプリ再起動が必要（device reboot は不要）。`needs_restart=0` なら clean Stop 後の force-quit / アプリ再起動でそのまま再実行できる想定。
- 注意: Stop / Cleanup を押さずに force-quit した場合、carrier が復元されないので panic の危険がある。UI の注記と README で Stop 必須を明記。

**5) ドキュメント/CI**

- README / REPORT §20 更新。`_tools/gen_xcodeproj.py` のファイル一覧は前回から変更なし（`krw_hosted_diag.{h,m}` は既に追加済み）。CI push で `hosted-cyanide-latest` 更新（SHA256 は Release asset 参照）。
- vendored Cyanide は無改変。krw-engine の RemoteCall は不使用（混成禁止維持）。

### 20.3 実機確認手順（オーナー向け、詳細は README）

1. 最新の `hosted-cyanide-latest` を署名・インストール。
2. 起動 → **1. Run Exploit** → `READY — KRW active` → **Hosted Window Test**（keep OFF / secure OFF）。
   - `[hosted]` ログで dlopen(SpringBoardServices) の handle/dlerror、post-dlopen の class lookup / probe、クライアント経路または `[hosted] direct-server …` の lookup / responds / call / result、`[hosted] VERIFY`（`srv_has_ctx`, `scene`, `scene_active`, `scene_valid`）を確認。
   - アプリ内パネル → **Home / 他アプリ**で `KRW HOSTED #N` が表示され #N が増えるか確認。背景 tick ログの `window_hidden=0 window_alpha=1.00 layer_hidden=0 layer_opacity=1.00 … ca_flush=1` を確認。
   - **Stop Hosted Window** でローカル窓を隠す。
3. **Stop / Cleanup Exploit** を押す → `[stop]` ログ（`kernel_session_shutdown ok=1`, `needs_restart=0`, `requires_reboot=0`, `reopen_suffices=…`, `duo_used_up=…`）と画面 status を確認。
4. force-quit → アプリを再起動 → **Run Exploit** → READY になるか確認（**device reboot 不要**、SpringBoard panic / TARGET_GONE なし）。Duo 未使用で Stop した場合は、同プロセスでそのまま Run Exploit を再試行できるかも確認（成功/失敗をログで）。
5. 余力があれば Test B（Duo 不使用; entitlement / CAContext probe / connection_cleared）→ Stop / Cleanup、Test A（SpringBoard 緑/シアン窓、direct-server fallback の確認、Stop で cleanup）→ Stop / Cleanup Exploit も確認。
6. `Documents/krw-engine.log` を共有。

### 20.4 結果の読み方

- `dlopen(SpringBoardServices, flags=…) -> handle=0x…` が非ゼロ、post-dlopen で `SBSAccessibilityWindowHostingController=0x…` → クライアント経路で register。`VERIFY` の `srv_has_ctx=1 scene=… scene_active=1 scene_valid=1` でサーバ側 scene 作成を確認。
- dlopen が全 flags で 0 / class が 0 でも、`direct-server responds _beginHostingWindowWithContextID:atLevel:=1`、`direct-server call … main_ok=1`、`direct-server result … srv_has_ctx=1 scene_active=1` → direct-server backend で登録成功。Home/他アプリの表示を確認。
- direct-server でも `server=0x0` / `responds_begin=0` / `srv_has_ctx=0` / `scene=nil` → SpringBoard の server ivar 名・クラス・メソッドが iOS 27.2.1 で異なるか、scene 作成・attach が失敗。ログの `app_ivars=[…]`, `server_class=…`, `scene_map=…` を共有。
- 登録成功（`srv_has_ctx=1 scene_active=1`）なのに Home/他アプリで表示されない → 登録は完了しており、残るは **自アプリ CAContext の cross-process / background 描画**（`com.apple.QuartzCore.displayable-context` entitlement gate の可能性）。Test B の `entitlements`/`ca_probe`（`displayable=missing`, `displayId=0` 等）と tick ログ（`app_state=2`, `window_hidden=0`, `alpha/layer` 不変, `ca_flush=1`）で切り分け、次段の entitlement 借用（cetacean `hosted_overlay` の OSEntitlementsReadOnly 差し替えを Cyanide KRW へ移植。QuartzCore の audit_token キャッシュに注意）や background CA 対策へ。
- Stop: `[stop] kernel_session_shutdown ok=1 … after(ready=0 active=0 krw_ready=0) needs_restart=0 … requires_reboot=0` なら carrier 復元成功。`needs_restart=1` なら `krw_deinit` 失敗または cleanup incomplete なのでデバイス再起動が必要。Stop 後の force-quit / アプリ再起動で panic する場合は `[stop]` ログ（`krw_error` 含む）を共有。
- `duo_used_up=1` / `needs_reopen=1` / `reopen_suffices=1` は仕様（Duo worker は 1 プロセス 1 回）。device reboot は不要で、アプリを force-quit → 再起動すれば次の Duo テストが可能。

### 20.5 未検証項目・次段

- 実機での dlopen(SpringBoardServices) の成否（flags 0x101 / 1 / 0x102 / 2 のどれで成功するか、dlerror 内容）、post-dlopen でのクラス取得可否、候補 probe の結果。
- Direct-server fallback が iOS 27.2.1 で動くか: SpringBoard の `_accessibilityWindowHostingController` インスタンスの有無、`_beginHostingWindowWithContextID:atLevel:` / `_endHostingWindowWithContextID:` への responds、main thread 呼び出し後の `_contextIDToScene` / `FBScene` 生成、`attachSceneContext` 成功、Stop 時の解除。
- 登録成功後の Home / 他アプリでの実表示、背景での CA 描画継続（tick ログの alpha/layer + explicit flush で確認）。
- 登録成功でも表示されない場合の `com.apple.QuartzCore.displayable-context`（+ `secure-mode`）entitlement 借用の実装と検証（Cyanide KRW への移植、audit_token_cache_lookup キャッシュへの対処）、background CA / `_accessibilityInit` / plugin 起動等の次段対策。
- Stop / Cleanup の実機検証: `kernel_session_shutdown` の carrier restore 成否（needs_restart=0 / requires_reboot=0）、Stop 後の force-quit / アプリ再起動で panic しないこと、同プロセスでの Run Exploit 再実行可否、Duo usedUp 後のアプリ再起動での再実行、Stop せず force-quit した場合のリスク（未検証・非推奨）。
- Stop / Test A cleanup の direct end + client unregister + hide/release が症状なく完走し、+30/+60 秒 POST_STOP_CHECK alive=1 であること。
- Test B（entitlements / CAContext displayable probe / app-side self-call）、Test A（A1/A2 の表示と server VERIFY）、secure override variant、tick ログの実機結果（前診断ビルドから継続）。

---

## 21. 2eb0bfa 実機結果と iOS 26/27 の窓ホスト API 消失 → クラス列挙 + Test A 表示修正 + Test C WKWebView HTML フォールバック + entitlement 借用ポート

### 21.1 オーナー実機結果（2eb0bfa）とソース調査

- **Stop / Cleanup は成功**: `kernel_session_shutdown ok=1 … requires_reboot=0 … safe_to_close_app=1`、その後アプリ再起動 → Run Exploit 成功（端末再起動不要、panic なし）。運用要件は満たした。
- **Hosted Window Test は依然アプリ内のみ**。ログで判明:
  - Test B: `dlopen(SpringBoardServices)` は成功（`dlerror=none`）だが `SBSAccessibilityWindowHostingController class=0x0`。自アプリ entitlements は hosting / displayable-context / secure-mode / global-capture / backboard / jetsam 等すべて missing。`CAContext remoteContextWithOptions` は `valid=1 contextId=0xf5c28c0e` を取得できるが **`displayId=0`** → QuartzCore の displayable-context 権限ゲート（§19.1）が実機で効いていることを示す。
  - Test A: A1 `ctx1=0x2c4c6f6a` は非ゼロだが `reg1=0 invoke1=not-run client1=has:0/count:0 server1=has:0/scenes:0`、A2 ctx=0。**クライアント・サーバークラスとも SpringBoard に見つからない**。A1 窓が見えなかったのは、登録失敗時に失敗パスが即座に `setHidden:YES` + release していたため（可視化前に消えていた）で、窓表示の成否自体は未確認だった。
- **ソース調査（重要）**: `blacktop/ipsw-diffs` の iOS 18.5→26.0 `DYLIBS/SpringBoardServices.md` で `SBSAccessibilityWindowHostingController` / `SBSAccessibilityWindowHostingSpecification` とその protocol・シンボルが **削除（-）**。`DYLIBS/AccessibilityUIService.md` でも `AXUIDisplayManager windowHostingController` / `setWindowHostingController:` と `SBSAccessibilityWindowHostingController` が削除され、代わりに SwiftUI の `AXUIHostingController`（`AccessibilityUIService/AXUIHostingController.swift`、`UIHostingController` サブクラス）が追加されたが、これは AccessibilityUIService 自身のアラート表示用で外部アプリの窓ホスト API ではない。iOS 26.1 restore dump（`EthanArbuckle/iPhone18-3_26.1_23B85_Restore`）のファイル一覧にも `SBAccessibilityWindowHosting*` は存在しない。
- 結論: **TrollSpeed が使っていた accessibility-window-hosting API は iOS 26 で削除済み**（iOS 27.2.1 にも存在しない）。したがって旧クラス名の dlopen/direct-server fallback は原理的に成功しない。次に (1) 新しい置換 API/クラスが SpringBoard/Accessibility/FrontBoard/BackBoard に存在するか機械的に列挙して確認、(2) SpringBoard 所有の窓表示（overlay-poc v11 手順）を確実に復旧、(3) 窓ホスト API が無い場合の現実的フォールバックとして SpringBoard 内 WKWebView + HTML5 HUD を実装、(4) entitlement 借用（displayable-context 等）を Cyanide KRW に移植して後段の検証に備える、を行った。

### 21.2 実装

**1) クラス/メソッド列挙（`app/krw_hosting_scan.{h,m}` 新規）**

- `KRWCyanideScanSpringBoardHostingAPI(tag)`（Duo session 内、remote_objc 使用）:
  - 固定候補クラス probe: 旧 `SBSAccessibilityWindowHostingController` / `SBSAccessibilityWindowHostingSpecification` / `SBAccessibilityWindowHostingControllerServer` / `SBAccessibilityWindowHostingController` / `SBAccessibilityWindowHostingSpecification`、新候補 `AXUIHostingController` / `AXUIPassiveWindow` / `AXUIWindow` / `AXUIDisplayManager` / `AXUIServiceManager` / `AXUIServiceEntitlementChecker` / `SBHUDController` / `SBHUDHostViewController` / `SBSceneHostingDisplayController` / `FBSceneManager` / `FBSSceneDefinition` / `FBSSceneContext` / `FBScene` 等を `r_class` で存在確認しログ。
  - `_dyld_image_count` / `_dyld_get_image_name` で SpringBoard プロセスのロード済みイメージを列挙し、`SpringBoard` / `Accessibility` / `FrontBoard` / `BackBoard` / `Assistive` / `axassets` / `HUD` / `WebKit` を含むイメージを抽出（`loaded dyld images=…`, `interesting images (...) : …`）。
  - 各イメージを `dlopen(path, RTLD_LAZY|RTLD_GLOBAL)` した上で `objc_copyClassNamesForImage(path, &count)` を呼び、名前ポインタ配列を 256 個単位で `remote_read` バッチ読み。各クラス名は `remote_read`（1 回の 64B 読みから NUL まで）で取得し、keyword（hosting / accessibilitywindow / axuihost / hudwindow / windowhost / passivewindow / overlaywindow / displaycontext / cacontext / scenehost / contextid / hostwindow / windowcontext 等）でフィルタ。shared cache の文字列読みが連続失敗する場合は SpringBoard 内 `strstr` によるリモートフィルタへ自動切替。
  - マッチしたクラス（最大 30）について `class_respondsToSelector` で候補セレクタ（`registerWindowWithContextID:atLevel:`, `unregisterWindowWithContextID:`, `_beginHostingWindowWithContextID:atLevel:`, `_endHostingWindowWithContextID:`, `windowHostingController`, `setWindowHostingController:`, `attachSceneContext:`, `initWithCAContextID:level:`, `createSceneWithDefinition:initialParameters:`, `hostWindow:`, `addContentView:` 等）を probe し、`class_copyMethodList` + `method_getName` + `sel_getName` で host/window/context/level/register/scene 系メソッド名をダンプ。全ログ `[apiscan]`（fsync）。
  - Hosted Window Test / Test A で `SBSAccessibilityWindowHostingController` が見つからないとき自動実行（`lookup-miss` tag、1 プロセス 1 回）。結果は `[hosted] api-scan result: …` にも出力。
- `KRWHostedScanAppHostingAPI()`（自アプリ内、ローカル runtime、Duo 不要）: 候補フレームワーク（AccessibilityUIService / AccessibilityUtilities / AccessibilityUIUtilities / SpringBoardServices / SpringBoardUIServices / BackBoardServices / FrontBoardServices）を dlopen して `objc_copyClassNamesForImage` で列挙し、さらに自アプリのロード済みイメージ（Accessibility / SpringBoard / FrontBoard / BackBoard / UIKitCore / SwiftUI / WebKit）を同じ keyword で走査。`instancesRespondToSelector:` もログ。Test B から呼ばれ、結果は `class_scan` として出力。

**2) Test A の窓表示修正（`KRECyanideRunSpringBoardWindowOp`）**

- 旧 overlay-poc v11 の実績ある手順に合わせて A1 を再実装:
  - `AXUIPassiveWindow` を `initWithWindowScene:` でフルスクリーン生成（raw `setFrame:` は廃止）。
  - `windowLevel` は `NSNumber numberWithInt:10000010` + KVC `setValue:forKey:@"windowLevel"`。
  - 背景色は旧実装と同じ `CIColor colorWithString:` → `UIColor colorWithCIColor:` 経路（`"0.0 0.8 0.25 0.35"` の半透明緑フルスクリーン）。
  - `UILabel`（`KRECyanideRemoteMakeLabel`: UILabel alloc/init, setText, whiteColor, preferredFontForTextStyle, CIColor 黒背景 0.6, center, translatesAutoresizingMaskIntoConstraints=NO, addSubview）を `KRECyanideRemotePinLabel`（`NSLayoutConstraint constraintsWithVisualFormat:` `H:|-20-[v]` / `V:|-100-[v]`）で配置。
  - `KRECyanideRemoteClickThrough`（`setUserInteractionEnabled:NO`, `_setWindowIgnoresHitTest:` 等の respond するセレクタ）。
  - `setHidden:NO` 後に `isHidden` を読み直して `win1_shown` を判定（`show_call_ok` / `isHidden` / `shown` をログ）。
- **登録失敗でも窓を隠さず session を保持**するよう変更: `ok = win1Shown || registrationOK`。ただし窓が表示できなかった場合のみ失敗クリーンアップ（hide/release + 即 stop）。`sb_win1_shown` / `sb_win2_shown` を結果 dict と status に追加。Stop で `A1-stop` cleanup（hide/release）＋ session stop。
- Test A の失敗理由が「登録 API が存在しない」でも、窓表示の検証結果をオーナーが目視できるようにした。結果 detail は `A1(green,scene,AXUIPassiveWindow) win1_shown=… ctx1=… reg1=… client1=… server1=…; A2(...) win2_shown=… … direct_used=…`。

**3) Test C: SpringBoard WKWebView HTML フォールバック（`KRECyanideRunSpringBoardWebViewOp` / `KRECyanideMinimalSpringBoardWebViewTest`）**

- 1 回の Duo session（live pump ON、Stop まで保持）で:
  1. Test A と同じ手順で SpringBoard の `AXUIPassiveWindow` をフルスクリーン生成（KVC level 10000010、click-through）。
  2. `/System/Library/Frameworks/WebKit.framework/WebKit` を `dlopen(path, RTLD_LAZY|RTLD_GLOBAL)` し handle / `dlerror` をログ。`WKWebView` / `WKWebViewConfiguration` を `r_class` / `objc_getClass` で取得。
  3. `WKWebViewConfiguration alloc/init`、`WKWebView alloc` → `initWithFrame:configuration:` を main thread で `r_msg2_main_raw`（CGRect 402×874、config ポインタ）により生成。
  4. `addSubview:` で窓に追加し、`loadHTMLString:baseURL:nil` で自己完結 HTML をロード。HTML はダーク全画面背景 + 緑カード `KRW WEBVIEW #N`（JS カウンタ + 現在時刻）+ canvas で動く円アニメーション（`requestAnimationFrame`）。画像/ローカル HTTP サーバ不要で、WebContent プロセス側の描画継続を確認できる。
  5. `setHidden:NO` → `isHidden` 検証 → `win_shown` / `add_ok` / `load_html_ok` / webview description をログ。成功なら session 保持（Stop で `testC cleanup release(webView=…)` + `C-stop` hide/release + pump OFF + stop）。失敗時はその場で webview/window を release して stop。
- 結果 dict: `sb_c_webview_shown`, `sb_c_webview`, `sb_c_window`。UI に **Test C: SpringBoard WKWebView HTML fallback** ボタン追加（Test A/B と同列、session held → Stop / Cleanup で掃除）。
- ねらい: accessibility-window-hosting API が iOS 26 で消えても、SpringBoard 所有の窓（Test A で表示確認）に WKWebView/HTML5 HUD を載せれば Home/他アプリ上に表示できる可能性が高い（旧 v0.5/v11 方式の再挑戦）。描画は WebContent プロセス側なので軽い可能性。

**4) entitlement 借用の Cyanide KRW ポート（`app/krw_entitlement.{h,m}` 新規 + `app/pm_walk.c` をターゲットに追加）**

- 参照: cetacean の `hosted_overlay`（`app/hosted_overlay.{h,m}`、OSEntitlementsReadOnly 差し替え）。krw-engine 依存を Cyanide に置換:
  - 読み書きは Cyanide `krw_kreadbuf` / `krw_kwritebuf`、プロセス解決は `proc_find` / `proc_find_by_name` / `proc_task` / `task_get_vm_map`、struct オフセットは 24B156 検証済み値（`p_textvp +0x538` fallback scan、`ubc_info +0x10/+0x50`、`cs_blob` 0x180、`OSEntitlements` 0x28、`ReadOnly` 0xF0）。
  - 物理 aperture の count/table グローバルは Cyanide `KRWContext` の `_target.socketApertureCountPointer` / `socketApertureTablePointer` + `slide` を runtime ivar offset（`_target`）+ `KRWTarget` 構造体定義から取得（`KRWAPILock`/`KRWAPIContext` を使用、vendor 無改変）。
  - 自プロセスの VM walk（`pm_walk.c` の `krewalk_translate`、42-bit、16KiB page）＋ physical aperture range テーブル（`physicalStart/virtualStart/pageCount`、最大 64 range）で、アプリ所有 mmap ページ（fake ReadOnly 0xF0 バイト）の kernel physical-aperture alias を計算。
  - `KRECyanideMinimalEntitlementProbe()`: 自プロセスの `proc → p_textvp → vnode → ubc_info → cs_blob → OSEntitlements H/R`、R の DER/legacy DER/blob(`0xE0`) から keyword 抽出、`csops(CS_OPS_ENTITLEMENTS_BLOB)` XML の前後、キー（hosting / displayable-context / secure-mode / global-capture / system-layers / backboard / no-sandbox / platform / jetsam / memorystatus / hid）有無をログ。
  - `KRECyanideMinimalBorrowEntitlements(donorName)`: donor 候補（指定 donor → assistivetouchd, AccessibilityUIServer, axassetsd, SpringBoard, backboardd, Preferences, assistivecontrolsd, VoiceOver, SwitchControl）を probe。hosting+displayable+secure-mode を全部持つ donor を優先し、無ければ displayable+secure-mode を持つ donor（SpringBoard）を採用。donor の OSEntitlementsReadOnly 0xF0 バイトを mmap ページへコピーし owner を自 OSEntitlements H に差し替え、aperture alias を検証、自 H+0x10 を alias に書いて readback、`csops` XML に displayable/secure（donor が hosting を持つ場合は hosting も）が現れることを確認。失敗時は元の H+0x10 に書き戻して rollback。成功時のみ state を保存。
  - `KRECyanideMinimalRestoreEntitlements()`: H+0x10 を元の raw 値に戻し readback、fake ページを munmap、csops を再ログ。**Stop / Cleanup Exploit は borrowed 状態なら先に自動 Restore してから `kernel_session_shutdown`**（失敗時は stop_ok=NO + 警告表示）。
  - UI: ENTITLEMENTS セクション（READY 時表示）に Donor TextField（空 = auto）、**Probe** / **Borrow Entitlements** / **Restore** ボタンと status 行を追加。Borrow は in-memory のみ（アプリ再起動で消える）、Stop / Cleanup で自動 restore、force-quit 前に Restore/Stop 必須を明記。コーディネータ指示どおり「後段」位置づけの実験的機能。

**5) ビルド/ドキュメント**

- `_tools/gen_xcodeproj.py` に `krw_entitlement.{h,m}`, `krw_hosting_scan.{h,m}`, `pm_walk.{c,h}` を追加し pbxproj 再生成。
- README / REPORT §21 更新。vendored Cyanide は無改変。krw-engine の RemoteCall は不使用。

### 21.3 実機確認手順（オーナー向け、詳細は README）

1. 最新 `hosted-cyanide-latest` を署名・インストール。
2. 起動 → Run Exploit → READY → **Test B**（Duo session 不使用）。`[apiscan] === App hosting API scan begin/end …` と entitlements / CAContext probe（displayId=0）/ SBSAccessibilityWindowHostingController class=0x0 を確認。ローカル窓を **Stop Hosted Window** で非表示。
3. force-quit → 再起動 → Run Exploit → READY → **Test A**（1 session、Stop まで保持）。
   - 画面: フルスクリーン半透明緑 + `KRW TEST A (SpringBoard AXUIPassiveWindow)` ラベルが Home/他アプリ上に出るか確認（旧 v11 手順）。出れば SpringBoard 窓表示ルートは健在。
   - ログ: `testA step1 A1 configured … shown=1`、`[apiscan] …` のイメージ列挙 / class MATCH / responds / method / candidate classes / summary を確認。新 API らしきクラス・メソッドが見つかった場合は共有。
   - アプリに戻り **Stop / Cleanup Exploit**（Test A 窓 hide/release + session stop + kernel shutdown、`requires_reboot=0`）。
4. force-quit → 再起動 → Run Exploit → READY → **Test C**（1 session、Stop まで保持）。
   - 画面: ダーク背景 + 緑カード `KRW WEBVIEW #N`（カウント増加）+ canvas の円アニメーションが Home/他アプリ上に出るか確認。出れば WKWebView/HTML5 HUD フォールバックが成立。
   - ログ: `testC dlopen(WebKit) handle=… dlerror=…`, `step2 WKWebView=…`, `step4 webView=… ok=1`, `step5 … load_html_ok=1 win_shown=1`, `testC result ok=1 …`。失敗時は理由を共有（WKWebView unavailable / init failed / loadHTMLString failed）。
   - アプリに戻り **Stop / Cleanup Exploit** で cleanup（`testC cleanup release(webView=…)`, `C-stop`）。
5. 任意（実験）: 新 API が見つかった場合や displayable-context の効果確認用に、Run Exploit → READY → ENTITLEMENTS の **Probe** → **Borrow Entitlements**（donor 空で auto、必要なら `SpringBoard` など指定）。`[ent]` ログで donor / alias / csops after を確認し、**Test B** で CAContext probe の `displayId` が 1 になるか確認。もしなれば Hosted Window Test（1 Duo）で Home/他アプリ表示を確認。**Restore** または **Stop / Cleanup Exploit** で必ず元に戻してから終了（force-quit しない）。
6. `Documents/krw-engine.log` を共有。

### 21.4 結果の読み方

- **Test A の緑フルスクリーン窓が見える**: SpringBoard 所有 `AXUIPassiveWindow` の表示経路は正常。`[apiscan]` で新 API クラス（例: `…Hosting…`, `…AXUIHost…`, `…WindowHost…`, `…SceneHost…`）と responds/methods が記録されていれば、それが iOS 27 の置換 API 候補。何も MATCH が無ければ、少なくとも SpringBoard/Accessibility/FrontBoard/BackBoard/WebKit のロード済みイメージには旧 hosting 系クラスは存在しない（＝Apple は外部アプリ向け窓ホスト API を削除した可能性が高い）。
- **Test C の HTML HUD が Home/他アプリ上に出る**: accessibility-window-hosting に依存せず、SpringBoard 内 WKWebView + HTML5 で HUD を表示できる（WebContent プロセス描画）。今後の本命フォールバック: アプリ側ローカル HTTP サーバ（HTML5 HUD / メニュー、sync XHR でアプリへ JS→ネイティブ通信）を配信し、SpringBoard 側 WKWebView で読む旧 v0.5/v11 方式へ拡張。SpringBoard 内 window/webview を session stop 後も維持できるか、セッション消費/Stop 運用、タッチ透過、背景描画は次段。
- **Test C が WKWebView unavailable / init failed**: SpringBoard に WebKit が無い/制限されている場合。ログの step2/4 と dlopen handle/dlerror を共有。UIWebView フォールバックや別プロセス（AccessibilityUIService 等）の検討へ。
- **Test B の app class scan**: 自アプリがロードできる範囲のクラス（UIKitCore/SwiftUI/WebKit 等）に hosting 系新クラスがあるか確認。`AXUIHostingController` 等 SwiftUI の UIHostingController は無関係（AccessibilityUIService 内のアラート用）。アプリから直接呼べる新 API が見つかれば次段で実装。
- **Borrow Entitlements**: `[ent]` ログで self H/R、donor 選択、fake ReadOnly alias、csops after の hosting/displayable/secure が 1 になるか確認。Test B の CAContext probe で `displayId` が 1 になれば QuartzCore の displayable ゲートを通過している；0 のままなら `audit_token_cache_lookup` が起動時の権限ビットをキャッシュしている可能性（§21.5）。エラー時は rollback 済み（`self entitlements unchanged/rolled back`）。

### 21.5 未検証項目・次段

- 実機での `[apiscan]` 結果（SpringBoard 内のクラス名/メソッド/responds、共有キャッシュ文字列の remote_read 成否、strstr fallback、イメージ列挙時間・負荷）。新 API が見つかった場合の呼び出し実装は次段。
- Test A の緑フルスクリーン窓が実際に Home/他アプリ上で見えるか（旧 v11 手順の再現確認）。見えない場合は windowScene の選び方 / orderFront / makeKeyWindow / SpringBoard の UIWindow 一覧への登録等を追加検証。
- Test C の WKWebView 生成・`loadHTMLString:`・HTML 描画が SpringBoard 内で成功するか（WebKit dlopen、WKWebViewConfiguration、`initWithFrame:configuration:`、`loadHTMLString:baseURL:`、WebContent プロセスの描画・JS 更新、Home/他アプリ表示、Stop cleanup の webview release）。成功後の本格フォールバック（アプリ HTTP サーバ配信、JS→アプリ sync XHR、HUD/メニュー HTML、session stop 後の永続表示）は次段。
- entitlement 借用ポートの実機検証: Cyanide KRW の `socketAperture*` グローバル取得、PM walk（42-bit/16KiB）、aperture range テーブル、fake ReadOnly alias readback、H+0x10 write/readback、csops after のキー反映、Restore、Stop/Cleanup 自動 Restore。ドナー選定（assistivetouchd/AccessibilityUIServer が常駐するか、SpringBoard フォールバックで displayable+secure-mode が借りられるか）。**kernel write を含むため初回は注意**。test B の CAContext displayId が 1 になるか（succeed しない場合の `audit_token_cache_lookup` キャッシュ対処: 新規 CA クライアント登録の強制 / WindowServer 側キャッシュ書換等）は未検証。
- セキュリティ/制約: 旧 08e136c の TaskRop 経路・krw-engine RemoteCall は不使用、vendored Cyanide 無改変、対象は SpringBoard と自アプリのみ（ゲームプロセス不使用）。

## 22. MCP サーバ + eval_js（任意コード実行ブリッジ）+ ログ取得 — PC からの連続調査（branch `mcp-eval` / Release `hosted-cyanide-mcp`）

### 22.1 目的とブランチ

- 従来はテストのたびに IPA をビルド・インストールする必要があり反復が遅かった。PoC アプリ自身に LAN MCP サーバを載せ、`eval_js` でアプリ内 JavaScriptCore から kernel R/W (`krw.*`)、自アプリ (`app.*`)、SpringBoard (`sb.*`) を同期的に操作し、`get_logs` で fsync 済みログを PC に返せるようにした。
- ブランチ `mcp-eval` は `origin/shafuneko/bobtail`（`4393d0c` 以降）から作成。`bobtail` ブランチ自体は変更していない。CI（`.github/workflows/build.yml`）は `mcp-eval` push でビルドし、Release **`hosted-cyanide-mcp`** を更新する（artifact `KRWTweakPOC-ipa` も従来どおり）。`macos-latest` 混雑時は `workflow_dispatch` の `runner=macos-15-intel` を使用（今回の初回緑ビルドは `macos-latest`、Xcode 26.6 / iOS 26.5 SDK）。
- 対象は従来どおり iPhone18,3 / iOS 27.2.1 (24B156) / ZContainer (LiveContainer)。ゲームプロセスは対象にしない。

### 22.2 実装ファイル

| File | 内容 |
| --- | --- |
| `app/mcp_server.h` / `app/mcp_server.m` | 旧 krw-engine ベースの MCP を置き換え。POSIX socket の LAN MCP（`POST /mcp`、JSON-RPC 2.0、Bearer / X-API-Key、1 接続 1 detached pthread、ツール実装・スレッド直列化・HTTP ログ）。`KREMCPServerAutoStart` / `KREMCPBridgeSetWorkQueue` / `KREMCPServer` / `KREHandleMCPJSONRPC` / `KREMCPHandleTool` を公開。 |
| `app/mcp_eval_js.h` / `app/mcp_eval_js.m` | `eval_js` 本体。JavaScriptCore の `JSGlobalContext` を毎回生成し、`krw.*` / `app.*` / `sb.*` の C コールバックを登録。タイムアウト（`JSContextGroupSetExecutionTimeLimit` を `dlsym`、ネイティブ側は `KREMCPEvalRemainingMs()`）、例外処理、サイズ上限、`[mcp][js]` 監査ログ、`KREMCPEvalJavaScript` 結果辞書。 |
| `app/mcp_eval_prelude.js` | JS 側 prelude（bundle resource、`mcp_eval_prelude` としてコピー）。`hex` / `toHex` / `unhex` / `bytesToHex` / `console` / `log` / `sleep_ms` / `krw` / `app` / `sb` の JS ラッパーと `__kreDescribe`。 |
| `app/cyanide_minimal.h` / `app/cyanide_minimal_bridge.m` | `KRECyanideMinimalDuoInitHold(pump_ms)`、`KRECyanideMinimalRuntimeState()`、`KRECyanideMinimalStatus()` の拡張（Duo 状態・can_reexploit・kernel_stopped 等）、`KRECyanideMinimalHostedLogPath()`、clean Stop フラグ。 |
| `app/cyanide_minimal_log.m` | `krw-hosted.log` ミラー（`[hosted]` / `[keepalive]` / `[duo]` / `[apiscan]` / `[HUD]` 行を fsync）と `KRECyanideMinimalHostedLogPath`。 |
| `app/CyanideMinimalApp.swift` | 起動時に workQueue 登録・silent-audio keep-alive 自動開始・MCP 自動開始。UI 上部にシアンの MCP カード（URL・token・ツール概要）を追加。`refreshLogs()` で MCP 状態と `KRECyanideMinimalRuntimeState()`（exploitReady / usedUp / sessionHeld / stopped / hosted visible / ctx）を同期。`@_cdecl` の audio hook（`KREMinimalAudioKeepAliveStart` / `Stop` / `Active`）を追加。 |
| `app/cyanide_minimal_bridging.h` | `mcp_server.h` を Swift に公開。 |
| `_tools/gen_xcodeproj.py` | `mcp_server.m`, `mcp_eval_js.m`, ヘッダ、`mcp_eval_prelude.js`（Resources）を追加。 |
| `_tools/mcp_client.py` | 新ツール一覧（12 ツール）向けのスモークテストに更新（401、initialize、ping、tools/list、eval_js の krw/app ブリッジと sb.* セッションゲート、get_logs engine/hosted）。 |
| `.github/workflows/build.yml` | `mcp-eval` を push トリガに追加。`refs/heads/mcp-eval` では Release `hosted-cyanide-mcp` を publish（notes に MCP/eval_js 説明）。 |

### 22.3 MCP サーバ

- **起動:** `CyanideMinimalModel.init()` が `KREMCPBridgeSetWorkQueue(workQueue)` → `startAudioKeepAlive()` → `KREMCPServerAutoStart()` を呼ぶ。`0.0.0.0:8765` に bind、失敗（EADDRINUSE/EACCES）時は ephemeral port にフォールバックし、実ポートを `getsockname` で取得。トークンは起動ごとに `arc4random_buf` 16 バイト → 32 hex 文字。URL (`http://<LAN-IP>:<port>/mcp`, en0 優先) と token は UI の MCP カードに表示し、`[mcp] server listening on 0.0.0.0:<port> endpoint=… token=…` と `[mcp] tools: …` を `krw-engine.log` に fsync 出力する。
- **認証:** `Authorization: Bearer <token>` または `X-API-Key: <token>`（定数時間比較）。未認証は 401 + `WWW-Authenticate: Bearer`、`[mcp] http 401 … from <peer>` を記録（token はログに出さない）。`OPTIONS` は認証不要で 204。
- **プロトコル:** `initialize`（protocolVersion をクライアント値または `2025-06-18` で返し、capabilities.tools / serverInfo `{krw-tweak-poc-cyanide-mcp, mcp-eval-1}` / instructions を返す。client 名を `[mcp] rpc initialize client=…` に記録）、`notifications/initialized` 等の通知は HTTP 204、`ping` → `{}`、`tools/list` → 12 ツール（説明 + inputSchema）、`tools/call` → `{content:[{type:text,text}], isError}`。未知メソッドは `-32601`、不正 params は `-32602`、parse error は `-32700`。JSON 応答（`application/json; charset=utf-8`）で、`scripts/mcp_engine_driver.py` の JSON / SSE 両対応クライアントで利用可能。`GET /` は説明テキスト、`GET /mcp` は 405、`OPTIONS` は 204。
- **ツール一覧（12）:** `engine_status`, `get_logs`, `run_exploit`, `stop_exploit`, `duo_init_hold`, `duo_stop`, `duo_status`, `hosted_window_start`, `hosted_window_stop`, `test_a`, `test_b`, `eval_js`。仕様は README の表を参照。
- **スレッド:** accept loop は接続ごとに detached pthread を生成。状態変更ツールは `gMcpToolLock` で直列化し、さらに Swift の serial `workQueue` 上で実行（`KREMCPBridgeSetWorkQueue` で登録; `dispatch_sync`、workQueue 上なら直接実行）。`engine_status` / `get_logs` / `duo_status` はロックを取らず HTTP スレッドで応答するため、長時間の `run_exploit` / `eval_js` 中でもログや状態を取得できる。UIKit 操作（ローカル hosted window / audio）は `dispatch_sync(main)`。MCP からの `run_exploit` / `stop_exploit` / `duo_init_hold` / `hosted_window_start` / `test_a` / `test_b` の結果は `KRECyanideMinimalRuntimeState()` 経由で 0.6 s ごとに SwiftUI 状態へ反映される。
- **内部状態の注意:** `kernel_session_ready()` は Terminus カーネル検証 read を行い、`krw_is_ready()` は `KRWAPILock` を取る（このロックは `kernel_session_start`/`shutdown` の間ずっと保持される）。そのため UI タイマー（メインスレッド）や `eval_js` ブリッジの毎回チェックには使わず、ロック不要な `terminus_backend_is_active() && g_kernel_base != 0` を使う（`KRECyanideMinimalRuntimeState`, `KRECyanideMinimalStatus`, `KREJSRequireKrw/Duo`, MCP ガード）。`KRECyanideMinimalDuoInitHold` も開始時の安価チェック + `KRECyanideStartRemoteSession` 内の `kernel_session_ready()` のみ。カーネル R/W 自体（`krw_kreadbuf`/`krw_kwritebuf`）は workQueue 上で実行され、HTTP の `engine_status`/`get_logs` はロックを取らず応答できる。
- **音声 keep-alive:** 起動時に `startAudioKeepAlive()` を自動実行（従来は Hosted Window Test 時のみ）。これにより foreground/background どちらでも MCP が応答する。`stop_exploit` は UI の Stop と同じく audio を停止する（background 継続が必要なら再起動、または `hosted_window_start` / `test_b` で再開）。

### 22.4 eval_js

- **実行:** `KREMCPEvalJavaScript(code, timeout_ms, &isError)` が `NSRecursiveLock` で単一実行を保証し、`JSGlobalContextCreate(NULL)` で毎回新しい JS コンテキストを作成。prelude（bundle の `mcp_eval_prelude.js`）を評価後、ユーザーコードを `JSEvaluateScript`。結果は prelude の `__kreDescribe` で `{type, text, json}` に整形し、`{ok, result, result_type, result_json, logs, console, error, timed_out, timeout_ms, elapsed_ms}` を返す。コンテキストは終了時に解放（`gKREJSEvalRetainedObjects` の app 側 NSString も解放）。
- **ブリッジ（すべて同期 C コールバック）:**
  - `krw.*`: `ready/info/base/slide/lastError`, `read`（`krw_kreadbuf`, 1..65536B）, `readBytes`, `read8/16/32/64`, `write`（`krw_kwritebuf`, ≤4096B）, `write8/16/32/64`。`krw_is_ready()` が false なら明確なエラー。read/write は `[mcp][js] krw.read/write …` を記録。
  - `app.*`: `class`（`objc_getClass`）, `classList`（`objc_getClassList` + `class_getName`, ≤20000、filter）, `sel`（`sel_registerName`）, `nsstr`/`nsstring`（NSString を eval 中保持）, `responds`, `dlopen`（dlerror 返却）, `dlsym`, `msg`（`objc_msgSend`、4 引数まで、`@try/@catch` で NSException → JS 例外）。
  - `sb.*`: `class`（`r_class`）, `sel`（`r_sel`）, `responds`（`r_responds`）, `nsstr`（`r_nsstr_retained`）, `msg`（`r_msg2`/`r_msg`）, `msgMain`（`r_msg2_main`/`r_msg_main`）, `callName`（`r_dlsym_call`, 8 引数・timeout）, `dlopen`（`r_alloc_str` + `r_dlsym_call("dlopen")` + `dlerror` → `{ok, handle, call_ok, dlerror}`）, `malloc/free`, `read/write/read8/16/32/64`（`remote_read`/`remote_write`）, `classList/findClasses`（SpringBoard 内 `objc_getClassList` を remote malloc バッファに取得 → pointer 配列を `remote_read` バッチ読み → 各クラス名を remote `class_getName` + NUL 終端 read で回収。≤20000、filter は大文字小文字無視、`max` 指定可、`timeout_ms` を超えたら scanned/total 付きエラー）, `nsvalueRect`（remote `malloc(16)` + `remote_write` 4 doubles + `+[NSValue valueWithBytes:objCType:]`、CGRect 型文字列、retain して返す）, `makeWindow`（remote `alloc` + `initWithWindowScene:`/`init`、KVC frame/windowLevel、CIColor 背景、`setHidden:NO` + `makeKeyAndVisible`、`AXUIPassiveWindow` 不在時 `UIWindow` fallback）, `retain/release`, `lastOk/lastMainOk`, `sessionActive`。
- **RemoteCall 制約:** `msg`/`msgMain`/`app.msg` は整数/ポインタ引数 4 個まで（浮動小数・構造体の引数/戻り値は不可）。CGRect は既存の `NSValue valueWithBytes:objCType:` 回避策（16B を remote malloc に置き `bytes` ポインタを渡す）を踏襲。`makeWindow` は frame/windowLevel を KVC で設定する。
- **sb.* セッションゲート:** `terminus_backend_is_active() && krw_is_ready()` でない場合、`remote_call_duo_session_active() && TerminusDuoGeneralSessionActive() && krw_duo_general_session_active()` でない場合は明確な JS 例外。usedUp=1 / `terminus_backend_needs_reopen()` は「force-quit and reopen the app, run run_exploit, then duo_init_hold」、`TerminusDuoCleanupRequiresReboot()` は relaunch/reboot の案内。Stop / Cleanup 後は「kernel session is stopped or not started」。
- **タイムアウト:** `JSContextGroupSetExecutionTimeLimit`（`dlsym(RTLD_DEFAULT, ...)`、`JSContextGroupSetExecutionTimeLimit(group, seconds, callback, NULL)` を評価前後に設定/解除）で純粋 JS ループを中断。コールバックは `gKREJSEvalTimedOut` を立て、終了後 `timedOut=YES`・`ok=NO`・エラー文字列を返す。ネイティブブリッジ（`sb.classList`、`sleep_ms`）は `KREMCPEvalRemainingMs()` で残り時間を確認し、超えたら JS 例外を返す。`sleep_ms` は 1 回 ≤5000 ms かつ残り時間以内。`eval_js` の timeout は 100..120000 ms（既定 15000）。
- **監査ログ:** `[mcp] tools/call name=eval_js args={"code":"…"}`（MCP 層）と `[mcp][js] eval_js done ... code="…" result="…" error="…"`、ブリッジ監査（1 eval あたり 400 行上限、`krw.write`/`sb.write` は常に記録）、console（ログは 200 行・応答は 500 行上限）。すべて `KRECyanideMinimalLogLine` で fsync。
- **上限:** code 256KiB、`krw.read`/`sb.read` 65536B、`krw.write` 4096B、`sb.write` 65536B、`sb.malloc` 16MiB、`sb.classList` 20000 classes。`app.classList` 30000 ではなく 20000 上限。`log` 1 行 4000 文字まで。

### 22.5 ログと UI

- `get_logs` は `krw-engine.log`（既定、UI のログ表示と同じ内容）と `krw-hosted.log`（`[hosted]`/`[keepalive]`/`[duo]`/`[apiscan]`/`[HUD]` 行のミラー。無い場合は engine ログを同タグでフィルタ）、`krw-tweak-inject.log` の末尾 N 行を返す。ファイルは最大 8MB の末尾を読み、`tail` は 1..5000 行（既定 200、`count` エイリアス対応）。ログ書き込みは既存どおり 1 行ごとに `write(2)` + `fsync(2)`。
- UI の MCP カードは画面上部（タイトル説明の直下、Run Exploit ボタンの上）に常時表示。`POST <endpoint>` と `Token: <token>` を選択可能な等幅テキストで表示し、MCP 状態は `KREMCPSharedServer()` から 0.6 s ごとに更新。

### 22.6 実機確認手順（オーナー向け）と未検証項目

1. Release `hosted-cyanide-mcp` の unsigned IPA（SHA256 は Release notes / `KRWTweakPOC.ipa.sha256`）を ZContainer / LiveContainer にインストールして起動。
2. 画面上部のシアンのカードに `POST http://<LAN-IP>:8765/mcp` と `Token: …` が出ることを確認（8765 が使用中なら ephemeral port の表示）。`Documents/krw-engine.log` に `[mcp] server listening … token=…` と `[mcp] tools: …` があること。
3. PC から `python _tools/mcp_client.py http://<LAN-IP>:<port>/mcp <token>` を実行（401 / initialize / ping / tools/list / engine_status / duo_status / eval_js krw/app ブリッジ / sb.* ゲート / get_logs engine+hosted を確認）。grampus の `scripts/mcp_engine_driver.py --url … --token … tools` / `call engine_status '{}'` も確認。
4. `run_exploit` → `READY`（UI の表示も READY に同期される）。`engine_status` で `kernel_ready=1`, `kernel_base/slide`, `profile` を確認。`eval_js` で `krw.ready()`, `krw.base()`, `krw.read64(...)`（読める範囲で）。
5. `duo_init_hold {"pump_ms":25}` → `ok=1, duo_pid>0`。`eval_js` で `sb.class('UIApplication')`, `sb.callName('getpid', [])` → SpringBoard pid、`sb.dlopen(...SpringBoardServices..., 0x101)`。続けて `sb.classList('Hosting')`（必要なら `timeout_ms` を 60000 等に上げる）、`sb.findClasses('AXUIHost')`。`sb.nsvalueRect` / `sb.makeWindow({className:'AXUIPassiveWindow', ...})` で窓作成実験。`get_logs` で `[mcp]` / `[mcp][js]` 行を確認。
6. `hosted_window_start`（keep_session 0/1）/ `hosted_window_stop`、`test_a` / `hosted_window_stop`、`test_b` が UI ボタン相当の結果を返すことを確認。
7. アプリを Home に送って（background）も MCP が応答し続けること（silent-audio keep-alive）。`get_logs file=hosted` で `[hosted] scene_phase=background` 等が見えること。
8. `duo_stop` → `stop_exploit` → UI が `STOPPED — safe to close` に同期、`safe_to_close_app=1`, `requires_reboot=0` を確認。force-quit → 再起動 → `run_exploit` → `duo_init_hold` が再度通ること（デバイス再起動不要）。

**未検証（実機）:** MCP サーバの起動・bind・LAN 到達性（iOS 27.2.1 / LiveContainer、NSLocalNetworkUsageDescription の許可プロンプト含む）、background での応答継続、`mcp_engine_driver.py` での initialize/tools/list/tools/call/get_logs/eval_js、`run_exploit`/`stop_exploit` の MCP 経由動作と UI 同期、`duo_init_hold` の held セッション + live pump の安定性と `duo_stop` クリーンアップ、`sb.*` 各ブリッジ（`r_msg2`/`r_msg2_main`/`r_dlsym_call`/`remote_read`/`remote_write`/`sb.nsstr`/`sb.nsvalueRect`/`sb.makeWindow`）、`sb.classList` の実機でのクラス数・所要時間・文字列 read 成否（`remote_read` の共有キャッシュ文字列制限の影響）、`sb.dlopen` の dlerror 読み取り、`krw.read/write` の実機動作、`eval_js` のタイムアウト（純粋 JS ループでの `JSContextGroupSetExecutionTimeLimit` の中断、ネイティブブリッジの残り時間チェック）、JavaScriptCore における `JSContextGroupSetExecutionTimeLimit` シンボルの存在（`dlsym` 不可時はログに警告が出てブリッジ側チェックのみになる）、`get_logs file=hosted` のミラー、`app.msg` の実機呼び出し。

### 22.7 CI / Release

- 初回実装 commit `fc4bef9` で ARC の `Class *classes = calloc(...)` エラーを CI が検出 → `9b62df9` で `Class __unsafe_unretained *` キャストに修正し、`macos-latest` で **CI 緑**（run `52800065821`）。`KRWTweakPOC.ipa` の SHA256 は `8d17908732096fb5da2dd58052cd14e1fcc2e08b26d21a4ec1b8f96b9430ca0a`（commit `9b62df9` 時点）。Release **`hosted-cyanide-mcp`** が作成され、`KRWTweakPOC.ipa`, `KRWTweakPOC.ipa.sha256`, `tweak-dylibs.sha256`, 4 つの `Krwtweak-*.dylib` を添付。最終ドキュメント更新コミット後の最新 SHA256 は Release notes / `KRWTweakPOC.ipa.sha256` を参照。

### 22.8 実機 MCP テストでのカーネルパニック（2026-12-30）を受けた安全対策・タイムアウト整理・クラス列挙高速化・ログ強化

#### オーナー報告の事象

1. `ping` / `status` / `tools` / `eval_js` 基本（`1+1`, `sb.sessionActive`, `app.findClasses('Hosting')`）は成功。
2. `duo_init_hold(pump_ms=25)` 成功（Duo held、`sessionActive=true`）。
3. `sb.findClasses('Hosting')` を `eval_js timeout_ms=40000` で実行 → 40 秒でタイムアウト。
4. その後 `eval_js` で自アプリの `app.dlopen()` を 6 フレームワーク（AccessibilityUIService / AccessibilityUtilities / SpringBoardServices / AccessibilityUIUtilities / **SpringBoard.framework/SpringBoard** / FrontBoardServices）に対して実行し、`app.findClasses()` でキーワード検索する JS を実行 → リクエスト abort → **端末パニック/再起動**。

仮説: 危険な platform daemon バイナリ（`SpringBoard.framework/SpringBoard`）を自アプリに `dlopen` した、またはその直後のローカルクラス列挙でアプリがクラッシュし、**KRW carrier が有効なままアプリが落ちたため** sbflush 系パニック → 再起動。パニックログはオーナーに依頼中（未取得）。

#### (1) 安全性: 危険な `dlopen` のブロックと carrier 注意の明記

- `app/mcp_eval_js.m` に `KREMCPDangerousDlopenReason(path)` を追加し、`app.dlopen` と `sb.dlopen` の両方で以下を **JS Error でブロック**（`[mcp][js] app.dlopen BLOCKED path=… reason=…` を fsync ログしてから Error 返却）:
  - `/springboard.framework/`, `/springboard.app/`, `/backboard.framework/`, `/frontboard.framework/`, `/usbmo.framework/`
  - 最終コンポーネントが `springboard`, `backboard`, `frontboard`, `backboardd`, `frontboardd`
  - 既知の app-loadable フレームワーク（AccessibilityUIService, AccessibilityUtilities, AccessibilityUIUtilities, SpringBoardServices, SpringBoardUIServices, BackBoardServices, FrontBoardServices）は許可（Test B の `KRWHostedScanAppHostingAPI()` が既に自アプリで dlopen している実績）。
- `app.dlopen` / `sb.dlopen` は **呼び出し前**に `BEGIN path=… flags=…`、完了後に `result path=… handle=… error/dlerror=…` を fsync 記録するようにした（dlopen 中にクラッシュしても最後のパスがログに残る）。
- README 冒頭の MCP セクションに **Safety warning** を追加: 「KRW carrier は Stop / Cleanup Exploit（`kernel_session_shutdown` → `krw_deinit`）で解放が必要。**kernel session 有効中にアプリがクラッシュ/force-quit すると carrier が残り、カーネルパニック/再起動の危険**。`stop_exploit` / UI Stop を必ず実行してから閉じる。`app.dlopen` の platform daemon はブロック済み」。`run_exploit` 成功時にも `[mcp] WARNING: kernel R/W carrier is now active; …` をログ出力。UI の MCP カードにも安全注意を表示。
- パニック時のログ確認用に、状態変更 MCP ツールは実行前に `[mcp] tools/call begin name=… args=…` を fsync 出力し、`eval_js` は実行前に `[mcp][js] eval_js begin timeout_ms=… code="…"`（最大 3000 字、改行等は `\n` エスケープ）を fsync 出力するようにした。

#### (2) `eval_js` タイムアウト時の RemoteCall 途中状態の確認

- 実装確認: `sb.*` の RemoteCall はすべて同期（`r_dlsym_call` / `r_msg` / `r_msg2` / `r_msg2_main` / `remote_read` / `remote_write`）で、1 回の呼び出しが `r_last_call_ok()` / `r_last_main_ok()` を返して完了してから JS に戻る。タイムアウト処理は **`pthread_cancel` や in-flight RemoteCall の中断を行わない**。
  - 純粋 JS ループ: `JSContextGroupSetExecutionTimeLimit` のコールバックが `gKREJSEvalTimedOut=YES` を立てて JSC が実行を終了。RemoteCall は実行されていない。
  - ネイティブループ（`sleep_ms`, `sb.probeClasses`, `sb.fullClassList`, `sb.images`）: 各ループが `KREMCPEvalRemainingMs()` を定期確認し、期限超過時は **リモート malloc バッファを free してから** JS タイムアウト Error を返す（in-flight の RemoteCall はない）。
  - `KREMCPEvalJavaScript` は `gKREJSEvalDeadlineNs` を `@finally` で必ず 0 に戻し、JSContext を解放し、MCP には `{ok:false,timed_out:true,error:…}` を返す。Duo セッションは held のまま維持され、後続の `eval_js` または `duo_stop` / `stop_exploit` に進める。
- ただし実際の 40 秒タイムアウトは「JSC の中断」ではなく、`sb.findClasses` の C ループが期限を検知して Error を返したものと考えられる（`JSContextGroupSetExecutionTimeLimit` は C コールバック中は割り込めないため）。タイムアウト時に `[mcp][js] eval_js timeout note: no RemoteCall cancellation/pthread_cancel used; every sb.* call is synchronous and completed before returning; remote_duo=… duo_active=… kernel_active=…` をログするようにし、`eval_js done` ログにも `remote_duo` / `last_remote_ok` を追加した。
- 残る注意点: `JSContextGroupSetExecutionTimeLimit` が利用できない環境では純粋 JS 無限ループを JSC 側で止められない（`dlsym` 不可時は警告ログ）。ネイティブブリッジの期限チェックは常に有効。実機での JSC タイムアウト中断と Duo セッション継続は未検証（§22.6/§22.8 末尾）。

#### (3) `sb.*` クラス列挙の高速化と Duo transport の実測/ソース確認

- **Duo transport の読み書きサイズ:** `remote_read` は `krw_duo_general_read` → `RCDuoGeneralReadTarget` で **8 or 16 バイトごとに 1 回の RCDuoRemoteDispatch** を行う（`vendor/cyanide/Cyanide/terminus/sources/krw/duo_milestone.m`）。`remote_write` は `RCDuoGeneralWriteTarget` で 80 バイトごと。したがって `sb.read(addr, len)` は 65536 バイトまでプロトコル上切り捨てられないが、**読み出しコストは 16 バイトごとに 1 RemoteCall ラウンドトリップ**で線形増加する（64 KiB で数千回）。これが旧 `sb.findClasses`（全クラスについて `class_getName` + 名前文字列読取 + pointer 配列 bulk read）が 40 秒を超えた主原因。旧実装は 1 eval の監査ログ上限や 50ms settle ではなく、単純に RemoteCall 往復数が膨大（概算 3 万回超）だった。
- **新 `sb.findClasses(filter?, opts?)`（既定 = 高速 candidate probe）:** `app/mcp_eval_prelude.js` で候補クラス名を生成（curated hosting/overlay リスト約 40 名 + 24 prefixes × 15 suffixes × filter variants、上限 900 名。`'Hosting'` で約 406 候補）。C 側 `__sb_probeClasses` は **リモート malloc 256B バッファを 1 回だけ確保**し、候補ごとに `remote_write(name)` + `r_dlsym_call("objc_getClass", buffer)` のみ（settle なし・`class_getName` なし・クラス名文字列の再読取なし）で存在確認し、見つかった `{name, cls}` を返す。約 400 候補 × 2〜3 往復 ≈ 1000 往復で、数秒以内を目指す。結果は `sb.findClasses` 側で filter 一致のみに絞る。
  - 既存の `objc_getClassList` + `class_getName` 全列挙は `sb.fullClassList(filter?, max?, limit?)`（または `{mode:'full'}`）に分離。`max` 既定 3000（上限 20000）、`limit` で一致数上限の早期終了、クラス名読取は 16 バイト先行 + 32 バイト刻みの最適化、16 クラスごとに期限確認。遅いことを明示し、タイムアウト時は scanned/total と高速 probe への誘導エラーを返す。
  - 追加ブリッジ: `sb.probeClasses(namesArray)`（明示候補の probe、`{name, cls}` 配列）、`sb.images(filter?)`（`_dyld_image_count` + `_dyld_get_image_name` + remote `strlen`/read で SpringBoard のロード済みイメージ一覧を取得。pid/generation 単位でキャッシュし、初回に `enumerated/failures/elapsed_ms/interesting=[SpringBoard/Accessibility/FrontBoard/BackBoard/UIKit/WebKit]/paths=…` をログ。自アプリではなく SpringBoard 内の一覧なので、候補フレームワークを `sb.dlopen` → `sb.class`/`sb.probeClasses` で probe する調査に使える）。
  - `sb.classList(filter?, opts?)` は `sb.findClasses` と同じ高速 probe 既定に変更（旧 `sb.classList(filter, max)` の数値第 2 引数は `{mode:'full', max}` として解釈）。
- 既知の注意: probe は curated + 命名規則ベースの候補列挙であり、**全クラスの網羅列挙ではない**。未知の新 API 名は `sb.findClasses(filter)` の候補生成で拾えない可能性があるため、必要なら `sb.images()` で対象フレームワークを確認し、`sb.dlopen` + `sb.probeClasses([...])` で追加候補を試すか、`sb.fullClassList(filter, max, limit)` を大きな `timeout_ms`（例 120000）で実行する。

#### (4) ログ強化一覧

- `[mcp] tools/call begin name=… args=…`（状態変更ツール実行前、eval_js は code 1200 字まで）
- `[mcp][js] eval_js begin timeout_ms=… code="…"`（最大 3000 字、fsync）
- `[mcp][js] app.dlopen BEGIN/BLOCKED/result path=… flags=… handle=… error=…`
- `[mcp][js] sb.dlopen BEGIN/BLOCKED/result path=… handle=… call_ok=… dlerror=…`
- `[mcp][js] app.msg CALL obj=… sel=… a1..a4=…`、`sb.msg/msgMain CALL obj=… sel=… a0..a3=…`、`sb.callName CALL name(args…) timeout=…`（危険な呼び出しの前に記録）
- `[mcp][js] sb.probeClasses candidates=… probed=… found=… failures=… elapsed_ms=… timed_out=…` + MATCH ログ
- `[mcp][js] sb.fullClassList total=… scanned=… matched=… failures=… filter=… max=… limit=… elapsed_ms=… timed_out=…`
- `[mcp][js] sb.images enumerated=… failures=… elapsed_ms=… interesting=[…] paths=…`
- `[mcp][js] eval_js done ok=… timed_out=… elapsed_ms=… remote_duo=… last_remote_ok=…` + timeout note
- `[mcp] WARNING: kernel R/W carrier is now active; …`（run_exploit 成功時）

#### 修正ファイル（このフォローアップ）

- `app/mcp_eval_js.m`: `KREMCPDangerousDlopenReason`, 短縮 C 文字列リーダ, C string via strlen, `KREMCPRemoteImagePaths` キャッシュ, `sb.probeClasses` / `sb.images` / `sb.fullClassList` コールバック, `app.dlopen`/`sb.dlopen` ブロック & 事前ログ, `app.msg`/`sb.msg`/`sb.msgMain`/`sb.callName` CALL ログ, `eval_js begin/done` ログ強化, `__sb_classList` 登録を `__sb_probeClasses`/`__sb_images`/`__sb_fullClassList` に置換。
- `app/mcp_eval_prelude.js`: 候補クラス生成 (`KRE_CURATED_CLASSES`, `KRE_CLASS_PREFIXES`, `KRE_CLASS_SUFFIXES`, `classCandidates`), `sb.findClasses/classList` を高速 probe 既定に変更, `sb.fullClassList`, `sb.probeClasses`, `sb.images` 追加。
- `app/mcp_server.m`: eval_js 説明更新（安全・高速 probe・carrier 警告）、`tools/call begin` 事前ログ、run_exploit 成功時 carrier WARNING ログ、code preview 1200 字化。
- `app/CyanideMinimalApp.swift`: MCP カードに高速 probe/images と安全注意を追記。
- `_tools/mcp_client.py`: `app.dlopen` の SpringBoard ブロック確認テストを追加。
- `README.md` / `REPORT.md`: 安全警告、`sb.findClasses` 仕様変更、`sb.probeClasses`/`sb.images`/`sb.fullClassList`、transport 16B/80B 特性、timeout 時の RemoteCall 扱い、ログ一覧を追記。

#### 実機未検証項目（この修正版）

- パニックログの確認と、`SpringBoard.framework/SpringBoard` の app.dlopen が実際の原因だったかの確定（オーナー依頼中）。
- `app.dlopen` ブロック（SpringBoard / BackBoard / FrontBoard / Usbmo / *boardd）が JS Error を返し、安全な 5 フレームワークは従来どおりロードできること。
- 高速 `sb.findClasses('Hosting')` の実機での候補数・所要時間・検出結果（期待: 数秒以内、旧 40 秒タイムアウトの解消）。candidate probe が iOS 27 の新 hosting API クラスを見つけられるか（見つからない場合は `sb.images()` + `sb.probeClasses` / `sb.fullClassList` で追加調査）。
- `sb.probeClasses`、`sb.images`（初回列挙の時間とキャッシュ、`_dyld_get_image_name` の文字列読み取り）、`sb.fullClassList`（`max`/`limit`/タイムアウト）。
- `eval_js` タイムアウト時に Duo セッションが held のまま整合し、後続 `eval_js` / `duo_stop` / `stop_exploit` が正常に動くこと。
- 新しい事前ログ（`eval_js begin`, `tools/call begin`, `app.dlopen BEGIN`, `sb.* CALL`）がクラッシュ時の最後の手掛かりとして機能すること、および `eval_js` の純粋 JS 無限ループでの JSC タイムアウト中断。
- `run_exploit` の carrier WARNING ログ、UI MCP カードの表示（lineLimit 5）。

### 22.9 `origin/shafuneko/bobtail` 最新（2f3bd93 / cfd0579）のマージと C2 系 MCP ツール追加

- `mcp-eval` に `origin/shafuneko/bobtail` 最新（`2f3bd93`: Test C2 no-hold / 透明・タッチ貫通 HUD / heavy-light HTML / loopback HUD HTTP / Cleanup Old HUD Windows / held heartbeat。親コミット `cfd0579`）をマージした。コンフリクトは C2 側の新機能を優先しつつ、MCP 側の安全対策（platform daemon の `app.dlopen`/`sb.dlopen` ブロック、fast `sb.findClasses` probe、`sb.probeClasses`/`sb.images`/`sb.fullClassList`、クラッシュ解析ログ、lock-free readiness）をすべて維持した。
- 追加ファイル/関数: `app/krw_hud_http_server.{h,m}`（`KREHUDHTTPServerStart/Port/Status/StatusText`, 127.0.0.1:18765..18784 loopback ready/tick/hide ビーコン）、`KRECyanideMinimalSpringBoardWebViewTestEx(lightHTML, holdSession, autoHideSeconds)`、`KRECyanideMinimalSpringBoardHUDCleanup()`、透明 window/WKWebView/scrollView 設定、`KRECyanideHideStaleSpringBoardHUDWindows`、HUD tag `0x4b525748`/`accessibilityIdentifier` 付与、Swift の `hostedWebViewLightHTML` トグル / `hudHTTPStatus` / `logHeldHeartbeatIfNeeded` / Test C2 / Cleanup Old HUD ボタン。`_tools/gen_xcodeproj.py` と Xcode プロジェクトに `krw_hud_http_server.{h,m}` を追加。
- **MCP ツール追加（tools/list は 12 → 16 ツール）:**
  - `test_c`（args: `light?` bool / `"light"`/`"heavy"`、`keep_session?` default true、`auto_hide_sec?` default 0; `keep_session=false` なら default 300）: 音声 keep-alive を確保（main）→ workQueue で `KRECyanideMinimalSpringBoardWebViewTestEx(light, hold, autoHide)` を実行。UI の **Test C** 相当（held なら `hosted_window_stop` / `duo_stop` / `stop_exploit` で window/webview を掃除）。ガード: kernel ready、Duo が active/held でない、usedUp=0。結果に `test`, `light`, `keep_session`, `auto_hide_sec`, `result`（`sb_c_*` 含む）, `log_tail`。
  - `test_c2`（args: `light?` default false=heavy、`keep_session?` default false、`auto_hide_sec?` default 300）: 同じ `...WebViewTestEx` を hold=false で実行。Duo セッションは即停止（pump OFF → `TerminusDuoGeneralSessionStop`）、SpringBoard HUD window/WKWebView は意図的に残置、アプリの音声 keep-alive + loopback HUD HTTP サーバは継続。UI の **Test C2 (no hold)** 相当。
  - `cleanup_old_hud`: UI の **Cleanup Old HUD Windows** 相当。workQueue で `KRECyanideMinimalSpringBoardHUDCleanup()` を実行（新規 Duo セッション 1 回、KRW tag/identifier の SpringBoard HUD window と subview を `setHidden:YES`（release しない）、即 stop）。結果 `sb_hud_cleanup_hidden`, `init_ok`, `op_ok`, `stop_ok`, `used_up`, `log_tail`。
  - `hud_http_status`: `KREHUDHTTPServerStatus()` + `KREHUDHTTPServerStatusText()` に加え、`krw-engine.log` の直近 25 件の `[hudhttp]` 行（READY/TICK/HIDE/REQUEST）を `recent_hudhttp` として返す。`engine_status` にも `hud_http` を追加。
  - `get_logs` は従来どおり `file=engine|hosted|inject`（`[hudhttp]` 行は engine ログに入る。`hosted` は `[hosted]`/`[keepalive]`/`[duo]`/`[apiscan]`/`[HUD]` のみ）。MCP の `test_c`/`test_c2`/`cleanup_old_hud` は状態変更ツールとして tool lock + workQueue で直列化し、`[mcp] tools/call begin/end` を fsync 記録する。
- `_tools/mcp_client.py` の必須ツール一覧を 16 ツールに更新し、`hud_http_status` と `app.dlopen` SpringBoard ブロックのスモークチェックを追加。CI workflow の `hosted-cyanide-mcp` release notes も 16 ツール + C2 説明に更新。README の MCP ツール表・eval_js 節・C2 節を統合。
- 実機未検証（このマージ版）: MCP `test_c`/`test_c2`（light/heavy、keep_session、auto_hide_sec）が UI ボタン同等に透明・タッチ貫通・session 即停止・held heartbeat・hudhttp READY/TICK/HIDE を再現するか、`hud_http_status` の recent_hudhttp が期待どおり返るか、`cleanup_old_hud` が前回 C2 HUD を隠せるか（新規起動 + 1 Duo session）、MCP 経由 C2 後の `stop_exploit` が `safe_to_close_app=1` で終わるか、`get_logs` 3 種の回帰、UI と MCP の hostedSessionHeld / sessionConsumed 同期。


---

---

## 23. オーナー成功報告（4393d0c: Test A / Test C が Home・他アプリ上に表示）と背景フリーズ切り分け（Test C2 no-hold + heavy/light HTML + HUD cleanup + held heartbeat）

### 23.1 オーナー実機速報（4393d0c）

- **Test A / Test C とも Home・他アプリ上に表示成功**。SpringBoard 所有 `AXUIPassiveWindow` 表示ルートと、SpringBoard 内 `WKWebView` + `loadHTMLString:` HTML HUD フォールバックが実機で成立した。
- ただし **Test C は「バックグラウンドになると固まるかも」** との速報（詳細確認中: 端末全体が固まるのか HUD だけか、Test A held でも重いか）。Test C は session を保持したまま（held）なので、候補原因は (1) Duo held + live pump の負荷が背景で悪化、(2) SpringBoard 内 WKWebView/WebContent の HTML アニメ（canvas + `requestAnimationFrame` 60fps 等）が背景で CPU を食う、(3) WebView + 背景の併用。
- 今回添付は 02:05 の tail のみで `[apiscan]` / `Test C begin` が入っていなかったため、切り分けログと合わせて共有待ち。

### 23.2 実装（4393d0c のフォローアップ）

**1) Test C2: WKWebView HTML no-hold（`KRECyanideMinimalSpringBoardWebViewTestEx` + 新 step `SpringBoardWebViewNoHold`）**

- UI に **Test C (held)** と **Test C2 (no hold)** を並置。C2 は Test C と同じ SpringBoard `AXUIPassiveWindow` + `WKWebView` + `loadHTMLString:` HUD を作るが、op 成功直後に driver が **Duo session を即 stop（keep しない。pump OFF + `TerminusDuoGeneralSessionStop`）**。C2 の step は `keepHostedSession` 条件に含めず、通常 stop 経路を通る（`KRECyanideMinimalHostedWindowStopSession` は呼ばれないので window/webview は release されず、SpringBoard 内にそのまま残る）。
- window/webview は SpringBoard 側で +1 leak 保持 + scene 所有のまま。Duo session なしで SpringBoard の通常 run loop と WebContent プロセスが描画・JS 更新を継続する想定。結果 dict に `sb_c_no_hold`, `sb_c_light`, `sb_c_auto_hide_sec`, `sb_c_webview_shown`, `sb_c_webview`, `sb_c_window` を追加。ログは `[hosted] === Test C2 begin … hold_session=0 …`, `… end: … session_held=0 stop_ok=1 … used_up=1`, `[hosted] Test C2 note: Duo session STOPPED … HUD … left alive … auto-clear 300 s`。
- C2 は session 停止後なので app から後片付けできない。**HTML の auto-clear**（300 秒後に body を消して透明化）＋ **Cleanup Old HUD Windows**（新規 Duo session で hide）＋ respring/reboot の 3 経路を用意。C2 後は held ではないので、Stop / Cleanup Exploit（`krw_deinit`）→ アプリ再起動で次テスト可能。

**2) HTML heavy/light 切替（`KRECyanideWebViewHTML(light, autoHideSeconds)` + Swift `hostedWebViewLightHTML` トグル）**

- **heavy**（従来）: dark 全画面背景 + 緑カード `KRW WEBVIEW #N` + canvas 円アニメーション + `requestAnimationFrame` ループ（毎フレームカウンタ更新）。
- **light**（新規）: canvas / RAF なし。`setInterval(tick, 1000)` の 1 秒カウンタ `KRW LIGHT #N` + 現在時刻のみ。CSS も単純。
- 両方とも `WebView non-opaque` + `backgroundColor=clear` + `scrollView.backgroundColor=clear / scrollEnabled=NO / bounces=NO` を設定し、auto-clear 後に透明になるよう window 背景も `0 0 0 0` に変更。
- auto-hide: テンプレートの `__AUTO__` を秒数に置換（Test C held = 0 で無効、Test C2 = 300 秒）。HUD に `auto-clear in Ns` を表示。heavy は `alive=false` で RAF を停止、light は `clearInterval`。body を空にして `background:transparent`。
- Swift UI: **Light HTML for Test C/C2 (no canvas/RAF; 1 s setInterval counter only — heavy/light isolation)** トグル。C/C2 両方に適用。heavy/light を切り替えて背景時の重さを比較可能。

**3) 非 held HUD の掃除手段（`KRECyanideHideStaleSpringBoardHUDWindows` / `KRECyanideMinimalSpringBoardHUDCleanup`）**

- 新規 HUD 窓に `tag = 0x4b525748 ("KRWH")` と `accessibilityIdentifier`（`KRWTestAHUD` / `KRWWebViewHUD`）を設定（`KRECyanideMarkSpringBoardHUDWindow`、main thread）。
- sweep 実装: SpringBoard `UIApplication.windows`（最大 64）を列挙し、`tag` 一致または `accessibilityIdentifier` が `KRW` で始まる窓だけを対象に `setHidden:YES`。さらに `subviews` を最大 32 個列挙して `setHidden:YES`（WKWebView の描画を止める）。参照カウント不明のため **release は一切しない**。ログは `[hosted] sweep(<reason>): HID stale HUD window=0x… tag_match=… identifier=… hide_ok=… hidden_subviews=… (no release)` / `scanned=… hidden_stale_hud_windows=…`。
- sweep は Test A / Test C / Test C2 の開始時（新規 HUD 作成前）に自動実行するので、前回の C2 HUD が残っていても次の session で隠せる。さらに専用 **Cleanup Old HUD Windows (one Duo session; hides KRW-tagged SpringBoard HUDs + subviews; immediate stop)** ボタン（step `SpringBoardHUDCleanup`、結果 `sb_hud_cleanup_hidden`、hold なし・即 stop）を追加。UI の `stop`/`cleanup` で非 KRW 窓・システム窓は触らない。
- 旧ビルド（4393d0c 以前）で作られたタグなし HUD は sweep 対象外 → respring/reboot で消える。C2 の 300 秒 auto-clear でも視覚的には消える（WebView process 自体は残るが hidden/透明で負荷は低下する想定）。
- Stop / Cleanup Exploit は session が active な場合のみ HostedWindowStopSession を呼ぶため、C2 停止後の Stop では SpringBoard の HUD を隠さない（意図通り）。C2 後に HUD を消すには Cleanup Old HUD Windows / respring / reboot / auto-clear。

**4) held session の背景比較用ログ（Swift `logHeldHeartbeatIfNeeded`）**

- `hostedSessionHeld` が true の間、既存 0.6 秒 timer から約 2 秒ごとに `[hosted] held heartbeat #N app_state=… bg_time_remaining=… audio_playing=… session_held=1 (Test A/C held live pump 25 ms; compare with Test C2 no-hold) window=…` を fsync ログ。Test A held / Test C held の背景時の app 生存・audio 状態・heartbeat 間隔を、C2 no-hold と比較できる。Test A 窓にも tag/identifier を付与した。

**5) UI / ドキュメント**

- README に「Device test (owner) — Test C2 no-hold + heavy/light HTML + HUD cleanup + held heartbeat」節を追加、REPORT §22 追加。UI は intro/Stop 注記/Test 説明の lineLimit を詰めてボタン追加分の高さを確保。`_tools/gen_xcodeproj.py` 変更なし（既存ファイルのみ）。

### 23.3 実機確認手順（切り分け）

1. **C2 heavy（no hold）**: 新規起動 → Run Exploit → READY → Light OFF → **Test C2 (no hold)**。HUD（`KRW WEBVIEW #N` + canvas）が表示され、Duo session が即停止（ログ `session_held=0 stop_ok=1 used_up=1`）した後も Home/他アプリ上で更新され続けるか確認。背景放置・アプリ切替・ロック/解除で、HUD だけか端末全体か、重さを確認。300 秒の auto-clear カウントダウンも確認。終了後 Stop / Cleanup Exploit（krw_deinit）→ 必要なら Cleanup Old HUD Windows 用にアプリ再起動。
2. **C2 light（no hold）**: 新規起動 → Run Exploit → READY → Light ON → **Test C2 (no hold)**。`KRW LIGHT #N`（1 秒更新）で heavy との背景負荷・端末の重さを比較。heavy だけ重ければ WebContent canvas/RAF が原因、light も重ければ WebView/背景そのもの。
3. **C held（heavy / light）**: 新規起動 → Run Exploit → READY → 各モードで **Test C (held)**。`[hosted] held heartbeat` の間隔/状態と体感を比較。Stop / Cleanup で window/webview release されることを確認。
4. **Test A held**: 新規起動 → Run Exploit → READY → **Test A**。緑フルスクリーン窓 + `held heartbeat` ログで背景時の重さを C held / C2 no-hold と比較。Stop / Cleanup で hide/release。
5. **Cleanup Old HUD Windows**: C2 の後、アプリを再起動 → Run Exploit → READY → **Cleanup Old HUD Windows**（1 session）。`[hosted] sweep(cleanup-op): HID stale HUD window=…` と `hidden_stale_hud_windows=…` を確認。残っていた C2 HUD が消えるか確認。C2 の auto-clear や respring でも消えることも確認。
6. ログ（`[apiscan]` / `Test C begin` を含む全体）と、上記の体感（端末全体か HUD だけか、heavy/light、held/no-hold、Test A）を共有。

### 23.4 結果の読み方

- **C2 no-hold で HUD が更新され続ける**: WebView/WebContent は Duo session から独立して動作する。session なしで軽ければ held pump/session が背景フリーズの主因。C2 heavy でも重ければ canvas/RAF（WebContent）が主因 → light 化 / `visibilitychange` で RAF 停止 / 更新間隔延長 / 最終的にネイティブ HUD へ。
- **C2 で HUD が止まる/消える**: Duo 停止直後で WebContent プロセス起動・load が完了していない可能性（`loadHTMLString:` が非同期）。改善案: 次段で「一定時間 session を保持して load 完了を待つ」/ 起動後 stop、または `loadHTMLString` 後に即 stop せず短時間だけ hold するモードを追加。ログの `testC step5` / `C2 end` と HUD 表示を共有。
- **C held は重いが C2 は軽い**: held live pump（25ms slice + app keepalive）が背景で悪化。Test A held も同様なら pump 側の最適化（pump 間隔を背景で延ばす、held をやめて WebView 独立動作にする等）へ。
- **Cleanup Old HUD Windows が 0 件**: 旧ビルドの HUD（タグなし）は対象外。respring/reboot が必要。新ビルドの C/C2 は tag/identifier が付くので次回から選択可能。

### 23.5 未検証項目・次段

- C2 の実機挙動（Duo session 停止後も SpringBoard 内 WKWebView が描画/JS 更新を継続するか、背景で WebContent がサスペンドされないか、auto-clear が動作するか）。C2 を複数回実行した際の HUD 積み重なり（sweep で前回 HUD を隠す想定だが実機未検証）。Cleanup Old HUD Windows の効果（subview hide で WebView 描画/負荷が止まるか）。
- 背景フリーズの真因（held pump / canvas RAF / WebView + 背景 / WebContent throttling 等）と、heavy vs light / held vs no-hold / Test A の比較結果。
- ログ: 02:05 tail では `[apiscan]` / Test C begin が見えていないため、次回は `Documents/krw-engine.log` 全文（少なくとも Test A/C begin と `[apiscan] === SpringBoard hosting API scan begin/end` を含む範囲）を共有してもらう。
- C2 後片付けの残課題: 現状の sweep は `setHidden:YES` のみで release しない（安全側）。本格フォールバックでは、将来のアプリ側ローカル HTTP サーバからの `fetch`/`sync XHR` ポーリングで HUD を遠隔 hide/更新できるようにする、あるいは SpringBoard 内 WKWebView に JS ブリッジを設ける方式を検討。session stop 後の WebView release を安全に行う参照カウント設計も次段。

### 23.6 追加対応: 透明・タッチ貫通 HUD、白/黒フラッシュ対策、HTML→アプリ ready/tick 通知 HTTP サーバ

オーナー追加報告（同一 4393d0c ビルド）:

- **Test C の描画が不安定**: 正常に出るときもあれば真っ白/真っ黒のときもある。
- **Test C が不透明**: 暗い全画面背景で裏のアプリが見えず、操作（タッチ）が通っているか分からない。
- 仮説: held Duo session/live pump が SpringBoard のメインスレッドを拘束して WKWebView のレンダリング/WebContent 接続を不安定にしている（C2 で検証）。根本的に不安定なら SpringBoard 側はネイティブ UIView/UILabel（overlay-poc v11 実績）HUD/アイコン、H5GG HTML メニューは自アプリ側 WebView という折衷案へ。

**実装（cfd0579 以降の追加コミット）**

1. **透明・タッチ貫通 HUD（C / C2 共通）**
   - 親 window: `backgroundColor=clearColor`（`0 0 0 0`）、`opaque=NO`、root `layer.opaque=NO` + `layer.backgroundColor=clearColor.CGColor`、`KRECyanideRemoteClickThrough`（`setUserInteractionEnabled:NO` + `_setWindowIgnoresHitTest:` 等 + `AXUIPassiveWindow` の `_ignoresHitTest`）。ログ `[hosted] testC window transparent: backgroundColor=clear opaque=NO layer=0x… layer_clear=1 click-through set (AXUIPassiveWindow _ignoresHitTest)`。
   - WKWebView: `setOpaque:NO`、`setBackgroundColor:clearColor`、`setUserInteractionEnabled:NO`、`layer.opaque=NO` + `layer.backgroundColor=clearColor.CGColor`。
   - scrollView: `setOpaque:NO`、`setBackgroundColor:clearColor`、`setUserInteractionEnabled:NO`、`setBounces:NO`、`setScrollEnabled:NO`、`layer.opaque=NO` + `layer.backgroundColor=clearColor.CGColor`。
   - HTML/CSS: `html,body{margin:0;padding:0;width:100vw;height:100vh;background:transparent !important;...}`。全画面ベタ塗りを廃止し、**小さな半透明の HUD ボックス**（`rgba(4,16,12,.55)` + 緑ボーダー、幅 ~205px、左上 (16,110)）だけを描画。heavy は加えて **透明背景 canvas に小さな緑リング**（`clearRect`、ストロークのみ、右上付近を左右に揺れる）、light は canvas なしの 1 秒カウンタのみ。ラベルは `KRW HUD #N`（heavy） / `KRW LIGHT #N`（light）。下のアプリがそのまま見え、タッチは window のヒットテスト無視 + WebView/scrollView の `userInteractionEnabled=NO` で下へ通る想定。
   - step5 ログに `webview_opaque`, `scroll_opaque`, `webview_uie`, `win_ignores`, `transparent_pass_through=1`, `base_url`, `http_port` を追加。detail にも `transparent_pass_through=1 http_port=…`。
   - 白/黒フラッシュ対策: 全ネイティブ層を transparent に統一し、HTML も透明ベースにしたことで、初回描画前の不透明サーフェス/全画面背景による白・黒フラッシュを抑える。held pump 仮説は C2 で検証。C2 後片付け sweep は従来通り `setHidden:YES` + subviews hidden。

2. **HTML → アプリの ready/tick/hide 通知 HTTP サーバ（`app/krw_hud_http_server.{h,m}` 新規、pbxproj 追加）**
   - アプリ起動時に `KREHUDHTTPServerStart()`（Swift init）で **127.0.0.1:18765..18784** の最初の空きポートに loopback HTTP サーバを起動（`[hudhttp] listening 127.0.0.1:18765 (loopback HUD ready/tick beacons)`）。GET を 1 接続ずつ処理し 200 OK を返すだけの軽量実装。`NSAppTransportSecurity/NSAllowsArbitraryLoads` は既存 info.plist で許可済み。
   - エンドポイント:
     - `/ready?t=…&light=<0|1>&auto=<sec>` → `[hudhttp] READY #1 method=GET route=/ready query=… (WebContent JS executed and reached app loopback server)`
     - `/tick?t=…&n=<N>&up=<sec>` → `[hudhttp] TICK #N … (WebContent JS still running)`（HTML から 5 秒間隔）
     - `/hide?t=…&n=<N>` → `[hudhttp] HIDE #1 … (HTML auto-clear fired; body transparent)`（auto-clear 時）
     - その他は `REQUEST`。
   - HTML は `BASE='http://127.0.0.1:<port>/'` を持ち、`new Image().src=BASE+'ready?...'` のビーコンで通知（CORS/レスポンス不要）。`loadHTMLString:baseURL:` の baseURL も `http://127.0.0.1:<port>/` に設定（同一オリジン）。heavy は RAF ループ内で 5 秒ごとに tick、light は 1 秒 interval 内で 5 秒ごとに tick、auto-clear の `hide()` で `/hide` を送る。
   - Swift `hudHTTPStatus`（0.6 s timer で更新）+ UI に `HUD HTTP (loopback): port=… ready=… ticks=… hides=… last_tick=…` を表示。C/C2 実行時は **アプリの silent audio keep-alive を自動開始**（Duo session とは無関係）して、背景でもアプリの HTTP サーバとログが生きるようにした。C2 は Duo session/pump を即停止したまま、audio keep-alive + HTTP サーバのみで ready/tick を観測できる。アプリが suspend された場合は HTTP ログは止まるが HUD 自体は SpringBoard/WebContent で動き続ける想定。
   - 目的: 「WebContent が動いているのに画面が白/黒」なのか「WebContent 自体が動いていない/止まった」のかをログで切り分ける。白/黒時も READY/TICK が来ていればレンダリング/サーフェス合成側、来なければ WebContent 読み込み/プロセス側の問題。

3. **折衷案への準備（次段）**: SpringBoard 側ネイティブ UIView/UILabel HUD（透明・パススルー、v11 実績）＋アプリ側 WebView で H5GG HTML メニュー、という構成の土台。C2 透明・タッチ貫通の実機結果を見て、WKWebView-in-SpringBoard が不安定ならネイティブ HUD へ切替える。

**確認手順（更新）**

1. 新ビルドをインストール → 起動時に `[hudhttp] listening 127.0.0.1:…` を確認。
2. **C2 heavy**（Light OFF → Test C2 no hold）: 背景が透けて裏のアプリが見えるか、HUD は小さな半透明箱 + 細い緑リングだけか、裏のアプリのスクロール/ボタンが HUD 越しに操作できるか（タッチ貫通）を確認。ログで `[hudhttp] READY` → `TICK` が来るか、Duo 停止後も `TICK` が続くか、白/黒フラッシュが減ったかを確認。auto-clear で HUD が消えて `[hudhttp] HIDE` が出るか確認。
3. **C2 light**（Light ON → Test C2）: 同様に透明/タッチ貫通、`[hudhttp] READY light=1` → `TICK`、背景の重さを heavy と比較。
4. **C held**（heavy/light）: 透明/タッチ貫通、`[hudhttp] READY/TICK`、`held heartbeat` ログ、背景の重さを C2 と比較。白/黒の有無も比較。
5. **Test A** / **Cleanup Old HUD Windows** は §22.3 と同じ。
6. ログ全文（`[apiscan]`、`[hudhttp]`、`Test C2 begin/end`、`held heartbeat` を含む）と体感（透明か、タッチが通るか、白/黒の頻度、背景の重さ）を共有。

**未検証（追加分）**

- WKWebView の透明化が iOS 27 SpringBoard 内で期待通り効くか（`opaque=NO`/clear/root layer clear で白・黒フラッシュが消えるか、下のアプリが透けるか）。WKWebView が独自に不透明サーフェスを持つ場合の追加対策（`WKWebViewConfiguration` の描画設定、`drawsBackground` 等）は実機結果次第。
- タッチ貫通: `AXUIPassiveWindow._ignoresHitTest=YES` + `webView.userInteractionEnabled=NO` で下のアプリ操作が通るか（実機確認）。
- Loopback HTTP ビーコンが SpringBoard 内 WKWebView（`loadHTMLString:baseURL:http://127.0.0.1:port/`）から届くか（ATS/ローカルネットワーク制限、WebContent のネットワーク権限、`new Image()` ビーコンの可否）。届かない場合は `NSAllowsLocalNetworking` や `loadRequest:` でサーバ配信 HTML を読み込む方式を検討。C2 でアプリが背景 suspend された場合 `TICK` が止まる（HUD 自体の描画継続とは別）。
- 白/黒不安定の原因が held pump か WebContent か opaque 層かの確定（C2/light/heavy/HTTP ログで切り分け）。
- ネイティブ UIView/UILabel HUD（透明・パススルー）の折衷案実装と、アプリ側 WebView メニューの再構築は次段。

## 24. H5GG 互換フロントエンド + `/h5gg` ブリッジ + エンジン接続 + オーバーレイ配信（G1/G2, branch `h5gg-bridge`）

### 24.1 目的と構成（オーナー決定）

- フロントは **H5GG のような JS API（`h5gg.*`）を使い、アプリ内ブリッジを叩く機構**。H5GG の HTML/JS UI（日本語 `Index-ja.html`）を改造して同梱する。
- H5GG の JS は WebContent サンドボックス内で直接メモリを読めないため、**ブリッジ = アプリ内ループバック HTTP サーバ（127.0.0.1:18765..18784）+ アプリ内エンジン（Cyanide KRW）**。JS shim が sync XHR で `http://127.0.0.1:<port>/h5gg` に `{"cmd":"...","args":[...]}` を POST し、アプリが実行して JSON を返す。
- ゲームプロセスには注入しない（kernel R/W のみ）。既存の MCP サーバ（0.0.0.0:8765）と既存 16 ツール（`test_c2` 等）は維持。
- ベース: `origin/mcp-eval` 最新（`9b1e93f`）から `h5gg-bridge` ブランチを切る（`mcp-eval` / `bobtail` は未変更）。目標 Release は新タグ **`hosted-cyanide-h5gg`**。

### 24.2 エンジン接続（Cyanide KRW と整合、混成なし）

旧 `engine_mem.m` / `engine_process.m` / `h5gg_engine.m` / `engine_bridge.m` は旧 krw-engine 前提（`krw_physical_aperture_globals`、`RCDemoLayout` / `demo_target`）で Xcode target に入っていなかった。今回は **krw-engine-v2 の実装（iOS 27 xnu-13432 vm_map レイアウト + 42-bit pmap walk + H5GG エンジン）を Cyanide のベンダー KRW スタックへ移植**し、target に追加した。`sources/krw`（旧 krw-engine）はコンパイルしていない。

- `app/engine_mem.{h,m}`:
  - 読み書きは Cyanide `krw_kreadbuf` / `krw_kwritebuf`（`vendor/cyanide/Cyanide/terminus/sources/krw/krw.h`）。
  - プロセス解決は Cyanide `kutils` の `proc_find` → `proc_task` → `task_get_vm_map`（PID hash / allproc walk、`kutils_decode_kernel_ptr`）。
  - 物理 aperture の count/table グローバルは **`KRWContext` の `_target.socketApertureCountPointer` / `socketApertureTablePointer` + `slide`**（`KRWAPILock` + `KRWAPIContext` + ObjC runtime で `_target` ivar を読む。`app/krw_entitlement.m` と同じ手法）。
  - pmap root 候補（root VA の 42-bit 正規化 + MTE tag 保持、root PA の aperture alias、16 KiB 整列 root PA の alias）→ `app/pm_walk.c` の 3 レベル walk（42-bit、L1 mask 0x3f/0x07、L2 32 MiB block、16 KiB page）。
  - `vm_map` 領域は xnu-13432 レイアウト: `vm_map` header +0、hdr.links.next +0、nentries +0x28、pmap +0x58。entry は links.next +0x8、start +0x10、end +0x18、object word +0x28（低 2 bit 3 = submap）、flags +0x38（protection bits 4..6）。
  - 書き込みは `KREWriteAccessEnabled()` ゲート（`_Atomic BOOL`、起動時 NO）で、閉じているときは `setValue`/`editAll`/`write_memory`/`set_value` を拒否。`KREPMSelfTest` は自プロセスのマーカーを pm path で読む read-only 自己テスト（`krw.pmSelfTest` コマンドで実機確認可能）。
- `app/engine_process.{h,m}`:
  - `terminus_backend_allproc()` を起点に `off_proc_p_list_le_next` / `off_proc_p_pid` / `off_proc_p_name`（iPhone18,3/24B156 は p_comm 0x55c、17 bytes、p_name フォールバック）を `krw_kreadbuf` + `kutils_decode_kernel_ptr` で走査。PID 0（kernel_task）除外、重複除外、pid 昇順、最大 2048 件。allproc が空のときのみ `sysctl(KERN_PROC_ALL)` にフォールバック（`source=sysctl`、`setTargetProc` は pid 指定で `proc_find` によりアタッチ可能）。
- `app/h5gg_engine.{h,m}`: H5GG 互換コマンドディスパッチャ。型は I8/U8/I16/U16/I32/U32/I64/U64/F32/F64、完全一致または範囲 `a~b` / `a～b`、float tolerance、`searchNumber`（初回スキャン→再検索）、`next`、`searchNearby`、`getValue`/`setValue`/`editAll`、`getResults`/`getResultsCount`/`clearResults`、`setFloatTolerance`、`getRangesList`（Mach-O ヘッダ走査。`0` は main module）、`getProcList`、`setTargetProc`（**pid またはプロセス名**、完全一致→大小文字無視→部分一致）、`getVmRegions`（全 vm_map region、本機構拡張）、`getLocalScripts`、`krw.status`/`krw.lastError`/`krw.pmSelfTest`/`krw.scanBudget`。スキャン予算 16 MiB 既定 / 256 MiB 上限、90 s 制限、候補 200k 上限、`getResults` 10k 上限。
  - 入力正規化: `cmd` は `h5gg.` 接頭辞の有無どちらも可（`searchNumber` / `h5gg.searchNumber`）。`args` は位置配列・名前付き辞書（`value/type/low/high/addr/val/count/skip/name/pid/filter` 等）・トップレベルフィールドのいずれも可。
- `app/engine_bridge.{h,m}` / `app/engine_log.{h,m}`: アタッチ中プロセス状態、`KREExploitReady()`（Cyanide `terminus_backend_is_active()` + `g_kernel_base` + `krw_is_ready()`）、メモリ API ラッパー、hex パーサ/ダンプ。ログは `KRECyanideMinimalLogLine`（write + fsync）へ集約。

### 24.3 ループバック HTTP サーバ拡張（`app/krw_hud_http_server.{h,m}`, `app/h5gg_ui.{h,m}`）

既存 `127.0.0.1:18765..18784` サーバを拡張（HTTP/1.1、Content-Length 対応、同時接続を global concurrent queue で処理、既存 `/ready` `/tick` `/hide` のログ形式・カウンタは維持）。追加ルート:

- `GET /ui/index.html`（既定 ja、`?lang=en|zh`）: 同梱 `Index-ja.html` に `jquery.min.js` をインライン化（`var h5gg_jquery_stub;` 置換）、パネル CSS と `h5gg` shim（`<script id="h5gg-config">` + `<script id="h5gg-shim">`）を `</head>` 直前に注入。
- `GET /ui/assets/<file>`: bundle アセット（`h5gg_shim.js`, `h5gg_hud.js`, `h5gg_selftest.js`, `h5gg-js-doc-ja.js`, etc.）。Documents/www 上書き可、拡張子制限・パストラバーサル禁止。
- `GET /ui/scripts`: スクリプトカタログ JSON（bundle `default_scripts/` + `Documents/scripts` + `Documents/www` + `Documents`、`.js/.html/.htm`、先頭 `_` 除外）。各要素 `{name, source:"default"|"documents", default:bool, kind:"html"|"js", size, url_path, url}`、`default_scripts` / `local_scripts` 名一覧、件数、ディレクトリ。MCP `h5gg_script_list` と同一内容。
- `GET /ui/menu?name=<file>`: 保存済み/同梱 HTML モッドメニューを返す（`h5gg` shim を注入。`&raw=1` で無注入）。`default_scripts/esp_default.html` も `name=esp_default.html` で直接ロード可能。
- `GET /ui/script?name=<file>`: `.js` は生のまま、`.html` は shim 注入して返す。
- `PUT /ui/script?name=<file>`: UTF-8 ボディを `Documents/scripts/<name>` に原子的書き込み（MCP `h5gg_script_put` と共通関数 `KREH5GGUIPutScript`）。8 MiB 上限。
- `GET /ui/selftest.html`: G2 デモページ（`h5gg_selftest.html` + shim + `h5gg_selftest.js`）。読み込み時に `h5gg.require` → `getProcList` → 対象選択 → `setTargetProc` → write gate 確認 → `getRangesList` → `getVmRegions` + `getValue` → `searchNumber` → `getResultsCount`/`getResults` → `getValue` readback → `clearResults` を実行し、各ステップを `GET /selftest?step=...&ok=0|1&...` ビーコンで通知。
- `GET /ui/hud.html?light=0|1&auto=<sec>`: 透明 HUD（旧 C2 light/heavy HTML 相当）を `loadRequest:` 用にページ化。`/ready` `/tick` `/hide` ビーコン。
- `GET /ui/icon.html`: 小さな透明 H5GG アイコン（ready/tick）。
- `GET /ui/fetch?url=<http(s)>&type=js|h5`: 外部 URL をアプリ側 `NSURLSession`（15 s timeout、4 MiB 上限）で取得。HTML は shim 注入して返し、JS はそのまま返す（Index のネットワークタブから利用）。
- `POST /h5gg`: `{"cmd":"...", "args":[...]}`（JSON）、form（`cmd=...&args=...` or named fields）、GET `?cmd=&args=` を受けて `KREH5GGCall` → 生の JSON 値（H5GG 互換）を返す。全リクエストを `[h5gg] http cmd=... args=... -> ok=... ms=... result=... lastError=...` で fsync ログ。`h5gg_count` / `h5gg_last_cmd` / `h5gg_last_ok` / `h5gg_last_error` をステータスに記録。
- `GET /selftest?step=...&ok=...`: `[selftest] STEP <step> ok=<0|1> query=...` を fsync ログ。`selftest_count` / `ok_count` / `fail_count` / `last_step` / `last_ok` / `last_query` / `last_time` をステータスに記録。
- `hud_http_status` MCP は `recent_hudhttp` に加え `recent_selftest`（最大 60 行）、`recent_h5gg`（最大 60 行）、`write_enabled`、`attached_pid`/`attached_name`、`results_count` を返す。`engine_status` は `h5gg` / `target` / `scan` ブロックを追加。
- `[h5gg]` / `[selftest]` / `[hudhttp]` 行は `Documents/krw-engine.log`（+ `krw-tweak-inject.log`、および `krw-hosted.log` にミラー）へ即 fsync。

### 24.4 H5GG フロントエンド改造（上流 pin は `third_party/H5GG/UPSTREAM.md`）

- 同梱: `Index-ja.html` / `h5gg-js-doc-ja.js`（krw-engine-v2 main から取得）、`Index-en.html` / `Index.html` / `h5gg-js-doc-en.js` / `h5gg-js-doc.js` / `jquery.min.js`（v2.1.4）/ `initial.js`（日本語ロケール分岐付き）。上流は H5GG/H5GG main のコミット `b47b56676c89124362bd11aa3aaf95b02c07ca22`（2023-10-22、タグ/リリースなし、MIT）。
- `app/h5gg_shim.js`: 同期 XHR（`open('POST', BASE + '/h5gg', false)`）でネイティブ JSExport の `h5gg` を置換。H5GG API の戻り値仕様に合わせる（`getResults` 配列、`getValue` 文字列、`setValue` bool、`editAll` 件数、`getResultsCount` 数値、`getRangesList` 配列、`getProcList` 配列/null、`setTargetProc` bool、`searchNumber`/`searchNearby`/`clearResults`/`setFloatTolerance` undefined）。`h5gg.require` はバージョン無視で true、`window.h5gg_internel_version = 7.9`。`window.h5ggBridge` で raw 呼び出し/`status`/`lastError`/`scripts` を提供。
- UI 関数: `setWindowVisible` = body 表示/非表示、`setWindowRect` = Index ページの `body` を `position:fixed` のフロート窓として位置・サイズ変更、`setLayoutAction` = コールバックに `(innerWidth, innerHeight)` を渡し resize/orientationchange で再実行、`setWindowDrag`/`setWindowTouch`/`setButtonImage`/`setButtonAction`/`closeMenu`/`h5gg.hud.*` = ログ付き簡易/no-op。`alert`/`confirm`/`prompt` はページ内トースト + `[h5gg] ui:` ログ。ページ読み込み時に `/ready?page=<page>&shim=1` ビーコンと `[h5gg] ui: [...] h5gg shim loaded ...` を送信。
- `Index-ja.html` 改造点:
  - スクリプトポップアップに **「デフォルト（同梱）」**（`#defaultjslist`）と **「ローカル（Documents/scripts）」**（`#localjslist`）の 2 セクションを追加。`refreshLocalSrcipts()` は `h5gg.getLocalScripts()`（= `/ui/scripts`）を取得し、`default:true` / `source=="default"` を同梱セクションへ、それ以外をローカルへ描画（`[同梱]` / `[ローカル]` バッジ、0 件時メッセージ、Documents/scripts への追加方法ヒント、既存の「ファイル」App 参照行も維持）。
  - `onClickLoadScript`: 同一オリジン外の `http(s)://` URL は `/ui/fetch?url=...` 経由に変換（HTML は shim 付きで遷移、JS はループバック origin の script として実行）。ローカル一覧の `/ui/menu?...` `/ui/script?...` は直接読み込み。ネットワークタブ（JS を読み込む / HTML を読み込む）を維持。
- 同梱デフォルト ESP（`app/default_scripts/`、bundle の `default_scripts/` にフォルダ参照でコピー）:
  - `esp_default.html`: 日本語サンプル ESP モッドメニュー（対象プロセス選択/自動アタッチ、サンプルスキャン、ESP 表示切替、閉じる、透明 canvas + 半透明パネル）。
  - `esp_default_core.js`: `h5gg.getProcList` / `setTargetProc` / `getRangesList` / `getVmRegions` / `getValue` / `searchNumber` / `getResults` / `clearResults` を使うメモリ操作コア（差し替え可能）。
  - `esp_default_overlay.js`: canvas ESP 描画。仮エンティティ（画面内をゆっくり動くサンプル）を描画し、`ESPDefaultOverlay.setEntities([...])` で実データに差し替え可能。Knives ESP の core/overlay 分割を参考にした構成。
  - 第三者の H5GG モッドメニューは `Documents/scripts` に置くと `/ui/scripts` と Index UI に自動反映され、`/ui/menu?name=...`（HTML）または `/ui/script?name=...`（JS）でロード可能。shim により `h5gg.*` 互換 API をそのまま利用できる。

### 24.5 オーバーレイ表示（G1: C2 方式 + `loadRequest:`）

- `cyanide_minimal_bridge.m` に新ステップ `KRECyanideOneShotStepSpringBoardH5GGOverlay` と `KRECyanideMinimalSpringBoardH5GGOverlay(pathAndQuery, pageName, lightHTML, holdSession, autoHideSeconds)` を追加。既存 Test C/C2 の `KRECyanideRunSpringBoardWebViewOp` を `gKRWSBWebViewOverlayPath` の有無で分岐させ、H5GG overlay では `loadHTMLString:` ではなく:
  1. `KREHUDHTTPServerPort()` 取得（未起動なら `KREHUDHTTPServerStart()`）
  2. `NSURL URLWithString:@"http://127.0.0.1:<port><pathAndQuery>"`
  3. `NSURLRequest requestWithURL:`
  4. SpringBoard 内 `WKWebView` に `loadRequest:`（`r_msg2_main`）
  を実行。窓・WebView・scrollView の透明化、`_ignoresHitTest`/click-through、`userInteractionEnabled=NO`、`AXUIPassiveWindow` + `setHidden:NO` は C2 と同一。Duo は既定で即 stop（no-hold, C2 方式）。`keep_session=true` の場合のみ live pump + Duo セッションを保持し、`h5gg_overlay_stop` / `hosted_window_stop` / `duo_stop` で `KRECyanideCleanupSpringBoardTestWindows`（window/webview の hide + release）+ unregister + stop を行う。
- 既存タグ（`KRWH` tag / `KRW` accessibilityIdentifier prefix）をそのまま付与するため、`cleanup_old_hud` / `h5gg_overlay_stop`（fresh Duo session）で `KRECyanideHideStaleSpringBoardHUDWindows` により非表示にできる。
- `Info.plist` は既存の `NSAllowsArbitraryLoads` に加え `NSAllowsLocalNetworking=true` を追加（SpringBoard 側 WKWebView の ATS は SpringBoard 自身の設定に従うため実機確認項目）。
- この段階では**表示専用**（AXUIPassiveWindow + `userInteractionEnabled=NO` でタッチは下へ貫通）。H5GG のメニュー操作/開閉は次段（小さい `AXUIActiveWindow` アイコン + メニュー窓 + target/action で RemoteCall なしに開閉する案、オーナー共有の実機結果参照）。

### 24.6 MCP ツール（既存 16 + 新規 16 = 32）

- H5GG ブリッジ/UI:
  - `h5gg_bridge_call {cmd, args?}`: `/h5gg` と同一の `KREH5GGCall` を PC から呼ぶ。`{ok, cmd, result, lastError, elapsed_ms, write_enabled, attached_pid, attached_name}` を返す。`args` は配列または名前付き辞書、`args` 省略時はトップレベルフィールドを引数として扱う。
  - `h5gg_script_put {name, content}`: `Documents/scripts/<name>` に原子的書き込み（安全な basename、`.html/.htm/.js`、8 MiB 上限）。`path`、`url`（`/ui/menu?name=...` または `/ui/script?name=...`）、`scripts_count` を返す。
  - `h5gg_script_list`: `/ui/scripts` と同じカタログ JSON を返す。
  - `h5gg_overlay_start {page?, name?, light?, keep_session?, auto_hide_sec?, lang?, proc?, pid?, value?, type?, low?, high?}`: page=index（既定）/hud/menu/script/selftest/icon。引数検証（menu の存在確認等）を Duo セッション消費前に実施。kernel ready / Duo 未使用 / usedUp=0 を確認。silent-audio keep-alive を開始。`KRECyanideMinimalSpringBoardH5GGOverlay` 実行。結果に `page/path/loopback_base/overlay_url/light/keep_session/auto_hide_sec` + log tail を付与。既定 `keep_session=false`、hud の既定 `auto_hide_sec=300`。
  - `h5gg_overlay_stop`: held セッションがあれば `KRECyanideMinimalHostedWindowStopSession()` で unregister/release/stop。なければ fresh Duo セッションで `KRECyanideMinimalSpringBoardHUDCleanup()`（usedUp=1 の場合は再起動を案内）。`cleanup_old_hud` は従来どおり。
  - `h5gg_write_gate {enabled}`: `KRESetWriteAccess` を切り替える唯一の入口（既定 false）。`run_exploit` 成功時・`stop_exploit` 時・`KREH5GGResetEngineState` で必ず閉じる。
- メモリ参照（`/h5gg` と同じエンジン関数を共有、ロジック重複なし）:
  - `list_processes {search?}` → `KREListProcessesMatching`（`KRESnapshotProcessesMatching`）。pid/name/uid/gid/kaddr/nameSource。
  - `attach {pid?|name?}` → 名前の曖昧性チェック後 `KREH5GGCall(@"h5gg.setTargetProc", ...)`、`krw.status` を返す。
  - `list_regions {pid?}` → `KREListRegions`（`KRERegions`）+ `KREH5GGRangesList`（modules）。`{pid, attached_pid, is_attached, regions, region_count, modules, module_count}`。
  - `read_memory {addr, length, pid?}` → `KREReadMemory`（`KREPMRead`）。1..65536 bytes、hex + ASCII dump テキスト。
  - `write_memory {addr, hexdata, pid?}` → write gate 必須、`KREWriteMemory`（`KREPMWrite`、readback 検証付き）。
  - `get_value {addr, type, pid?}` → `KREH5GGGetValue`。
  - `set_value {addr, value, type, pid?}` → write gate 必須、`KREH5GGSetValue`。
  - `scan_number {value, type, start?, end?, maxBytes?, mode?}` → `KREH5GGSearchNumber` / `KREH5GGNext` / `KREH5GGClearResults`（mode = auto/new/next、`start`/`end` は `low`/`high` エイリアス可）。
  - `get_results {count?, offset?}` → `KREH5GGGetResults`。`clear_results` → `KREH5GGClearResults`。
- `engine_status`: 既存の kernel/Duo/hosted/hud_http/mcp に加え `h5gg`（bridge_url/ui_index_url/scripts_url/h5gg_version/write_enabled/attached/result_count/scan_budget/latest_error/scripts_dir/default_scripts_dir/scripts_count/h5gg_http_last_cmd/selftest_*）、`target`（attached/pid/name/uid/gid/kaddr）、`scan`（results_count/scan_budget/last_error/write_enabled）を追加。
- `stop_exploit` / 新規 `run_exploit` 成功時に `KREH5GGResetEngineState()`（結果クリア、write gate 閉、lastError リセット、ターゲット解除）。
- `_tools/mcp_client.py` の required ツール一覧を 32 ツールへ更新し、`h5gg_script_list` / `h5gg_bridge_call krw.status` / `getProcList` のスモークを追加。

### 24.7 CI / ホストテスト / Release

- `_tools/gen_xcodeproj.py`: エンジン 6 ソース（`engine_mem.m` / `engine_process.m` / `engine_bridge.m` / `engine_log.m` / `h5gg_engine.m` / `h5gg_ui.m`）、リソース（`h5gg_shim.js` / `h5gg_hud.*` / `h5gg_selftest.*` / `default_scripts` フォルダ参照）、H5GG アセット（`Index-ja.html`, `Index-en.html`, `Index.html`, `jquery.min.js`, `initial.js`, `h5gg-js-doc*.js`）を target に追加。`_tools/validate_project.py` を更新。
- `_tools/h5gg_bridge_test.py`（CI 追加）: H5GG アセット/日本語 UI、shim の同期 XHR/API 群、default ESP、エンジンの Cyanide KRW 整合（`krw_kreadbuf`、`proc_find`/`proc_task`/`task_get_vm_map`、`KRWContext` aperture、xnu-13432 vm_map offsets）、ループバックルート、MCP ツール定義（32 ツール、メモリツールが同一エンジン関数を使用）、Xcode project 配線、CI 配線を検査。
- `.github/workflows/build.yml`: `h5gg-bridge` push トリガー、`python3 _tools/h5gg_bridge_test.py`、アプリバンドル内の H5GG アセット/`default_scripts/` 存在検査、Release タグ **`hosted-cyanide-h5gg`**（unsigned `KRWTweakPOC.ipa` + `KRWTweakPOC.ipa.sha256` + 4 dylib variants + `tweak-dylibs.sha256`、ノートに IPA SHA256 と h5gg_notes を記載）。`macos-latest` 混雑時は `workflow_dispatch` で `runner=macos-15-intel` フォールバック。
- ローカル確認: `python3 _tools/gen_xcodeproj.py && python3 _tools/validate_project.py && python3 _tools/h5gg_bridge_test.py`、JS は `node --check`（shim/hud/selftest/ESP）および Node シミュレーションで selftest の `/selftest` ビーコン列（begin → require → proclist → target → attach → writegate → ranges → value → search → results → readback → clear → done ok=1）を確認済み。

### 24.8 実機テスト手順（PC から MCP）

1. Release `hosted-cyanide-h5gg` の unsigned IPA をインストール（`KRWTweakPOC.ipa.sha256` と Release ノートの SHA256 を照合）。アプリ起動 → `hud_http_status` で loopback port を確認。
2. `run_exploit` → `engine_status`（`target.attached=false`, `scan.results_count=0`, `h5gg.write_enabled=false`）。
3. メモリ MCP: `list_processes` → `attach {"name":"Game"}` → `list_regions` → `read_memory {"addr":"0x...","length":32}` → `scan_number {"value":"<既知値>","type":"I32","start":"...","end":"...","mode":"new"}` → `get_results {"count":10}` → `clear_results`。write gate 閉で `set_value`/`write_memory` が拒否されることを確認。
4. G2 selftest オーバーレイ: `h5gg_overlay_start {"page":"selftest","proc":"Game"}` → `hud_http_status` / `get_logs`: `[hudhttp] READY ... page=selftest&shim=1`、`[h5gg] http cmd=h5gg.getProcList ...`、`[selftest] STEP ... ok=1`（`done ok=1`）を確認。画面を見なくても PC で G2 判定可能。
5. G1 H5GG UI: アプリを force-quit → 再起動 → `run_exploit` → `h5gg_overlay_start {"page":"index"}` → `[h5gg] overlay ... load_request_ok=1`、`[hudhttp] READY ... page=index&shim=1`、`[h5gg] http cmd=h5gg.getProcList ...` と、Home/他アプリ上への日本語 H5GG UI 表示（透明・タッチ貫通、表示専用）を確認。`h5gg_overlay_stop`（fresh app launch + cleanup か `keep_session:true` で stop）または respring で撤去。
6. メニュー/デフォルト ESP/第三者スクリプト: 再起動 → `run_exploit` → `h5gg_overlay_start {"page":"menu","name":"esp_default.html"}` で同梱デフォルト ESP を表示（`[hudhttp] READY ... page=menu&shim=1`、`[h5gg] ui GET /ui/menu?name=esp_default.html -> 200`）。`h5gg_script_put {"name":"demo.html","content":"..."}` 後に `h5gg_script_list` で `[同梱]` と `[ローカル]` が両方返ること、`page:"menu", name:"demo.html"` で第三者メニューがロードできることを確認。
7. HUD page: `h5gg_overlay_start {"page":"hud","light":true,"auto_hide_sec":300}` → `[hudhttp] READY light=1 ...` / `TICK` / `HIDE`。

### 24.9 未検証項目（実機）

- SpringBoard 内 WKWebView からの `loadRequest:`（`http://127.0.0.1:<port>/ui/index.html`）が ATS/ループバック制限で通るか（C2 は `loadHTMLString:baseURL:` + 画像ビーコンで実証済み。最初の確認点は `[hudhttp] READY ... page=index&shim=1` と `[h5gg] http cmd=...`）。
- SpringBoard WebContent からの同期 XHR `POST /h5gg` の実機動作（複数回・スキャン中のブロック挙動）、Index-ja UI の表示/レイアウト（`zoom:1.2` + `setWindowRect` パネル）、CSS/透明部分。
- xnu-13432 `vm_map` region 列挙の実機結果（`list_regions` / `getVmRegions` / `getRangesList` / `read_memory` / `scan_number` を PC から 1 ステップずつ確認）。`krw.pmSelfTest` の結果。
- iPhone18,3/24B156 でのプロセス名解決（`Game` / `荒野探検` の p_comm、フォールバック p_name）、実ゲームでのスキャン速度・16 MiB 予算の妥当性、dyld shared cache 内モジュールの `getRangesList` 検出。
- 書き込み系（`h5gg_write_gate` 有効化後の `set_value`/`write_memory`/`editAll`）は実ゲームでは未テスト（既定 OFF・リスクあり）。
- 第三者 H5GG モッドメニュー/デフォルト ESP の実ゲーム座標連携（現サンプルは仮エンティティ描画）。`/ui/fetch` の外部 HTML 相対アセット、ネットワーク/ATS 挙動。
- タッチ操作・メニュー開閉（次段: 小さい `AXUIActiveWindow` + target/action、RemoteCall 非保持での開閉）、`h5gg.hud.*` の本実装。

### 24.10 画面回転対応（portrait/landscape、オーナー要望 follow-up）

実機結果（オーナー確認）: selftest オーバーレイ表示 OK、G2 全ステップ成功（getProcList 337 件 → Game pid 840 attach → getRangesList /Game@0x1025C0000 → getVmRegions 1073 → getValue 16 → searchNumber 16 I32 64KB=180 hits → getResults → readback → clear、failed_step なし、`[hudhttp] READY page=selftest&shim=1`、`load_request_ok=1 session_held=0 stop_ok=1`）。ただしオーバーレイが作成時の縦画面 frame のままで回転に追従しないため、以下を実装した（`h5gg_overlay_start` / `test_c2` / `test_c` 共通の `KRECyanideRunSpringBoardWebViewOp`）。

1. **SpringBoard 窓の rootViewController + scene 回転**
   - `UIViewController` を生成し、`clearColor` 背景・`opaque=NO`・`autoresizingMask=18` の view を設定して `[win setRootViewController:]`（main thread）。`[win setAutoresizesSubviews:YES]`。
   - 初期 `WKWebView` frame は固定 402×874 ではなく、`[win bounds]` を `r_msg2_main_struct_ret`（NSInvocation の struct return）で読んだ現在の scene 向きの bounds を使用。
   - `rootVC` は `gKRWSBWebViewRootVC` に保持し、cleanup / 失敗時 / Stop Hosted Window 時に release。
2. **WKWebView / scrollView のリサイズ追従**
   - `WKWebView` を `rootViewController.view` に addSubview（rootVC 設定に失敗した場合のみ window 直下）。`frame = window.bounds` を `setFrame:`（raw struct arg）で設定し、`setAutoresizingMask:18`（FlexibleWidth|FlexibleHeight）、`setAutoresizesSubviews:YES`。
   - `scrollView` にも `setAutoresizingMask:18`（既存の透明化・`userInteractionEnabled=NO`・scroll 無効は維持）。
3. **HTML / JS 側の viewport・canvas・レイアウト再計算**
   - `app/h5gg_shim.js`（index/menu/script/selftest/fetch ページに注入）: `resize` / `orientationchange` で `runLayout()`（Index-ja の `setLayoutAction` コールバック → `setWindowRect` 再計算）を実行し、`GET /resize?page=..&w=<innerWidth>&h=<innerHeight>&ow=<outerWidth>&oh=<outerHeight>&sw=<screen.width>&sh=<screen.height>&dpr=<devicePixelRatio>&orientation=landscape|portrait&reason=init|resize|orientationchange|domcontentloaded&seq=N` をビーコン送信。`h5ggBridge.viewport()` / `h5ggBridge.resize()` も公開。
   - `app/h5gg_hud.js` / `h5gg_hud.html`: canvas を `devicePixelRatio × innerWidth/innerHeight` で再フィット、`orientationchange` は 250 ms 後に再フィット + heavy 再描画、`/resize?page=hud...` を送信。CSS は `position:fixed; width:100%; height:100%`。
   - `app/h5gg_selftest.html` / `esp_default.html`: viewport meta 維持 + `position:fixed; 100%` ルート、`max-width:calc(100% - ...)` のレスポンシブパネル。`esp_default_overlay.js`: `resize`/`orientationchange` で canvas 再作成、`getViewport()` / `screenToNormalized(x,y)` / `normalizedToScreen(nx,ny)` を公開（エンティティは正規化 0..1 座標なので回転後も自動追従、実ゲーム座標変換を後で差し込める）。
   - `Index-ja.html` は既存の viewport meta + `setLayoutAction` / `setWindowRect` により回転時にパネルを再中央化（shim の `runLayout` が resize/orientationchange で呼ぶ）。
4. **ログ / 検証（PC から）**
   - ループバックサーバに `GET /resize` を追加。`[hudhttp] RESIZE #N raw_query=...` を fsync ログし、`resize_count` / `last_resize` / `last_resize_time` を status に追加。`hud_http_status` に `recent_resize`（最大 60 行）を追加（既存 `recent_hudhttp` にも含まれる）。
   - SpringBoard 側は作成時に `[h5gg] overlay rotation` / `[hosted] testC rotation` として `scene_orient` / `vc_mask` / `win_mask` / `effective_mask` / `landscape_supported` / `win_should_autorotate` / `win_should_rotate_landscape` / `win_should_rotate_portrait` / `win_orient` / `rootvc_set` / `win_bounds` / `webview_frame` / `scroll_frame` / `autoresizing_mask=18` / `scroll_autoresizing_mask=18` を記録。MCP の test_c/test_c2/h5gg_overlay_start 結果に `sb_c_rotation_rootvc_set` / `sb_c_rotation_mask` / `sb_c_rotation_scene_orientation` / `sb_c_window_bounds` / `sb_c_webview_frame` を追加。
   - 検証手順: オーバーレイ表示中に端末を回転 → `hud_http_status` の `recent_resize` / `get_logs` で `reason=orientationchange`、`orientation=landscape`、`w/h` の入れ替わり（例 `w=874&h=402`）を確認。`page=index` では H5GG パネルの再中央化、`hud` ではリング位置/キャンバス再フィット、`esp_default.html` では枠の再配置を確認。Duo 停止後は SpringBoard 側コードが動かないため、WKWebView が実際にリサイズされた証拠は WebContent からの `[hudhttp] RESIZE` ビーコン（+ 目視）で判定する。作成時の SpringBoard 側 `rotation` ログで rootVC/mask/bounds を確認。
   - `_tools/h5gg_bridge_test.py` に rootVC/autoresizing/struct bounds/`/resize` ルート/HTML viewport/ESP 座標ヘルパーの検査を追加。
5. **iOS 27 AXUIPassiveWindow が rootVC なし/固有挙動で回転しない場合の代替（未検証・次段）**
   - 本ビルドは標準の `rootViewController` + `windowScene` 回転を実装。作成時ログで `AXUIPassiveWindow` の `supportedInterfaceOrientations` / `shouldAutorotate` / `_shouldAutorotateToInterfaceOrientation:`（portrait=1, landscape=3）/ `interfaceOrientation` を probe する。`landscape_supported=0` や `win_should_rotate_landscape=0` の場合、次段で (a) `AXUIActiveWindow` または plain `UIWindow`（`_ignoresHitTest` 付き）へ切替、(b) held session 中の回転通知/observer で `window.bounds`/`webView.frame` を直接更新、(c) SpringBoard 側注入コードでの回転対応、を検討する。no-hold C2 では Duo 停止後に SpringBoard 側で通知を受けるスレッドを残せないため、rootVC + scene の標準回転が動くことが最優先。

**未検証（回転）**: iOS 27.2.1 の `AXUIPassiveWindow` が plain `rootViewController` で scene 回転に追従するか（実機で `[h5gg] overlay rotation ... landscape_supported=1 rootvc_set=1`、回転後 `[hudhttp] RESIZE ... orientationchange` の w/h 入れ替わりを確認）。AXUIPassiveWindow が portrait 固定を返す場合の `AXUIActiveWindow`/plain UIWindow フォールバックは未実装（probe ログで判定予定）。`test_c`/`test_c2` の回転も同じコードパスで対応。

### 24.11 H5GG GlobalView "Floating On Screen" 風 UX + 共通 auto-hide/tick + プロセス選択 UI 廃止（追加要望 follow-up）

オーナー実機フィードバック（page=index 表示）と追加要望への対応。

1. **「対象プロセスを選択」UI 廃止 + 自動 attach + ポーリング停止**
   - `third_party/H5GG/Index-ja.html`: `#popup_proclist` / `#maskview` を表示しない。`checkprocs()` はページ URL の `?target=` / `?proc=`（MCP `h5gg_overlay_start` の `target`/`proc`、既定 `Game`）を読み、未 attach なら `targetName → Game → 荒野探検 → SpringBoard` の順に `h5gg.setTargetProc(name)` を試す。タイトルバーは `対象: <name>` を小さく表示（`#crossproc` のクリックポップアップは無効化）。`h5gg.getProcList()` は mod menu 用に残すが、1.5 秒間隔の `getProcList` ポーリングは削除（ページ読み込み時に対象 pid 表示用に 1 回だけ取得）。`#closeMenu` は従来どおり非表示。
   - `Index-ja.html` の `mode=menu` では `h5gg_ui.m` がパネル CSS の代わりに `h5gg-menu-mode-css`（body 100%×100%・不透明寄り背景、`window.__H5GG_MENU_MODE__=true`）を注入し、メニュー窓いっぱいに表示する。

2. **H5GG GlobalView Floating On Screen 風 3 窓（1 Duo セッション）**
   - 新ステップ `KRECyanideOneShotStepSpringBoardInteractiveMenu` / `KRECyanideRunSpringBoardInteractiveMenuOp` / `KRECyanideMinimalSpringBoardInteractiveMenu(menuPathAndQuery, targetName, lightHTML, holdSession, autoHideSeconds)`。MCP `h5gg_overlay_start {page:"menu", ...}` が使用（`page:"index"/"hud"/"selftest"/"script"/"icon"` は従来の passive overlay を維持、`page:"menu"` + `name` は保存済み/同梱 HTML をメニュー窓内にロード）。
   - 1 回の Duo セッションで以下を作成 → 既定 no-hold で即 stop:
     - (a) passive 全画面透明 HUD/ESP 窓: 既存 C2 レシピの `KRECyanideRunSpringBoardWebViewOp` を再利用し `/ui/hud.html?light=0&auto=0&bare=1` を `loadRequest:`（`bare=1` は小さい HUD 箱/リングを表示せず透明キャンバスのみ、ready/tick/resize ビーコンは送信）。level 10000010。
     - (b) アイコン窓: interactive `AXUIActiveWindow`（無ければ `UIWindow` fallback）、50×50、右中央（`width-62`, `height/2-25`）、level 10000014、`KRWMenuIcon` タグ。rootViewController（plain UIViewController）を設定し、`UIButton`（50×50）を追加。上流 `H5GG/H5GG` main の `icon.png`（310,684 bytes、MIT、`third_party/H5GG/icon.png`、bundle 同梱・`/ui/assets/icon.png` でも配信）から 50×50 に縮小した `third_party/H5GG/icon_50.png`（4,853 bytes）を app プロセスで読み、`malloc` + `remote_write`（約 5 KB）→ `NSData dataWithBytes:length:` → `UIImage imageWithData:` で SpringBoard に渡し、`setBackgroundImage:forState:` で表示（SpringBoard のファイル/ネットワーク権限に依存しない）。`layer.cornerRadius=25`、`masksToBounds=YES`、`alpha=0.8`。画像ロード失敗時は「H5GG」タイトルの円形ボタンにフォールバック（`icon_image_loaded=0/1` をログ）。`UIButton target = menuWindow`、`action =` probe で選んだ show セレクタ（`makeKeyAndVisible` を優先、無ければ `_orderFrontWithoutMakingKey`）。`_orderFrontWithoutMakingKey:` と `setHidden:` の応答も probe ログ。
     - (c) メニュー窓: interactive `AXUIActiveWindow`（fallback `UIWindow`）、最大 370×600（scene bounds に収まるよう clamp、中央配置）、level 10000013、初期 `hidden=YES`、`KRWMenuWindow` タグ。rootViewController + `WKWebView`（`userInteractionEnabled=YES`、`scrollView` も `userInteractionEnabled=YES`・`scrollEnabled=YES`・`bounces=YES`、透明背景、`frame=bounds`、`autoresizingMask=18`）を `rootVC.view` に追加し、`http://127.0.0.1:<port>/ui/index.html?lang=ja&mode=menu&auto=0&target=<target>`（または `name` 指定時 `/ui/menu?name=...`）を `loadRequest:`。右上に 30×30 のネイティブ X `UIButton`（`×`、赤背景、`autoresizingMask=33`）を追加し、`target=menuWindow`、`action=setHidden:`（owner 指定。`sender` ポインタが非 nil のため YES 扱いになる想定。実機で X が効かない場合は次段で別セレクタ/ジェスチャを検討）。
   - ログ: `[h5gg] menu === ... begin/end`、`[h5gg] menu step1 windows: passive_hud=.. menu_win=.. menu_hidden_initial=.. menu_load_ok=.. menu_url=.. icon_win=.. icon_shown=.. icon_image_loaded=.. target=..`、`[h5gg] menu step2 probe: makeKeyAndVisible=.. _orderFrontWithoutMakingKey=.. _orderFrontWithoutMakingKey:=.. setHidden:=.. chosen_show_selector=.. close_selector=setHidden: ..`。MCP 結果に `sb_menu_mode="floating-icon+hidden-menu"`, `sb_icon_window/rootvc/button/shown/image_loaded/alpha/corner_radius`, `sb_menu_window/rootvc/webview/close_button/hidden_initial/load_ok/url/target/show_selector/close_selector/probe_*`, `sb_passive_hud_*`, `sb_c_rotation_*` を追加。`h5gg_overlay_stop` / held-session stop は `KRECyanideCleanupSpringBoardTestWindows` で新 3 窓・ボタン・rootVC も hide + release。no-hold 時は `cleanup_old_hud` が KRW タグで非表示化。
   - rotation 対応: active 窓（メニュー/アイコン）は **rootViewController を設定せず**、`WKWebView`/`scrollView`/ボタンを window に直接 `addSubview:` する（`AXUIActiveWindow` への `setRootViewController:` が page=menu 失敗の原因と判断し §24.12 で撤去）。`WKWebView`/`scrollView` の flexible autoresizing は維持。小さなアイコン窓/メニュー窓の window frame 自体は作成時の固定位置のままで、Duo 停止後に位置を再計算する仕組みは無い（passive HUD の回転は §24.10 の rootVC + scene 回転 + `/resize` ビーコンで検証）。

3. **全ページ共通 auto-hide + tick（page=index で auto_hide_sec が効かなかったバグ修正）**
   - `h5gg_ui.m`: `auto` / `auto_hide_sec` クエリを解釈する `KREH5GGUIAutoHideValue()` を追加し、`KREH5GGUIInjectShim(html, port, pageName, panelMode, menuMode, autoHideSeconds)` の config に `window.__H5GG_AUTO_HIDE__=<sec>` を注入（index/menu/script/selftest/fetch の全 HTML）。`KREH5GGUIOverlayPath` は index/selftest/menu/script/icon にも `auto=<int>` を付与（hud は既存の `auto`）。HUD は `auto` を `window.__HUD_AUTO__` に渡す（既存）。icon ページのインライン JS にも auto-hide を追加。
   - `app/h5gg_shim.js`: `window.__H5GG_AUTO_HIDE__`（無ければ `sessionStorage.__h5gg_auto_hide` を継承）を読み、`AUTO > 0` なら `AUTO*1000 ms` 後に `document.body.innerHTML=''`・body/html 背景透明 `!important`・`display:none !important` で DOM を消し、`GET /hide?page=..&reason=auto_hide&auto=..` を送信（`h5ggBridge.hide()` で手動も可）。5 秒ごとに `GET /tick?page=..&n=..&up=..&auto=..` を送信（Index でも tick が来るように）。`h5ggBridge.autoHideSeconds()` を公開。同一 WKWebView で後から開く `/ui/menu?name=...` 等にも `sessionStorage` で auto 値が引き継がれる。
   - `h5gg_hud.js`: 既存の auto-clear に加え `bare`（小箱非表示・リング非描画）対応、`/resize` 通知、`light=1`/`heavy` の描画/停止を維持。
   - ループバックサーバは `/hide` を `[hudhttp] HIDE` ログ・`hide_count` に、`/resize` を `[hudhttp] RESIZE` ログ・`resize_count` に記録。`hud_http_status` に `recent_resize` を追加。
   - `_tools/h5gg_bridge_test.py` に Index 自動 attach/ポップアップ非表示/ポーリング停止、共通 auto-hide/tick、icon.png 同梱・クレジット、Floating On Screen 3 窓・probe・cleanup、MCP page=menu 配線、auto 値注入、bundle/CI の icon.png 検査を追加。

**未検証（24.11）**: 実機でのアイコンタップ→メニュー表示（`UIButton` target=menuWindow / action=`makeKeyAndVisible` の 0 引数アクション実行）、X ボタン `setHidden:` の sender BOOL 挙動、小さい `AXUIActiveWindow` のタッチ領域（箱内のみ奪い外側貫通）と常時表示、`icon.png` の SpringBoard 内ロード成否（`icon_image_loaded=1/0`）、メニュー窓内 WKWebView のタップ/スクロール、`?mode=menu` レイアウト（zoom 1.2 + 370×600）、auto-hide が index/selftest/hud/ESP で期待どおり DOM を消すこと、メニュー/アイコン窓の回転後位置。

### 24.12 page=menu 実機失敗（e40fc9a）の原因切り分けと修正

オーナー実機結果（e40fc9a）: `h5gg_overlay_start {page:"menu"}` が `ok=False`、`passive_hud` は成功（`webview=0xa00007d197f0000`）したが `menu_web=0x0` / `icon_win=0x0` / `probe 全 0` / `reason=menu WKWebView creation failed`。さらに `stop_ok=0`, `requiresReboot=1`（reinit probe: SpringBoard exception handler retained → reboot 要求）、cleanup の `setHidden_ok=0/release_ok=0`。`probe 全 0` は WKWebView 失敗で `goto finish` したため probe コードに到達していなかったことが原因（probe 自体のバグではない）。`menu_win` と `menu_rootvc` は非 0、`menu_web` 作成前で失敗していることから、passive HUD 成功後の **`AXUIActiveWindow` への `setRootViewController:`** が SpringBoard メインスレッド/セッションを壊した可能性が高いと判断した（`setRootViewController` 直後の次の WKWebViewConfiguration alloc/init 呼び出しが失敗し、以降 cleanup/stop も失敗して exception handler が残った形）。

修正（`app/cyanide_minimal_bridge.m`）:
1. **active 窓（メニュー/アイコン）から rootViewController を撤去**。`AXUIActiveWindow` には `WKWebView` / `scrollView` / `UIButton` を直接 `addSubview:` する（`KRECyanideInstallRootVC` は passive HUD の `KRECyanideRunSpringBoardWebViewOp` のみで使用）。`KRECyanideCreateActiveWindow` からも `layer` 操作を削除し、`initWithWindowScene:` → KVC frame → KVC windowLevel → clear background / opaque=NO の最小経路に統一（`frame_kvc_ok` / `level_kvc_ok` / `bg_ok` / `opaque_ok` をログ）。`KRECyanideMarkSpringBoardHUDWindow`（accessibilityIdentifier 設定）ではなく `setTag:KRWSBHUDWindowTag` のみを active 窓に付与（cleanup_old_hud は tag で検出可能）。
2. **アイコン窓をメニュー WKWebView より先に作成/表示**（passive HUD → menu window + probe + X ボタン + hide → icon window/button 表示 → menu WKWebView の順）。メニュー WKWebView が失敗してもアイコンと非表示メニュー窓（X ボタン付き）は残せる **partial success** とし、`partial=1` / `sb_menu_partial=true` をログ・結果に出す（失敗時も `goto finish` でアイコンを捨てない）。アイコン・メニュー窓自体が作れない/非表示確認に失敗した場合は従来どおり全オブジェクトを cleanup。
3. **probe を menuWin 作成直後・WKWebView 作成前に実インスタンスで実行**。`KRECyanideProbeRespondsMain()`（`r_msg2_main(win, "respondsToSelector:", sel)`）で `makeKeyAndVisible`, `_orderFrontWithoutMakingKey`, `_orderFrontWithoutMakingKey:`, `orderFront:`, `orderFrontRegardless`, `makeKeyWindow`, `becomeKeyWindow`, `setHidden:`, `setHidden:animated:` を確認し、`[h5gg] menu step1b probe win=0x... makeKeyAndVisible=1 ... setHidden:=1` を必ずログ。show セレクタは `makeKeyAndVisible` → `_orderFrontWithoutMakingKey` → `orderFrontRegardless` の順で応答したものを選択。
4. **詳細ログ追加**: `[h5gg] menu step0 passive HUD ...`、`step1 menu window ... frame/tag_ok/rootvc=NONE`、`step1b probe ...`、`step1c close button x_btn/add_target_ok/add_subview_ok`、`step1d hide menu hide_call_ok/hidden_read_ok/isHidden/menu_hidden_initial`、`step3 icon button win/btn/image_loaded/add_subview_ok/action/tag_ok`、`step3b icon shown show_call_ok/make_key_ok/isHidden/icon_shown/menu_hidden_after_icon_show`、`step4 config wkCls/cfgCls/allocCfg/alloc_main_ok/menuConfig`、`step4b webview init allocWk/alloc_main_ok/raw_return/raw_main_ok/frame`、`step4c webview attached add_subview_ok/set_frame_ok/load_request_ok/url`、`step5 windows`、`step5 probe`。次回実機でどの main-thread 呼び出しが失敗したか即判定できる。
5. **cleanup の安全性**: 失敗時の release 順を「buttons/webview → windows（setHidden:+release）→ menuConfig → passive HUD webview/window/rootVC」に整理。partial success 時は窓を解放せずログに残す。`requiresReboot=1` が再発しないよう、active 窓での rootVC 設定・accessibilityIdentifier 設定・layer 操作を排除した。
6. **page=index/selftest/hud/test_c2 は既存コードパス維持**（`KRECyanideRunSpringBoardWebViewOp` と既存 wrappers は不変。page=menu 専用の `KRECyanideRunSpringBoardInteractiveMenuOp` 内のみの変更）。`_tools/h5gg_bridge_test.py` は新ログ/partial/probe を検査。

**未検証（24.12）**: 実機で page=menu が full success になるか（`menu_web` 生成、`step1b probe` が 1、`step4c load_request_ok=1`、`menu_hidden_initial=1`、`icon_shown=1`、`stop_ok=1`、`requiresReboot=0`）。rootVC 撤去で second WKWebView 作成が通るか、AXUIActiveWindow への直接 addSubview が描画/タッチされるか。partial success でアイコンタップ→（空の）メニュー窓表示と X 非表示が動くか。
