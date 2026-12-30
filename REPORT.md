# SpringBoard dylib injection PoC — 実装・調査レポート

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
5. 自プロセスの `H+0x10` を fake ReadOnly の aperture alias に書き換える。書き込み前に
   `kwrite #1: addr/old/new`、書き込み後に readback をログし、万一 readback 不一致なら
   fake ページを munmap する前に `H+0x10` を元の値へ rollback する（rollback 不成立時は
   ページを残す）。その後 `csops(CS_OPS_ENTITLEMENTS_BLOB)` の XML に hosting entitlement が
   現れることを検証。
6. メインスレッドで `KRWHostedWindow`（`_isSystemWindow=YES`, `_isWindowServerHostingManaged=NO`,
   `_isSecure=YES`, `_ignoresHitTest = !interactive`）を windowLevel `10000010` で作り、
   `_contextId` を NSInvocation で取得、`SBSAccessibilityWindowHostingController`
   `registerWindowWithContextID:atLevel:` を NSInvocation（`v@:Id`）で呼ぶ。
   root view に目立つ 56×56 パネル（明るい緑背景・黒文字の `KRW / #N / T0`、1 秒カウンタ）を
   載せ、Home/他アプリ上での表示・軽さ・背景維持を確認する。Interactive ON のときだけ
   `_ignoresHitTest=NO` にしてパネルのタップカウンタ（T）を有効化する（default OFF は
   TrollSpeed と同じパススルー）。
7. `Stop` は `unregisterWindowWithContextID:` と window 非表示のみを行い、entitlement patch は
   保持。`KRERestoreEntitlements` は `kwrite #2` で `H+0x10` を元に戻し、readback 成功後に
   fake ページを munmap して `csops` XML を再確認する。`KREHostedOverlayShutdown` は
   window 停止 → entitlement 復元の順で実行（`KREStopExploit`・アプリ終了時に自動実行）。

ログは `Documents/krw-hosted.log` に 1 行ごとに `O_APPEND` + `write` + `fsync` で追記し、
同時にアプリ内 Log（`KRELogWrite`）へミラーする。Probe/Borrow/Restore は cs_blob 探索
オフセット、H/R/H+0x10 raw、R owner、DER/XML 抽出、ドナーごとの
`accessibility-window-hosting` / `QuartzCore.displayable-context` / `backboard.client` /
`no-sandbox` / `platform-application` 等のキー有無、`kwrite` の address/old/new/readback、
`csops` XML（前後）を記録する。

API: `KREEntitlementProbe`（読み取り専用診断）、`KREBorrowEntitlements`、
`KRERestoreEntitlements`、`KREHostedOverlayTest`、`KREHostedOverlayStop`、
`KREHostedOverlaySetInteractive`、`KREHostedOverlayStatus`、`KREHostedLogPath`。
UI（Ready 画面の「C route: Hosted Overlay (SBS)」セクション:
1. Entitlement Probe / 2. Borrow Entitlements（Donor 入力可、空欄=自動）/
3. Hosted Overlay Test / Stop / Restore Entitlements）と MCP
（`entitlement_probe` / `entitlement_borrow` / `entitlement_restore` /
`hosted_overlay_test` / `hosted_overlay_stop` / `hosted_overlay_status`）から実行可能。
旧 Inject Tweak / H5GG オーバーレイは折りたたみ "Legacy" 扱いで、C ルートでは自動起動しない。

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
- 実機での表示負荷（60fps 描画や端末の重さ）、背景オーディオ keep-alive 中の窓維持、
  Interactive ON 時のタッチ反応と他領域への影響、`Stop` / `Restore` 後の完全復元。

### 12.4 `hosted-overlay` ブランチ検証ビルド（cceb10c ベース）

- ブランチ: `hosted-overlay`（`cceb10c` 基点、`main` は触らない）。CI は `hosted-overlay` push と
  `workflow_dispatch`（`runner=macos-15-intel` fallback 可）で unsigned IPA を作り、
  tag `hosted-overlay-latest` の Release と `KRWTweakPOC-ipa` artifact を更新する。
- 変更点:
  - `Documents/krw-hosted.log` の 1 行 fsync ログを追加（`KREHostedLogPath`）。
  - UI を C ルート優先に整理（Probe/Borrow/Test/Stop/Restore を明示ボタン化、Donor 入力、
    Interactive/P_PLATFORM トグル、状態サマリ）。旧 RemoteCall 系は折りたたみ Legacy へ。
  - `KREHostedOverlayTest` は既存 borrow を再利用し、H+0x10 readback 不一致時の rollback を追加。
  - ドナーの関連 entitlement キー有無をログ/結果へ追加。
  - 旧 300×92 パネルを 56×56 の明るい緑パネル（`KRW / #N / T0`）+ タップテストへ変更。
  - バージョン `1.1 (2)`。`_tools/build_tweak.sh` に ldid 不在時の codesign fallback を移植。
- 実機手順は README の「Device test procedure (owner, C route only)」を参照。実機結果は未検証
  （上記 12.3 の項目はオーナー実機テスト待ち）。

### 12.5 1.1 build 2 の Entitlement Probe panic と 1.3 build 5 の修正

- 実機報告: `hosted-overlay-latest` (f47abc4 / 1.1 build 2) で Entitlement Probe 押下後に
  kernel panic。panic は `sbflush` の `sb_empty_assert`: `cc 8 mbcnt 0 mb=mbtail=lastrecord
  =0xfffffdf0dd69c100`（socket carrier のアプリ所有ページ上の fake mbuf header）。
  panicked task は LiveContainer (0 pages, 1 threads) で、プロセス終了時の fd close →
  `sorflush`/`sbrelease` → `sbflush` で、queue が carrier 状態のまま残っていたことが原因。
- つまり **アプリ側が何らかの理由で異常終了し、その終了経路で socket carrier の teardown が
  走らなかった**ことによる二次的な panic。probe 自体は read-only だが、旧 probe は
  self + 全プロセススナップショット + donor 6 プロセスの cs_blob 解析を一度に行っていた。
- 1.3 build 5 の修正:
  - `KREEntitlementProbe` を **self-only** に分離（`KRESnapshotProcesses` も donor probe も
    呼ばない）。donor スキャンは `KREEntitlementProbeDonors` / UI の「Probe Donors」に分離。
  - csops → proc → p_textvp → vnode → ubc_info → cs_blob → OSEntitlements H/R → R → csops
    XML の各段階を fsync ログ（step 1/7..7/7）へ出力し、どこで止まったかを特定可能に。
  - 全 kernel read を `KREHOIsKernelAddress` + overflow 検査 + 256 KiB 上限で検証。
    `KREHOReadData` 256 KiB 上限、`KREHOReadCString` 256 bytes 上限、
    `KREHOCSOPSEntitlementsXML` は 64 KiB 初期 + 再試行 1 MiB 上限。
  - superblob パースの `offset + length` 32-bit overflow / `count` 上限 / `NSRange` 生成前の
    range 検証を追加（旧コードは細工/壊れた superblob で OOB アクセスや NSRangeException の
    可能性があった）。XML ログは 1200 文字に truncate。
  - `KREHOProbePID` を `@try/@catch` でラップし、donor probe も donor ごとに例外を捕捉。
  - `NSSetUncaughtExceptionHandler` → `KREHostedEmergencyTeardown` で uncaught NSException 時に
    `krw_deinit()` を best-effort 実行（carrier socket を安全に閉じる）。
  - 残課題: SIGKILL / force quit / watchdog 等、コードが一切走らない異常終了では socket
    carrier が queue を復元できず sbflush panic の可能性が残る。通常は Stop / クリーンアップ
    で `krw_deinit()` を実行してからアプリを終了する。恒久対策は背景移行時の carrier 停止
    または carrier 方式自体の見直し（krw-engine-v2 側）。

### 12.6 1.3 build 5: `krw-hosted.log` が見えない問題・probe begin 保証・時間上限

- オーナー補足: 1.1/1.2 で `Documents` に `krw-hosted.log` が見当たらない（`krw-engine.log` は
  閲覧可能）。原因候補: (a) probe が最初の行を書く前にクラッシュ/ハングして kill された、
  (b) `KREHostedAppendLogLine` の open 失敗を silent return していた、(c) LiveContainer の
  `NSHomeDirectory()`/Documents の仮想パスがオーナーの見る場所と異なる。
- 1.3 build 5 の対策:
  - `KREHostedLogPathInternal` は `KRELogFilePath()`（`krw-engine.log` のディレクトリ）を
    最優先候補にし、次に `NSHomeDirectory()/Documents` → `$HOME` → tmp を open して
    書ける実パスを選択。アプリ起動時（`EngineModel.init` の `KREHostedLogPath()`）に
    ファイル作成＋fsync する。
  - `KREHostedAppendLogLineInternal` は open/write/fsync/close の失敗を errno 付きで返し、
    失敗時は `[hosted][logfail] path=... errno=... (strerror) home=...` を
    `KRELogFormat`（画面＋`krw-engine.log`）へ出力。`[hosted]` 全行を従来どおり
    `krw-engine.log` と画面 Log にミラーする。
  - `KREEntitlementProbe` / `KREEntitlementProbeDonors` は **krw_is_ready チェックより前**に
    begin 行（pid, krw_ready, NSHomeDirectory, hosted log path）を fsync する。
  - Ready 画面に hosted log の実パス、`NSHomeDirectory()`、ホストログ末尾 24 行を表示。
  - 時間上限: self probe 5 秒 / donor probe 10 秒の monotonic deadline と、
    read-call 200,000 回 / 読出 8 MiB の thread-local 予算を導入。期限超過/予算超過時は
    `KREHORead` が即 NO を返し、各 scan ループ（vnode / p_textvp fallback / cs_blob /
    superblob / donor ループ）が `KREHOProbeAborted()` で中断、`timed_out` / `budget_exceeded`
    / `read_calls` / `read_bytes` / `elapsed_ms` を結果とログに記録する。
  - 例外は引き続き `@catch` し、`KREStopExploit` の cleanup 例外も捕捉して `krw_deinit()` を
    必ず実行する。
