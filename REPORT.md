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
