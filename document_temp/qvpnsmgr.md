# qvpnsmgr プロジェクト引き継ぎドキュメント

このドキュメントは、新しいチャットセッションで `qvpnsmgr` の開発・機能拡張を即座に再開するための引き継ぎ資料です。

---

## 1. プロジェクト概要

* **プロジェクト名**: `qvpnsmgr` (v0.1.0)
* **概要**: Linux / クロスプラットフォーム環境で動作する Qt6 / C++20 製の SoftEther VPN Server 管理マネージャ（Windows 版 `vpnsmgr` の代替 GUI クライアント）。SoftEther VPN Server の **JSON-RPC Admin API**（HTTP/HTTPS 経由 `/api` エンドポイント）と通信して管理を行う。
* **ライセンス / 著作権**:
  * License: `Apache-2.0`
  * Copyright: `Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)`
* **技術スタック**:
  * C++20 / CMake
  * Qt 6 (`Core`, `Widgets`, `Network`, `LinguistTools`)
  * 認証方式: SHA-0 パスワードハッシュ + サーバーチャレンジ (`SaltedPassword`) による HTTP Basic 認証 (`X-VPNADMIN-HUBNAME` ヘッダで Server Admin Mode / HUB Admin Mode を切替)
  * 証明書検証: 自己署名証明書に対する TOFU (Trust On First Use) SHA-256 フィンガープリント検証

---

## 2. 本セッションで完了した作業

1. **全 21 ソースファイルのコードクリーンアップ・標準化完了**:
   * 全 `.h` / `.cpp` ファイル先頭に SPDX ライセンスヘッダ（`SPDX-License-Identifier: Apache-2.0` / `Copyright (c) 2026 Mitsuyasu Ichimura`）を統一付与。
   * `#include` の種類別・アルファベット順整列、メンバポインタの `nullptr` 初期化、セクション区切りコメント、宣言順と定義順の一致を実施。
   * **バグ修正**: `ServerCertAndDdnsDialog.cpp` において、`m_changeHostBtn` とローカル変数 `changeHostBtn` が二重生成され、DDNS タブのレイアウトに「Change Hostname」ボタンが重複追加されていた不具合を修正。
2. **Windows 版 `vpnsmgr` との機能差分整理完了**:
   * 未実装機能一覧（クラスタリング設定、仮想 L3 スイッチ、アクセスリスト、カスケード接続、セキュリティポリシー、MAC/IP テーブル閲覧、ログ管理等）をカテゴリ・優先度別に整理済み。

---

## 3. ファイル構成と現在の実装状況（全 21 ファイル）

```text
src/
├── main.cpp                          # エントリポイント、QSettings からのロケール解決・Qt Linguist (.qm) 動的ロード
├── core/
│   ├── ServerProfile.h / .cpp        # 接続プロファイル構造体、QSettings 永続化 (ProfileStore)
│   └── SoftEtherRpcClient.h / .cpp   # SoftEther JSON-RPC クライアント、SHA-0 認証、TOFU SSL 検証、全 API 呼び出し・パース
└── ui/
    ├── MainWindow.h / .cpp           # メイン画面（左: プロファイル一覧 / 右: サーバー情報・仮想 HUB 一覧、動的言語切替メニュー）
    ├── ProfileDialog.h / .cpp        # 接続プロファイル新規作成・編集ダイアログ、TOFU フィンガープリント表示・クリア
    ├── HubManageDialog.h / .cpp      # 仮想 HUB 管理ダイアログ（Users / Groups / Sessions / Auth & CA / SecureNAT の 5 タブ）
    ├── UserEditDialog.h / .cpp       # ユーザー新規作成・編集ダイアログ（6 認証方式 + クライアント証明書生成・PKCS#12 出力）
    ├── LocalBridgeDialog.h / .cpp    # ローカルブリッジ管理（物理 NIC / Linux tap デバイス作成・削除）
    ├── ProtocolSettingsDialog.h / .cpp # TCP リスナー管理、OpenVPN クローン (.ovpn ZIP 出力)、MS-SSTP、L2TP/IPsec/EtherIP
    ├── ServerCertAndDdnsDialog.h / .cpp # サーバー X.509 証明書（表示/エクスポート/インポート/再生成）& DDNS 設定
    └── ConfigFileDialog.h / .cpp     # vpn_server.config のダウンロード・アップロード・テキストプレビュー
```

### 実装済み主要機能
* **サーバー全体**: `GetServerInfo`, `SetServerPassword`, `EnumEthernet`, `EnumLocalBridge`, `AddLocalBridge`, `DeleteLocalBridge`, `EnumListener`, `CreateListener`, `DeleteListener`, `EnableListener`, `GetOpenVpnSstpConfig`, `SetOpenVpnSstpConfig`, `MakeOpenVpnConfigFile`, `GetIPsecServices`, `SetIPsecServices`, `GetServerCert`, `SetServerCert`, `RegenerateServerCert`, `GetDDnsClientStatus`, `ChangeDDnsClientHostname`, `GetConfig`, `SetConfig`
* **仮想 HUB**: `EnumHub`, `CreateHub`, `DeleteHub`, `SetHubOnline`, `GetHubStatus`, `EnumUser`, `GetUser`, `CreateUser`, `SetUser`, `DeleteUser`, `CreateCert`, `EnumGroup`, `CreateGroup`, `SetGroup`, `DeleteGroup`, `EnumSession`, `DeleteSession`, `GetHubRadius`, `SetHubRadius`, `EnumCa`, `AddCa`, `DeleteCa`, `EnableSecureNAT`, `DisableSecureNAT`, `GetSecureNATOption`, `SetSecureNATOption`

---

## 4. コーディング規約（新機能追加時も厳守すること）

新しいファイルやメソッドを追加する際は、既存の全 21 ファイルと同一のスタイルを維持してください。

1. **ライセンスヘッダ（全 `.h` / `.cpp` 先頭必須）**:
   ```cpp
   // SPDX-License-Identifier: Apache-2.0
   // Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)
   ```
2. **インクルード順序**:
   * `.cpp` ファイルでは対応する自ヘッダを最上部に置き、空行を挟んで `<Q...>`（アルファベット順）、空行を挟んでプロジェクト内ヘッダ（アルファベット順）。
3. **初期化と宣言順序**:
   * ヘッダ内のメンバポインタはすべて `= nullptr;` で初期化。
   * `.cpp` の関数定義順は `.h` の宣言順と一致させ、`// ============================================================================` 形式のセクション見出しコメントを付与。
4. **UI 文字列の国際化**:
   * ユーザーに表示する文字列はすべて `tr("...")` で囲み、ベース言語は英語とする。
5. **非同期 RPC 設計**:
   * `SoftEtherRpcClient` はプロファイル ID (`QString profileId`) をシグナルの第 1 引数として返し、UI 側で `if (profileId != m_profile.id) return;` でフィルタリングする設計を採用している。

---

## 5. 未実装機能ロードマップ（今後の実装候補）

Windows 版 `vpnsmgr` と比較して未実装となっている主な機能群です。

* **フェーズ 1（仮想 HUB のルーティング・セキュリティ中核）**
  1. **アクセスリスト（パケットフィルタリング）管理**: `EnumAccess`, `AddAccess`, `DeleteAccess`, `SetAccessList`（遅延・ジッタ・パケットロス設定含む）
  2. **カスケード接続（拠点間 VPN）管理**: `EnumLink`, `CreateLink`, `SetLink`, `DeleteLink`, `SetLinkOnline`, `GetLinkStatus`
  3. **ユーザー有効期限・セキュリティポリシー設定**: `CreateUser` / `SetUser` / `CreateGroup` / `SetGroup` 内の `ExpireTime_dt` および `Policy:*` フィールド群
* **フェーズ 2（大規模構成・サーバー高度機能）**
  4. **クラスタリング設定**: `GetFarmSetting`, `SetFarmSetting`, `GetFarmInfo`, `EnumFarmMember`
  5. **仮想レイヤ 3 スイッチ管理**: `EnumL3Switch`, `CreateL3Switch`, `DeleteL3Switch`, `StartL3Switch`, `StopL3Switch`, `AddL3If`, `AddL3Table` 等
  6. **Syslog 送信設定 & 仮想 HUB ログ保存設定**: `GetSysLog`, `SetSysLog`, `GetHubLog`, `SetHubLog`
* **フェーズ 3（運用監視・テーブル閲覧・統計）**
  7. **MAC / IP アドレステーブル閲覧・削除**: `EnumMacTable`, `DeleteMacTable`, `EnumIpTable`, `DeleteIpTable`
  8. **セッション詳細・HUB 詳細・サーバー統計・ログ閲覧**: `GetSessionStatus`, `GetHubStatus` 詳細表示, `GetServerStatus`, `EnumLogFile`, `ReadLogFile`

---

## 6. 新規チャット開始時のプロンプト例

新しいチャットを開いたら、この MD ファイルを貼り付けた上で以下のように指示するとスムーズに再開できます：

> 「この引き継ぎドキュメントを前提に、`qvpnsmgr` のフェーズ 1（またはクラスタリング設定など任意の機能）の実装を進めたいです。まず `SoftEtherRpcClient.h / .cpp` に追加するデータ構造体と RPC メソッドの設計から始めましょう。」