# qvpnsmgr 未実装機能一覧（Windows版 `vpnsmgr` 比較）

本書は、公式 Windows 版「SoftEther VPN サーバー管理マネージャ（`vpnsmgr`）」が備える機能と、現在の `qvpnsmgr`（v0.1.0）の実装状況を比較し、未実装および部分実装の機能を優先度・カテゴリ別に整理したものです。

## 1. 現在の実装済み機能サマリー

比較の前提として、現在 `qvpnsmgr` で実装・動作確認済みの主要機能は以下の通りです。

* **接続管理**: 接続プロファイル管理（Server Admin Mode / HUB Admin Mode）、TOFU 方式のサーバー証明書フィンガープリント検証

* **サーバー全体設定**:

  * サーバー情報表示 (`GetServerInfo`)

  * 管理者パスワード変更 (`SetServerPassword`)

  * ローカルブリッジ管理（物理 NIC / Linux `tap` デバイス作成・削除）

  * TCP リスナー管理（追加・削除・開始/停止）

  * VPN プロトコル設定（OpenVPN クローン、サンプル `.ovpn` ZIP 出力、MS-SSTP、L2TP/IPsec、EtherIP/L2TPv3）

  * サーバー SSL 証明書管理（詳細表示、エクスポート、インポート、自己署名証明書再生成）

  * ダイナミック DNS（DDNS）クライアント（ステータス確認、ホスト名変更）

  * 設定ファイル (`vpn_server.config`) のダウンロード・アップロード (`GetConfig` / `SetConfig`)

* **仮想 HUB 管理**:

  * 仮想 HUB の作成・削除・オンライン/オフライン切替

  * ユーザー管理（全6認証方式対応、クライアント証明書生成・PKCS#12 出力）

  * グループ管理（作成・編集・削除）

  * アクティブセッション一覧表示・強制切断

  * 認証設定（外部 RADIUS サーバー設定 `GetHubRadius`/`SetHubRadius`、信頼するルート証明機関 CA 管理 `EnumCa`/`AddCa`/`DeleteCa`）

  * SecureNAT 設定（有効/無効切替および初期状態自動判定、仮想ホスト・仮想 NAT・仮想 DHCP サーバー詳細設定）

## 2. 未実装機能一覧（優先度・カテゴリ別）

### A. サーバー全体・ネットワークインフラ機能（中〜高優先度）

| カテゴリ | 機能名 | Windows版 `vpnsmgr` での操作場所 | 対応する主な JSON-RPC API | 備考 | 
| :--- | :--- | :--- | :--- | :--- | 
| **アクセス制限** | **接続元 IP アクセス制限リスト**（特定の送信元 IP からの VPN 接続自体を許可/拒否） | サーバー管理画面 →「接続元 IP アクセス制限リスト」 | `GetAcList`, `SetAcList` | **未実装**。仮想 HUB 内のパケットフィルタ（`EnumAccess`）とは別のサーバー全体レベル制限。 | 
| **L3 スイッチ** | **仮想レイヤ 3 スイッチ管理**（作成・削除・開始/停止、仮想インターフェース追加、静的ルーティングテーブル編集） | サーバー管理画面 →「仮想レイヤ 3 スイッチ」 | `EnumL3Switch`, `AddL3Switch`, `DelL3Switch`, `StartL3Switch`, `StopL3Switch`, `AddL3If`, `DelL3If`, `AddL3Table`, `DelL3Table` | **未実装**。複数の仮想 HUB 間を L3 ルーティングする際に必須となる機能。 | 
| **クラスタリング** | **クラスタ構成設定**（スタンドアロン / クラスタコントローラ / クラスタメンバ切替、パブリックIP・重み設定） | サーバー管理画面 →「クラスタリング設定」 | `GetFarmSetting`, `SetFarmSetting`, `GetFarmInfo`, `EnumFarmMember` | **未実装**。クラスタ構成時のコントローラ/メンバ状態一覧も未対応。 | 
| **ログ・監視** | **Syslog 送信設定**（パケットログ・セキュリティログの外部 Syslog サーバー転送） | サーバー管理画面 →「Syslog 送信設定」 | `GetSysLog`, `SetSysLog` | **未実装**。 | 
| **暗号化・通信** | **暗号化アルゴリズム設定**（SSL/TLS 暗号スイート・バージョン選択） | サーバー管理画面 →「暗号化と通信関係の設定」 | `GetServerCipher`, `SetServerCipher` | **未実装**。 | 
| **サーバー詳細** | **サーバー詳細オプション / 接続マネージャー設定**（VPN over ICMP / DNS の有効化等） | サーバー管理画面 →「サーバー設定の編集」 | `GetSpecialListener`, `SetSpecialListener` 等 | **未実装**。 | 

### B. 仮想 HUB 高度なセキュリティ・ルーティング機能（高優先度）

| カテゴリ | 機能名 | Windows版 `vpnsmgr` での操作場所 | 対応する主な JSON-RPC API | 備考 | 
| :--- | :--- | :--- | :--- | :--- | 
| **HUB 基本設定** | **仮想 HUB のプロパティ編集**（HUB 管理パスワード変更、最大同時セッション数、列挙禁止 `NoEnum` フラグ設定） | 仮想 HUB 管理 →「仮想 HUB のプロパティ」 | `GetHub`, `SetHub` | **未実装**。拡張オプションとは別の基本プロパティ設定ダイアログ。 | 
| **アクセスリスト** | **パケットフィルタリング（アクセスリスト）管理**（IPv4/IPv6、TCP/UDP ポート、MAC、遅延/ジッタ/パケットロスシミュレーション設定） | 仮想 HUB 管理 →「アクセスリスト」 | `EnumAccess`, `AddAccess`, `DeleteAccess`, `SetAccessList` | **未実装**。ファイアウォール制御およびネットワーク遅延テスト機能を含む重要機能。 | 
| **カスケード接続** | **カスケード接続管理**（拠点間 VPN 接続の作成・編集・削除・オンライン/オフライン・接続状態確認） | 仮想 HUB 管理 →「カスケード接続」 | `EnumLink`, `CreateLink`, `SetLink`, `DeleteLink`, `SetLinkOnline`, `GetLinkStatus` | **未実装**。拠点間常時接続（Site-to-Site VPN）の構築に必須。 | 
| **セキュリティポリシー** | **セキュリティポリシー設定**（ユーザー単位・グループ単位の DHCP 禁止、IP スプーフィング禁止、多重ログイン制限、最大 TCP コネクション数制限など） | ユーザー編集 / グループ編集 →「セキュリティポリシー」 | `CreateUser` / `SetUser` / `CreateGroup` / `SetGroup` 内の `Policy:*` パラメータ群 | **未実装**。RPC 自体は同一メソッドの追加フィールドで対応可能。 | 
| **拡張オプション** | **仮想 HUB 拡張オプション設定**（ブロードキャスト制限、ログ保存粒度、VLAN ID フィルタ等） | 仮想 HUB 管理 →「仮想 HUB の拡張オプション」 | `GetHubAdminOptions`, `SetHubAdminOptions`, `GetHubExtOptions`, `SetHubExtOptions` | **未実装**。HUB 単位の細かい挙動制御に利用される。 | 
| **メッセージ** | **ログイン時メッセージ設定**（クライアント接続時に表示するウェルカムメッセージ/警告文） | 仮想 HUB 管理 →「メッセージ設定」 | `GetHubMsg`, `SetHubMsg` | **未実装**。 | 
| **ログ設定** | **仮想 HUB ログ保存設定**（セキュリティログ・パケットログの保存有無・ローテーション周期・記録対象パケット種別） | 仮想 HUB 管理 →「ログ保存設定」 | `GetHubLog`, `SetHubLog` | **未実装**。 | 

### C. ステータス監視・テーブル閲覧・統計系機能（中優先度）

| カテゴリ | 機能名 | Windows版 `vpnsmgr` での操作場所 | 対応する主な JSON-RPC API | 備考 | 
| :--- | :--- | :--- | :--- | :--- | 
| **テーブル閲覧** | **MAC アドレステーブル一覧・削除** | 仮想 HUB 管理 →「MAC アドレステーブル」 | `EnumMacTable`, `DeleteMacTable` | **未実装**。現在は HUB 一覧に件数 (`NumMacTables`) のみ表示。 | 
| **テーブル閲覧** | **IP アドレステーブル一覧・削除** | 仮想 HUB 管理 →「IP アドレステーブル」 | `EnumIpTable`, `DeleteIpTable` | **未実装**。 | 
| **SecureNAT 監視** | **仮想 NAT セッション一覧 / 仮想 DHCP リーステーブル閲覧** | 仮想 HUB 管理 → SecureNAT →「SecureNAT の状態」 | `EnumNat`, `EnumDhcp` | **未実装**。稼働中の NAT 変換テーブルと払い出し済み DHCP IP 一覧の確認機能。 | 
| **セッション詳細** | **セッション詳細ステータス表示**（暗号化方式、サーバー/クライアント製品バージョン、通信統計詳細） | 仮想 HUB 管理 → セッション選択 →「セッション情報」 | `GetSessionStatus` | **未実装**。現在は一覧サマリ (`EnumSession`) のみ。 | 
| **HUB 詳細** | **仮想 HUB ステータス詳細表示**（累計通信パケット数、ユニキャスト/ブロードキャスト内訳、起動日時等） | 仮想 HUB 管理 →「仮想 HUB のステータス」 | `GetHubStatus` | SecureNAT 有効判定のために内部呼び出しは行っているが、詳細ダイアログは未作成。 | 
| **ログ閲覧** | **サーバー/HUB ログファイル一覧・ダウンロード** | サーバー管理 / HUB 管理 →「ログファイルの表示」 | `EnumLogFile`, `ReadLogFile` | **未実装**。 | 
| **サーバー統計** | **サーバー全体ステータス・トラフィック統計** | サーバー管理 →「サーバーのステータス」 | `GetServerStatus` | **未実装**。メモリ使用量、総セッション数、累計トラフィック等の表示。 | 

### D. 特殊・レガシー・エンタープライズ連携機能（低優先度）

| カテゴリ | 機能名 | Windows版 `vpnsmgr` での操作場所 | 対応する主な JSON-RPC API | 備考 | 
| :--- | :--- | :--- | :--- | :--- | 
| **Azure 連携** | **VPN Azure クラウドサービス設定** | サーバー管理画面 →「VPN Azure 設定」 | `GetAzureStatus`, `SetAzureStatus` | **未実装**。Windows 版固有のクラウド中継機能（Linux 版サーバーでは原則非対応）。 | 
| **OpenVPN 証明** | **ユーザー詳細プロパティ編集**（有効期限設定、クライアント証明書表示/エクスポート） | ユーザー編集画面の有効期限・証明書詳細 | `GetUser` / `SetUser` 内の `ExpireTime_dt`, `UserX_bin` | `UserDetail` 構造体には一部フィールド定義済みだが、UI 編集項目は未実装。 | 
| **管理ツール機能** | **接続設定のインポート/エクスポート & クライアント接続設定ファイル (`.vpn`) 生成** | メイン画面メニュー | ローカル機能 | サーバー接続プロファイルの出力、およびクライアント配布用 `.vpn` ファイル生成。 | 
| **CLI 連携** | **`vpncmd` コマンド実行 / ヘルプ連携** | ツールバー「コマンドライン管理ツール」 | 外部プロセス起動 | 必要に応じてローカルの `vpncmd` をターミナルで起動するランチャー機能。 | 

## 3. 今後の推奨実装ロードマップ（案）

実用性と利用頻度の観点から、以下の順序での機能追加を推奨します。

1. **フェーズ 1（仮想 HUB 運用・セキュリティの中核）**

   * **仮想 HUB のプロパティ編集** (`GetHub` / `SetHub`) & **接続元 IP アクセス制限リスト** (`GetAcList` / `SetAcList`)

   * **アクセスリスト（パケットフィルタリング）管理** (`EnumAccess` / `AddAccess` / `DeleteAccess`)

   * **カスケード接続管理** (`EnumLink` / `CreateLink` / `SetLinkOnline` 等)

   * **ユーザーの有効期限設定・セキュリティポリシー設定**

2. **フェーズ 2（大規模構成・ルーティング・ログ設定）**

   * **仮想レイヤ 3 スイッチ管理** (`EnumL3Switch` / `AddL3Switch` / `AddL3If` / `AddL3Table` 等)

   * **クラスタリング設定** (`GetFarmSetting` / `SetFarmSetting` / `GetFarmInfo` / `EnumFarmMember`)

   * **Syslog 送信設定** (`GetSysLog` / `SetSysLog`) & **仮想 HUB ログ保存設定** (`GetHubLog` / `SetHubLog`)

3. **フェーズ 3（運用監視・トラブルシューティング）**

   * **MAC / IP アドレステーブル閲覧・削除** (`EnumMacTable` / `EnumIpTable`)

   * **仮想 NAT / DHCP リーステーブル閲覧** (`EnumNat` / `EnumDhcp`)

   * **セッション詳細情報・サーバー詳細ステータスダイアログ** (`GetSessionStatus` / `GetServerStatus`)

   * **ログファイル一覧取得・閲覧/ダウンロード** (`EnumLogFile` / `ReadLogFile`)