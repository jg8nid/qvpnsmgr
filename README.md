# qvpnsmgr

**qvpnsmgr** is an open-source, cross-platform GUI administration tool for **SoftEther VPN Server**, built with **Qt 6** and **C++20**.

It communicates directly with SoftEther VPN Server's built-in **JSON-RPC Admin API** over HTTP/HTTPS, providing a native desktop management experience on Linux, macOS, and Windows with **complete administrative feature parity** alongside the Windows-only *SoftEther VPN Server Manager* (`vpnsmgr`)—leaving no core server or Virtual HUB management functions unimplemented.

> **Current Version:** `0.5.0`  
> **License:** Apache License 2.0

---

## ✨ Features (v0.4.0)

`qvpnsmgr` implements the full administrative surface of SoftEther VPN Server's JSON-RPC Admin API, covering every server-wide and Virtual HUB configuration workflow without unimplemented placeholders.

### Connection, Security & Internationalization
* **Multi-Server Profile Management**: Save and organize multiple connection profiles supporting both **Server Admin Mode** and **Virtual HUB Admin Mode**.
* **Client Connection Setting (`.vpn`) Import & Export**: Generate SoftEther VPN Client compatible `.vpn` connection files directly from server profiles or Virtual HUBs, and import existing `.vpn` files into connection profiles.
* **TOFU (Trust On First Use) Certificate Verification**: Inspects and stores the SHA-256 fingerprint of self-signed server TLS certificates upon first connection and alerts you immediately if a certificate changes.
* **Full Internationalization (i18n) & Runtime Language Switching**: Built-in Qt Linguist localization supporting instant runtime UI switching between **English** and **Japanese** (with extensible `.ts` / `.qm` translation bundles embedded into the binary).

### Server-Wide Administration
* **Server Overview & Detailed Statistics**: View product edition, version/build info, cluster mode, hostname, host OS details, and real-time server-wide traffic/resource statistics (`GetServerInfo`, `GetServerStatus`).
* **Administrator Password**: Change the server-level administrator password and automatically sync the saved local profile (`SetServerPassword`).
* **Local Bridge Management**: Create and delete local bridges between Virtual HUBs and physical/virtual NICs or Linux `tap` devices (`EnumLocalBridge`, `AddLocalBridge`, `DeleteLocalBridge`, `EnumEthernet`).
* **TCP Listeners**: Add, remove, start, or stop TCP listening ports (e.g., `443`, `992`, `1194`, `5555`) with safeguards against locking out your active admin session (`EnumListener`, `CreateListener`, `EnableListener`, `DeleteListener`).
* **VPN Protocol, Cipher & Special Listener Configuration**:
  * **OpenVPN Clone Server**: Enable/disable OpenVPN support, configure UDP port lists, and download a ready-to-use sample `.ovpn` configuration archive (`.zip`) (`GetOpenVpnSstpConfig`, `SetOpenVpnSstpConfig`, `MakeOpenVpnConfigFile`).
  * **MS-SSTP Clone Server**: Toggle MS-SSTP VPN server support.
  * **L2TP / IPsec / EtherIP**: Configure L2TP over IPsec, Raw L2TP, EtherIP / L2TPv3, IPsec Pre-Shared Key (PSK), and the default Virtual HUB (`GetIPsecServices`, `SetIPsecServices`).
  * **Encryption Algorithm & Special Listeners**: Select the SSL-VPN TLS cipher suite (`GetServerCipher`, `SetServerCipher`) and toggle VPN over ICMP / VPN over DNS special listeners (`GetSpecialListener`, `SetSpecialListener`).
* **Server X.509 Certificate, Dynamic DNS (DDNS) & VPN Azure**:
  * Inspect subject/issuer CN, validity dates, and SHA-256 fingerprint; export `.crt` files, import custom certificate/private key pairs, or regenerate self-signed certificates (`GetServerCert`, `SetServerCert`, `RegenerateServerCert`).
  * View assigned SoftEther DDNS FQDN, IPv4/IPv6 global status, and change the DDNS hostname (`GetDDnsClientStatus`, `ChangeDDnsClientHostname`).
  * Manage VPN Azure Cloud Service relay settings and status on supported server editions (`GetAzureStatus`, `SetAzureStatus`).
* **Virtual Layer 3 Switches**: Create, delete, start, and stop Virtual L3 Switches, and manage virtual IP interfaces and static routing tables across multiple Virtual HUBs (`EnumL3Switch`, `AddL3Switch`, `DelL3Switch`, `StartL3Switch`, `StopL3Switch`, `EnumL3If`, `AddL3If`, `DelL3If`, `EnumL3Table`, `AddL3Table`, `DelL3Table`).
* **VPN Clustering (Farm) Management**: Switch server cluster roles (Standalone / Cluster Controller / Cluster Member) and monitor cluster members and connection statuses (`GetFarmSetting`, `SetFarmSetting`, `GetFarmInfo`, `EnumFarmMember`, `GetFarmConnectionStatus`).
* **Log Viewer & Syslog Forwarding**: Inspect and download server/security/packet log files directly (`EnumLogFile`, `ReadLogFile`) and configure server-wide Syslog forwarding (`GetSysLog`, `SetSysLog`).
* **Configuration File Backup & Restore**: Download, preview, edit, and upload raw `vpn_server.config` files directly.

### Virtual HUB Administration
* **2-Row Grid Management UI**: Clean 12-section Virtual HUB management interface organized into a 2-row button grid (Operations & Monitoring on the top row; Configuration & Security on the bottom row) for consistent rendering across Linux desktop themes such as KDE Breeze.
* **Virtual HUB Lifecycle & Status**: Create, delete, toggle Virtual HUBs between Online and Offline states, and inspect detailed HUB statistics (`EnumHub`, `CreateHub`, `DeleteHub`, `SetHubOnline`, `GetHubStatus`).
* **Virtual HUB Properties, Extended Options & Login Message**:
  * Configure maximum concurrent sessions, HUB enumeration visibility, and Virtual HUB administrator passwords (`GetHub`, `SetHub`).
  * Inspect, filter, and modify all Virtual HUB Extended Options and Virtual HUB Admin Options (`GetHubExtOptions`, `SetHubExtOptions`, `GetHubAdminOptions`, `SetHubAdminOptions`).
  * Configure the welcome/warning message displayed on client machines upon connection (`GetHubMsg`, `SetHubMsg`).
* **Source IP Access Control Lists (ACL)**: Restrict VPN connections by source IP address and subnet mask (`GetAcList`, `SetAcList`).
* **User Management**: Full CRUD support for Virtual HUB users across all 6 authentication methods (Anonymous, Password, User Certificate, Root Certificate, RADIUS, NT Domain), account expiration dates (`ExpireTime_dt`), and one-click OpenSSL client certificate & PKCS#12 (`.p12`) / PEM generation (`EnumUser`, `GetUser`, `CreateUser`, `SetUser`, `DeleteUser`).
* **Group Management**: Create, edit, and delete user groups (`EnumGroup`, `GetGroup`, `CreateGroup`, `SetGroup`, `DeleteGroup`).
* **Security Policies**: Configure all 38 granular security policy rules for both users and groups (`policy:*`).
* **Active Session Monitoring & Inspection**: Inspect active client/bridge sessions, view detailed session diagnostics (cipher suite, client product/version, TCP connection count, unicast/broadcast traffic counters), and forcefully disconnect sessions (`EnumSession`, `GetSessionStatus`, `DeleteSession`).
* **MAC & IP Address Tables**: Inspect learned MAC address tables and tracked IP address tables, and delete individual entries (`EnumMacTable`, `DeleteMacTable`, `EnumIpTable`, `DeleteIpTable`).
* **Authentication & CA Management**: Configure external RADIUS servers and manage trusted Root Certification Authorities (`.cer` / `.crt` / `.pem`) (`GetHubRadius`, `SetHubRadius`, `EnumCa`, `AddCa`, `DeleteCa`).
* **SecureNAT Configuration & Runtime Tables**: Enable or disable SecureNAT, configure Virtual Host IP/MAC, Virtual NAT, and Virtual DHCP Server parameters (including static push routes), and inspect active Virtual NAT sessions and Virtual DHCP leases (`GetSecureNatOption`, `SetSecureNatOption`, `EnableSecureNat`, `DisableSecureNat`, `GetSecureNatStatus`, `EnumNat`, `EnumDhcp`).
* **Packet Filtering (Access Lists)**: Manage IPv4/IPv6 packet filtering rules, network latency/packet-loss simulation, and HTTP redirection (`EnumAccess`, `SetAccessList`).
* **Cascade Connections**: Create, edit, toggle Online/Offline, and monitor Site-to-Site VPN links between Virtual HUBs (`EnumLink`, `CreateLink`, `GetLink`, `SetLink`, `DeleteLink`, `SetLinkOnline`, `SetLinkOffline`, `GetLinkStatus`).
* **Virtual HUB Log Settings**: Configure per-HUB security log and packet log saving, rotation intervals, and packet capture granularity (None / Header only / Full packet across TCP, DHCP, UDP, ICMP, IP, ARP, and Ethernet) (`GetHubLog`, `SetHubLog`).

---

## 🌐 Internationalization (i18n)

`qvpnsmgr` is designed from the ground up with full Qt Linguist internationalization support:

* **Supported Languages**: English (source default) and Japanese (`translations/qvpnsmgr_ja.ts`).
* **Zero External Runtime Files Needed**: Compiled `.qm` translation catalogs are automatically bundled into the executable via Qt's resource system (`RESOURCE_PREFIX "/i18n"`), ensuring portable deployment without missing translation paths.
* **Live Runtime Switching**: Switch languages on the fly from the UI without restarting the application; your preferred locale is persisted automatically.
* **Adding a New Language**:
  1. Add a new `.ts` file (e.g., `translations/qvpnsmgr_<lang>.ts`) to `qt_add_translations()` in `CMakeLists.txt`.
  2. Update translation strings using `lupdate` (`cmake --build build --target update_translations`) and translate them with **Qt Linguist**.
  3. Rebuild the project—`lrelease` will automatically compile and embed the `.qm` bundle.

---

## 🛠️ Build Requirements

* **Compiler**: C++20-compatible compiler (GCC 11+, Clang 14+, or MSVC 2022+)
* **Build System**: CMake 3.22 or later
* **Framework**: Qt 6.2 or later with the following modules:
  * `Qt6::Core`
  * `Qt6::Widgets`
  * `Qt6::Network`
  * `Qt6::LinguistTools` (for compiling `.ts` translation sources into `.qm` bundles)
* **Library**: OpenSSL (including development headers)

### Installing Dependencies on Linux

**RHEL / AlmaLinux / Rocky Linux / Fedora:**
```bash
sudo dnf install cmake gcc-c++ qt6-qtbase-devel qt6-qttools-devel openssl-devel
```

**Ubuntu / Debian:**
```bash
sudo apt update
sudo apt install cmake g++ qt6-base-dev qt6-tools-dev qt6-tools-dev-tools libssl-dev
```

---

## 🚀 Building from Source

```bash
git clone https://github.com/jg8nid/qvpnsmgr.git
cd qvpnsmgr

cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
```

Run the compiled binary:
```bash
./build/qvpnsmgr
```

*(Optional)* Install system-wide:
```bash
sudo cmake --install build
```

---

## 📖 Quick Start

1. **Enable JSON-RPC on SoftEther VPN Server**:
   Ensure SoftEther VPN Server (v4.29+ / v5.x) is running and its HTTPS/JSON-RPC listener port (default `5555` or `443`) is reachable.
2. **Create a Connection Profile**:
   Launch `qvpnsmgr`, click **New Setting** (or import an existing `.vpn` connection file), and enter your server's hostname/IP, port, and administrator password.
   * Leave **Virtual HUB Name** empty to connect in **Server Admin Mode**.
   * Enter a specific Virtual HUB name to connect in **Virtual HUB Admin Mode**.
3. **Verify Server Certificate**:
   On first connection to a server using a self-signed certificate, review the displayed SHA-256 fingerprint and click **Yes** to trust and pin it to your local profile.

---

## 🤝 Contributing & Testing

Contributions, bug reports, testing feedback across Linux distributions / desktop environments, and pull requests are welcome!
Please ensure that any submitted source files retain the project's SPDX license header (`Apache-2.0`) and wrap user-facing strings in `tr()` for localization support.

---

## 📄 License

Copyright (c) 2026 Mitsuyasu Ichimura (<mitsu@topazium.site>)

Licensed under the **Apache License, Version 2.0** (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at:

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
