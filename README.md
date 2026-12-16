# qvpnsmgr

**qvpnsmgr** is an open-source, cross-platform GUI administration tool for **SoftEther VPN Server**, built with **Qt 6** and **C++20**.

It communicates directly with SoftEther VPN Server's built-in **JSON-RPC Admin API** over HTTP/HTTPS, providing a native desktop management experience on Linux, macOS, and Windows with **complete administrative feature parity** alongside the Windows-only *SoftEther VPN Server Manager* (`vpnsmgr`)—leaving no core server or Virtual HUB management functions unimplemented.

> **Current Version:** `1.0.0-rc.7`<br>
> **License:** Apache License 2.0

---

## ✨ Features

`qvpnsmgr` implements the full administrative surface of SoftEther VPN Server's JSON-RPC Admin API, covering every server-wide and Virtual HUB configuration workflow without unimplemented placeholders.

### Connection, Security & Internationalization
* **Multi-Server Profile Management**: Save and organize multiple connection profiles supporting both **Server Admin Mode** and **Virtual HUB Admin Mode**.
* **Client Connection Setting (`.vpn`) Import & Export**: Generate SoftEther VPN Client compatible `.vpn` connection files directly from server profiles or Virtual HUBs, and import existing `.vpn` files into connection profiles.
* **Server certificate verification**: Saves the SHA-256 fingerprint per profile and asks for confirmation when the certificate changes, even if a trusted certificate authority issued the replacement. It also warns when the connection hostname or IP address does not match the certificate, even if the saved fingerprint matches.
* **Language settings**: Open **Language** on the main toolbar and restart the application after choosing a language.

### Server-Wide Administration
* **Server capabilities** — qvpnsmgr queries `GetCaps` once per connection. For SoftEther 4.44, a disabled `b_suppport_push_route` flag also indicates restrictions on external and certificate authentication, source IP access control, full packet logging and Syslog. Custom builds may differ. Missing capability information leaves the corresponding controls available. Reconnect to refresh the capability information.
* **Server Overview & Detailed Statistics**: View product edition, version/build info, cluster mode, hostname, host OS details, and real-time server-wide traffic/resource statistics (`GetServerInfo`, `GetServerStatus`).
* **Administrator Password**: Change the server-level administrator password and update the system keychain for profiles using saved credentials (`SetServerPassword`).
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
  * Enable or disable VPN Azure and check the relay connection on standalone VPN Servers with Dynamic DNS enabled, including Linux servers (`GetAzureStatus`, `SetAzureStatus`).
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
* **Certificate revocation** — Open **Auth Settings → Certificate Revocation List (CRL)** in a Virtual HUB to add, edit or delete rules. Enter subject fields, serial number or fingerprints manually, or load one PEM or DER certificate. A rule rejects certificates matching all its populated fields. Leave unused fields blank.
* **SecureNAT Configuration & Runtime Tables**: Enable or disable SecureNAT, configure Virtual Host IP/MAC, Virtual NAT, and Virtual DHCP Server parameters (including static push routes), and inspect active Virtual NAT sessions and Virtual DHCP leases (`GetSecureNatOption`, `SetSecureNatOption`, `EnableSecureNat`, `DisableSecureNat`, `GetSecureNatStatus`, `EnumNat`, `EnumDhcp`).
* **Packet Filtering (Access Lists)**: Manage IPv4/IPv6 packet filtering rules, network latency/packet-loss simulation, and HTTP redirection (`EnumAccess`, `SetAccessList`).
* **Cascade Connections**: Create, edit, toggle Online/Offline, and monitor Site-to-Site VPN links between Virtual HUBs (`EnumLink`, `CreateLink`, `GetLink`, `SetLink`, `DeleteLink`, `SetLinkOnline`, `SetLinkOffline`, `GetLinkStatus`).
* **Virtual HUB Log Settings**: Configure per-HUB security log and packet log saving, rotation intervals, and packet capture granularity (None / Header only / Full packet across TCP, DHCP, UDP, ICMP, IP, ARP, and Ethernet) (`GetHubLog`, `SetHubLog`).

---

## 🌐 Internationalization (i18n)

**You can add or update a language without rebuilding qvpnsmgr.** At startup, qvpnsmgr discovers external Qt translation files named `qvpnsmgr_<locale>.qm`, such as `qvpnsmgr_es.qm` (Spanish) or `qvpnsmgr_pt_BR.qm` (Brazilian Portuguese).

English is the source language and the fallback for untranslated text. The standard build includes Japanese, German, French, Turkish, Simplified Chinese and Traditional Chinese. The **Language** menu lists the translation catalogs found at startup.

> **Translation notice**
>
> The translations included with qvpnsmgr were generated with AI assistance and may contain errors or unnatural phrasing. We welcome [translation improvements](#contribute-a-translation), especially from native speakers.

### Install and select a language

1. If the language is already listed, skip to step 3. Otherwise, copy its `.qm` file to one of the directories below. Create the directory if needed.
2. Start or restart qvpnsmgr so it discovers the file.
3. Open **Language** at the right end of the main toolbar and select a language. Choose **System Default** to follow your operating system's locale. Restart qvpnsmgr to apply your choice.

Selecting a specific language also sets the application's locale and uses Qt dialogs, including the file picker, so they follow that language. Standard dialog text comes from Qt's installed `qtbase` translations (see [Optional Linux packages](#optional-linux-packages)). Missing translations fall back to English. **System Default** keeps the desktop's native dialog preferences.

qvpnsmgr uses the first matching nonempty catalog in the following search order.

| Location | Example |
| --- | --- |
| Current user's application data, under `translations/` | `~/.local/share/qvpnsmgr/translations/` on Linux by default |
| System application data, under `translations/` | `/usr/local/share/qvpnsmgr/translations/` or `/usr/share/qvpnsmgr/translations/` on Linux |
| `translations/` beside the executable | `build/translations/` when running `./build/qvpnsmgr` |

Qt determines the application data directories through `QStandardPaths::AppDataLocation`. On Linux, you can test a translation for your account without administrator privileges. For example, run these commands from the directory containing `qvpnsmgr_es.qm`.

```bash
dest="${XDG_DATA_HOME:-$HOME/.local/share}/qvpnsmgr/translations"
mkdir -p "$dest"
cp qvpnsmgr_es.qm "$dest/"
```

### Create or update a translation

Run the commands below from the repository root using Qt 6 Linguist tools. On Ubuntu and Debian, select the Qt 6 tools for the current shell even if Qt 5 is also installed.

```bash
export PATH="/usr/lib/qt6/bin:$PATH"
```

1. Extract the English strings into an editable `.ts` catalog. Replace `es` in both the language code and filename with your target locale. Run the same command again to refresh an existing catalog.

   ```bash
   lupdate src -source-language en -target-language es -ts translations/qvpnsmgr_es.ts
   ```

   Both workflows include RPC error messages and Virtual HUB option descriptions. To refresh all catalogs registered in CMake at once, run these commands instead.

   ```bash
   cmake -S . -B build
   cmake --build build --target update_translations
   ```

2. Open `translations/qvpnsmgr_es.ts` in **Qt Linguist**. Translate the strings, preserve placeholders such as `%1` and `%2`, mark completed entries as finished, and save the file.
3. Compile the catalog into a `.qm` file, then follow the installation steps above.

   ```bash
   lrelease translations/qvpnsmgr_es.ts -qm qvpnsmgr_es.qm
   ```

### Contribute a translation

Submit the editable `translations/qvpnsmgr_<locale>.ts` file in a pull request. For a new language, add the locale code to `QVPNSMGR_LOCALES` in `CMakeLists.txt` and rerun CMake. The standard build generates the `.qm` file in `build/translations/` and installs it under `<prefix>/share/qvpnsmgr/translations/` by default. Leave generated `.qm` files out of the pull request.

To compile all registered catalogs without building the application, run `cmake --build build --target release_translations`. The `update_translations` target scans only `src/` and updates the editable catalogs.

Linux desktop menus and software centers use separate metadata. When adding a language or changing these descriptions, update both files manually. For Spanish, use the following entries.

* In [qvpnsmgr.desktop](resources/qvpnsmgr.desktop), add `GenericName[es]`, `Comment[es]` and `Keywords[es]`. End each keyword with a semicolon.
* In the [AppStream metadata](resources/io.github.jg8nid.qvpnsmgr.metainfo.xml), add a `<summary xml:lang="es">` and a translated `<p xml:lang="es">` after each corresponding English paragraph. Keep the application name unchanged.

Check the files with the optional validation tools listed below.

```bash
desktop-file-validate resources/qvpnsmgr.desktop
appstreamcli validate --no-net resources/io.github.jg8nid.qvpnsmgr.metainfo.xml
```

---

## 🛠️ Build Requirements

* **Compiler**: C++20-compatible compiler (GCC 11+, Clang 14+, or MSVC 2022+)
* **Build System**: CMake 3.22 or later
* **Framework**: Qt 6.2 or later with the following modules:
  * `Qt6::Core`
  * `Qt6::Widgets`
  * `Qt6::Network`
  * `LinguistTools` (for compiling `.ts` translation sources into `.qm` bundles)
* **Library**: OpenSSL (including development headers)

### Installing Dependencies on Linux

**RHEL / AlmaLinux / Rocky Linux / Fedora:**
```bash
sudo dnf install cmake gcc-c++ qt6-qtbase-devel qt6-qttools-devel qt6-linguist openssl-devel
```

**Ubuntu / Debian:**
```bash
sudo apt update
sudo apt install cmake g++ libgl-dev qt6-base-dev qt6-tools-dev qt6-tools-dev-tools libssl-dev
```

Check that your distribution provides the Qt version listed above. On RHEL and derivatives, some packages may require EPEL or be unavailable for your release.

### Optional Linux packages

| Purpose | Ubuntu / Debian | Fedora |
| --- | --- | --- |
| Save administrator passwords (install before configuring CMake) | `qtkeychain-qt6-dev` | `qtkeychain-qt6-devel` |
| Translate Qt standard dialogs at runtime | `qt6-translations-l10n` | `qt6-qttranslations` |
| Validate desktop and AppStream metadata | `desktop-file-utils` and `appstream` | `desktop-file-utils` and `appstream` |

CMake detects QtKeychain automatically. If you install it later, rerun CMake and rebuild. Look for `Administrator password storage: QtKeychain` in the configuration output. A linked build also needs the QtKeychain runtime library and a working password store such as KWallet or GNOME Keyring to save passwords. To disable integration, configure with `-DQVPNSMGR_WITH_QTKEYCHAIN=OFF`. You can still choose **Ask on each connection** or **No password**.

The build dependencies above include the translation tools. On Ubuntu and Debian, translators who only need to edit and compile catalogs can install `qt6-l10n-tools` for `lupdate` and `lrelease` and `linguist-qt6` for the editor. On Fedora, install `qt6-linguist` for both.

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
   Launch `qvpnsmgr`, click **New Setting** (or import an existing `.vpn` connection file), enter your server's hostname/IP and port, then choose how to handle the administrator password.
   * **Save in system keychain** uses QtKeychain with a desktop password store such as KWallet or GNOME Keyring. If the store cannot be read, the app prompts for the password. New passwords are never saved in plaintext.
   * Choose **Ask on each connection** for a session-only password or **No password** for an empty password.
   * On the first connection to each older profile, the app tries to move its plaintext password to the keychain. If migration fails, the old value remains in the settings and the app prompts for the password. Select **Ask on each connection** and save the profile to discard the old value without migrating it.
   * Leave **Virtual HUB Name** empty to connect in **Server Admin Mode**.
   * Enter a specific Virtual HUB name to connect in **Virtual HUB Admin Mode**.
3. **Verify Server Certificate**:
   On first connection, qvpnsmgr saves the fingerprint automatically when the certificate is trusted and matches the connection address. For a self-signed or unverified certificate, verify the fingerprint before selecting **Yes**. If the certificate changes later, compare the saved and presented fingerprints and confirm the replacement with the server administrator.

   If the hostname or IP address does not match the certificate, check the address in the profile and verify the displayed SHA-256 fingerprint before continuing. **No** is the default for a name mismatch. Selecting **Yes** accepts the name mismatch for the current connection only. Selecting **No** stops the connection and keeps the previous fingerprint.
4. **Set the administrator password if prompted**. In server administration mode, qvpnsmgr requires a password when the server accepts an empty one. Canceling disconnects you. A server with no password may accept any supplied password, so after successful authentication with a nonempty password, qvpnsmgr checks once whether an empty password also works. This may produce an authentication failure in the server log. Virtual HUB administration skips this check.
5. **Configure VPN Azure (optional)**. In Server Admin Mode, open **Cert, DDNS & VPN Azure...** and select **VPN Azure**. Toggle **Enable VPN Azure Cloud Service** and click **Apply**. Use **Refresh Status** to check the relay connection. The **Dynamic DNS** tab controls the hostname used for `<hostname>.vpnazure.net`.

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

### Qt licensing

qvpnsmgr uses Qt 6 under the [GNU LGPLv3](LICENSES/LGPL-3.0-only.txt), which incorporates the [GNU GPLv3](LICENSES/GPL-3.0-only.txt). Qt is copyright © The Qt Company Ltd. and other contributors.

You may modify the Qt libraries or replace them with interface-compatible versions. Reverse engineering qvpnsmgr is not prohibited, including when debugging those changes.

Open **Help → About qvpnsmgr** to read both license texts and the application's [Apache License 2.0](LICENSE) offline. CMake also installs all three files in `<prefix>/share/licenses/qvpnsmgr/` by default.
