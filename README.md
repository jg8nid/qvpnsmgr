# qvpnsmgr

**qvpnsmgr** is an open-source, cross-platform GUI administration tool for **SoftEther VPN Server**, built with **Qt 6** and **C++20**.

It communicates directly with SoftEther VPN Server's built-in **JSON-RPC Admin API** over HTTP/HTTPS, providing a native desktop management experience on Linux, macOS, and Windows as a modern alternative to the Windows-only *SoftEther VPN Server Manager* (`vpnsmgr`).

> **Current Version:** `0.2.0` (2nd Public Release)  
> **License:** Apache License 2.0

---

## ✨ Features (v0.2.0)

### Connection & Security Management
* **Multi-Server Profile Management**: Save and organize multiple connection profiles supporting both **Server Admin Mode** and **Virtual HUB Admin Mode**.
* **TOFU (Trust On First Use) Certificate Verification**: Inspects and stores the SHA-256 fingerprint of self-signed server TLS certificates upon first connection and alerts you immediately if a certificate changes.
* **Dynamic UI Localization**: Built-in runtime language switcher powered by Qt Linguist (`.qm` translation bundles).

### Server-Wide Administration
* **Server Overview**: View product edition, version/build info, cluster mode, hostname, and host OS details (`GetServerInfo`).
* **Administrator Password**: Change the server-level administrator password and automatically sync the saved local profile (`SetServerPassword`).
* **Local Bridge Management**: Create and delete local bridges between Virtual HUBs and physical/virtual NICs or Linux `tap` devices (`EnumLocalBridge`, `AddLocalBridge`, `DeleteLocalBridge`).
* **TCP Listeners**: Add, remove, start, or stop TCP listening ports (e.g., `443`, `992`, `1194`, `5555`) with safeguards against locking out your active admin session.
* **VPN Protocol Configuration**:
  * **OpenVPN Clone Server**: Enable/disable OpenVPN support, configure UDP port lists, and download a ready-to-use sample `.ovpn` configuration archive (`.zip`).
  * **MS-SSTP Clone Server**: Toggle MS-SSTP VPN server support.
  * **L2TP / IPsec / EtherIP**: Configure L2TP over IPsec, Raw L2TP, EtherIP / L2TPv3, IPsec Pre-Shared Key (PSK), and the default Virtual HUB.
* **Server X.509 Certificate & Dynamic DNS (DDNS)**:
  * Inspect subject/issuer CN, validity dates, and SHA-256 fingerprint; export `.crt` files, import custom certificate/private key pairs, or regenerate self-signed certificates.
  * View assigned SoftEther DDNS FQDN, IPv4/IPv6 global status, and change the DDNS hostname.
* **Configuration File Backup & Restore**: Download, preview, edit, and upload raw `vpn_server.config` files directly.

### Virtual HUB Administration
* **Virtual HUB Lifecycle**: Create, delete, and toggle Virtual HUBs between Online and Offline states.
* **Virtual HUB Properties**: Configure maximum concurrent sessions, HUB enumeration visibility, and Virtual HUB administrator passwords (`GetHub`, `SetHub`).
* **Source IP Access Control Lists (ACL)**: Restrict VPN connections by source IP address and subnet mask (`GetAcList`, `SetAcList`).
* **User Management**: Full CRUD support for Virtual HUB users across all 6 authentication methods (Anonymous, Password, User Certificate, Root Certificate, RADIUS, NT Domain), account expiration dates (`ExpireTime_dt`), and one-click client certificate & PKCS#12 (`.p12`) generation.
* **Group Management**: Create, edit, and delete user groups.
* **Security Policies**: Configure all 38 granular security policy rules for both users and groups.
* **Active Session Monitoring**: Inspect active client/bridge sessions and forcefully disconnect sessions (`EnumSession`, `DeleteSession`).
* **Authentication & CA Management**: Configure external RADIUS servers and manage trusted Root Certification Authorities (`.cer` / `.crt` / `.pem`).
* **SecureNAT Configuration**: Enable or disable SecureNAT and configure the Virtual Host IP/MAC, Virtual NAT, and Virtual DHCP Server parameters.
* **Packet Filtering (Access Lists)**: Manage IPv4/IPv6 packet filtering rules, network latency/packet-loss simulation, and HTTP redirection (`EnumAccess`, `SetAccessList`).
* **Cascade Connections**: Create, edit, toggle Online/Offline, and monitor Site-to-Site VPN links between Virtual HUBs (`EnumLink`, `CreateLink`, `GetLink`, `SetLink`, `GetLinkStatus`).

---

## 🛠️ Build Requirements

* **Compiler**: C++20-compatible compiler (GCC 11+, Clang 14+, or MSVC 2022+)
* **Build System**: CMake 3.16 or later
* **Framework**: Qt 6.2 or later with the following modules:
  * `Qt6::Core`
  * `Qt6::Widgets`
  * `Qt6::Network`
  * `Qt6::LinguistTools` (optional, for building `.qm` translation files)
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
   Launch `qvpnsmgr`, click **New Setting**, and enter your server's hostname/IP, port, and administrator password.
   * Leave **Virtual HUB Name** empty to connect in **Server Admin Mode**.
   * Enter a specific Virtual HUB name to connect in **Virtual HUB Admin Mode**.
3. **Verify Server Certificate**:
   On first connection to a server using a self-signed certificate, review the displayed SHA-256 fingerprint and click **Yes** to trust and pin it to your local profile.

---

## 🗺️ Roadmap

Planned features for upcoming releases toward parity with the Windows `vpnsmgr` client:

* **VPN Clustering Configuration** (Cluster Controller / Cluster Member management)
* **Virtual Layer 3 Switches** (Virtual interfaces & static routing tables)
* **MAC / IP Address Tables** inspection and management
* **Server/HUB Log File Viewer & Syslog Forwarding**

---

## 🤝 Contributing

Contributions, bug reports, and pull requests are welcome!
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
