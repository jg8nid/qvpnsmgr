# Install qvpnsmgr on Enterprise Linux 9 and 10

The [`jg8nid/qvpnsmgr` COPR repository](https://copr.fedorainfracloud.org/coprs/jg8nid/qvpnsmgr/) provides x86_64 packages for Enterprise Linux 9 and 10. Installation from COPR was verified on AlmaLinux 9 and 10.3.

## Enable EPEL

Use the instructions for your distribution.

### AlmaLinux and Rocky Linux

```bash
sudo dnf install dnf-plugins-core
sudo dnf install epel-release
```

### Red Hat Enterprise Linux

On a registered RHEL system, set `EL_MAJOR` to match your installed release.

```bash
EL_MAJOR=9  # Set to 10 on RHEL 10.
sudo dnf install dnf-plugins-core
sudo dnf install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${EL_MAJOR}.noarch.rpm"
```

For more details, see the [Fedora EPEL setup guide](https://docs.fedoraproject.org/en-US/epel/getting-started/).

## Install from COPR

### Enterprise Linux 9

```bash
sudo dnf copr enable jg8nid/qvpnsmgr
sudo dnf install qvpnsmgr
```

On EL9, the same COPR repository provides the Qt 6 version of QtKeychain, which DNF installs as a dependency.

### Enterprise Linux 10

Select the RHEL-based COPR build explicitly.

```bash
sudo dnf copr enable jg8nid/qvpnsmgr rhel+epel-10-x86_64
sudo dnf install qvpnsmgr
```

Launch **qvpnsmgr** from your application menu or run `qvpnsmgr` in a terminal.
