# Install qvpnsmgr on Debian

The [qvpnsmgr APT repository](https://apt.topazium.site/) provides packages for these Debian releases.

- Debian 12 (Bookworm), with `DIST=bookworm`
- Debian 13 (Trixie), with `DIST=trixie`

## Add the repository and install qvpnsmgr

Set `DIST` to the codename of your Debian release. If `wget` is missing, install it with `sudo apt install wget`.

```bash
DIST=bookworm
SOURCE_FILE="jg8nid-${DIST}.sources"

wget -O "$SOURCE_FILE" "https://apt.topazium.site/$SOURCE_FILE" &&
  sudo install -m 0644 "$SOURCE_FILE" "/etc/apt/sources.list.d/$SOURCE_FILE" &&
  sudo apt update &&
  sudo apt install qvpnsmgr
```

The `.sources` file contains the repository's OpenPGP public key in its `Signed-By` field. APT uses that key to verify this repository.

Launch **qvpnsmgr** from your application menu or run `qvpnsmgr` in a terminal.
