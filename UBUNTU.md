# Install qvpnsmgr on Ubuntu

qvpnsmgr packages are available from the [qvpnsmgr PPA](https://launchpad.net/~jg8nid/+archive/ubuntu/qvpnsmgr) for these Ubuntu releases.

- Ubuntu 24.04 LTS (Noble Numbat)
- Ubuntu 26.04 LTS (Resolute Raccoon)

## Install from the PPA

```bash
sudo add-apt-repository ppa:jg8nid/qvpnsmgr
sudo apt update
sudo apt install qvpnsmgr
```

Launch **qvpnsmgr** from your application menu or run `qvpnsmgr` in a terminal. To check which version APT will install, run `apt-cache policy qvpnsmgr`.
