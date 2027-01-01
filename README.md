# freebsd-install-on-zfs-lite

[Ansible Galaxy](https://galaxy.ansible.com/click0/freebsd_install_on_zfs_lite/)

Installs FreeBSD with a ZFS root on a server that is running [MfsBSD](https://mfsbsd.vx.sk) (rescue system in memory),
then reboots the server into the installed system.

Feel free to [share your feedback and report issues](https://github.com/click0/ansible-freebsd-install-on-zfs-lite/issues).  
[Contributions are welcome](https://github.com/firstcontributions/first-contributions).  

> **The role erases the disks listed in `fiozl_provider`.** Run it only against a host booted into MfsBSD.

## What it is for

MfsBSD runs from memory and leaves the disks free. This role turns such a host into an installed FreeBSD:
partitions, ZFS pool, base system, boot loader, network, ssh access. No questions are asked and no console is needed.

The role is a thin runner (hence `lite`) for one shell script,
[`gozfs.sh`](https://github.com/click0/FreeBSD-install-scripts/blob/master/gozfs.sh), bundled as **v2.35**.
The script does the installation; the role checks the variables, runs the script, watches it and reboots the host.

MfsBSD can be started from a CD, PXE, the provider's rescue mode, or from a running Linux with the role
[`mfsbsd_install_via_linux_lite`](https://galaxy.ansible.com/click0/mfsbsd_install_via_linux_lite/).

## What the role does

1. **Checks the variables** before the host is touched: pool mode against the number of disks, sector size, boot mode,
   the passphrase for encryption, the interface for a static address.
2. **Prepares MfsBSD**: installs `python3` and `bash-static` with `pkg` if they are missing (MfsBSD has no Python).
3. **Uploads** `gozfs.sh` and a small runner file with the command line. The runner is readable by root only,
   because the command line contains the root password; it is removed when the script ends.
4. **Runs the script in a tmux session** named `Install_FreeBSD`, so the installation survives a lost ssh connection
   and can be watched on the host with `tmux attach -t Install_FreeBSD`.
5. **Waits** until the script ends (`fiozl_install_timeout`, one hour by default).
6. **Checks the result.** If the script failed, the play stops and shows the last lines of its output;
   the tmux session stays open for inspection and the host is not rebooted.
7. **Reboots** the host.
8. **Waits for sshd** of the installed system from the control node.

## Requirements

**Control node**
- Ansible 2.11 or newer.
- Direct access to the ssh port of the host for the final check (or see `fiozl_reboot_wait*`).
- `sshpass`, if you log in to MfsBSD with a password.
- The `ansible.posix` collection, if the inventory sets `ansible_shell_type = csh` (see [Usage](#usage)).

**Host**
- MfsBSD, the `standard` edition (`mini` lacks the needed tools, `se` is oversized by the FreeBSD archives it carries).
- Login as root.
- Internet access: the FreeBSD package repository (for Python) and a FreeBSD mirror with the release archives.
  The archives can also be put on the host beforehand (`fiozl_distdir`).
- The disks from `fiozl_provider` exist and may be erased.
- The server boots from those disks after the installation. If MfsBSD came from a CD or PXE, change the boot order,
  otherwise the server starts MfsBSD again.

## What the script does on the host

### Disks

Every disk from `fiozl_provider` gets the same new GPT layout; everything that was on the disk is destroyed,
including the labels of old ZFS pools.

| Partition | Size | When | GPT label |
| --- | --- | --- | --- |
| `freebsd-boot` | 512 kB | boot mode `bios` or `hybrid` | `boot-<number>` |
| `efi` (FAT32) | 800 MB | boot mode `uefi` or `hybrid` | `efi-<label>` |
| `freebsd-swap` | `fiozl_swap_partition_size` | unless the size is `0` | `swap-<label>` |
| `freebsd-zfs` | `fiozl_zfs_partition_size`, by default the rest of the disk | always | `system-<label>` |

- `<label>` is the disk name, or your own if the disk is given as `disk=label`. Every disk needs its own label;
  a disk or a label given twice is refused before the disks are touched.
- The smallest disk sets the size of the ZFS partition on all disks.
- A small tail of each disk stays unused (`fiozl_offset_end_disk`), so that a replacement disk
  with a few sectors less still fits.
- Swap, `fiozl_swap_mode`:
  - `plain` (default) - each disk has its own swap partition, all of them are listed in `/etc/fstab`.
    If a disk with used swap dies, the server can stop working even though the pool survives.
  - `mirror` - one swap of the size `fiozl_swap_partition_size`, mirrored over all disks with `gmirror` (`/dev/mirror/swap`).
    Needs at least two disks. `geom_mirror_load="YES"` is added to `/boot/loader.conf`.
- Old `gmirror` mirrors on the disks of the installation are removed. A mirror that also uses a disk outside of it is refused.
- How to replace a failed disk, and how to move an installed server to a mirrored swap, is described in the
  [README of the scripts](https://github.com/click0/FreeBSD-install-scripts#readme).
- The boot loader is installed on every disk, so the system starts from any of them.

### Pool

| `fiozl_mode` | Disks | Result |
| --- | --- | --- |
| `stripe` | 1 or more | No redundancy. |
| `mirror` | 2 or more | One mirror of all disks. |
| `raidz` | 3 or more | One RAID-Z1 group. |
| `raid10` | 4 or more, even | Mirrored pairs, striped. |
| _empty_ | | 1 disk - `stripe`, 4 disks - `raid10`, otherwise `mirror`. |

The pool is created with `compression=lz4`, `atime=off`, NFSv4 ACLs and a 50 MB reservation
(a full pool can still be cleaned up).

If a pool with the same name already exists on a disk that is **not** part of the installation, the script stops
before the disks are touched: two pools with one name make the import ambiguous and the system could mount the wrong root.
Clear that disk (`zpool labelclear`), add it to `fiozl_provider`, or choose another `fiozl_poolname`.

### Datasets

The layout is ready for boot environments (`bectl`):

- `<pool>/ROOT/default` is the root filesystem and the `bootfs` of the pool.
- `/tmp`, `/usr/home`, `/usr/ports` (with `distfiles` and `packages`), `/usr/src`,
  `/var/audit`, `/var/crash`, `/var/log`, `/var/mail`, `/var/tmp` are separate datasets outside the boot environment,
  so they are shared by all boot environments.
- `/home` is a symlink to `usr/home`.

To use another set of datasets, give your own skeleton script: `fiozl_file_zfs_skeleton` (a file on the host)
or `fiozl_url_file_zfs_skeleton` (downloaded and executed). `templates/zfs_skeleton.example` is a starting point.
The root dataset is created before the skeleton runs.

### System

- The sets `base`, `lib32` and `kernel` from `fiozl_ftphost` are unpacked into the pool
  (with `fiozl_install_debug` also the `-dbg` sets). Their SHA-256 is compared with `MANIFEST` from the same place first:
  for `fiozl_distdir` before the disks are touched, for `fiozl_ftphost` after the download to the new pool.
  Without `MANIFEST`, or for a set that is not listed in it, the script prints a warning and goes on.
- `/etc/rc.conf`: hostname, ZFS, network, `sshd`.
- `/boot/loader.conf`: ZFS root, console on both the screen and the serial port (115200).
  On a machine with 3 GB of memory or less the ZFS ARC is limited to 200 MB.
- Time zone, root password, `authorized_keys` of root from the given URLs.
- The marker `/root/gozfs.sh.completed`.

Not done: packages, users, firewall, updates. That is the job of your next playbook.

## The installed system

| | |
| --- | --- |
| Login | `root` with `fiozl_password` (default `mfsroot123`), and the ssh keys from `fiozl_url_ssh_key_*`. |
| sshd | Port 22. Root login and password authentication are **allowed**: change the password or tighten `sshd_flags` in `/etc/rc.conf`. |
| Host key | New. Remove the old one from `known_hosts`. |
| Python | None. The next playbook must start with the `raw` module. |
| IPv4 | See [Network](#network). |
| IPv6 | Router advertisements (SLAAC) on the interface. A static IPv6 address is not configured. |

## Network

| Settings | Result in the installed system |
| --- | --- |
| Defaults (`fiozl_gateway: auto`, `fiozl_ip` empty) | The address, mask and default gateway that MfsBSD has right now are written as a **static** configuration of the interface with the default route, even if MfsBSD got them from DHCP. |
| `fiozl_gateway: 'DHCP'` | DHCP on all network cards. |
| `fiozl_gateway: <ip>`, `fiozl_ip: <addr/prefix>`, `fiozl_iface: <name>` | Exactly this static configuration. `fiozl_iface` is required here. |

DNS servers: `fiozl_nameserver` if set; otherwise, with a static configuration, the resolvers of MfsBSD are copied;
with DHCP they come from the lease.

## Boot mode

`fiozl_boot_mode` is `auto` by default: the system is installed for the mode MfsBSD itself was booted in.

- `bios` - protective MBR and `gptzfsboot` in the `freebsd-boot` partition. Both are taken from the release that is installed,
  not from MfsBSD.
- `uefi` - `loader.efi` on the EFI System Partition, both as `EFI/BOOT/BOOTX64.efi` (the path every firmware tries)
  and as `EFI/FreeBSD/loader.efi`. No boot entry is written to the firmware.
- `hybrid` - both, for a disk that must start either way.

UEFI Secure Boot must be turned off: the FreeBSD boot loader is not signed.

A disk with 4096-byte sectors (the second number of `diskinfo <disk>`) will most likely boot only through UEFI.
With `bios` and `hybrid` the script warns about such a disk, before the wipe and again at the end, and continues.

MfsBSD started by GRUB on a UEFI machine (`mfsbsd_install_via_linux_lite` with a small ESP) believes it was booted by BIOS.
`install_mfsbsd_iso.sh` 1.31+ leaves a hint for that case and `auto` follows it. In any other doubtful case set the mode explicitly.

## Sector size

| `fiozl_ashift_disk` | Pool | For |
| --- | --- | --- |
| `4k` (default) | `ashift=12` | Almost every modern disk, also those that report 512-byte sectors. |
| `8k` | `ashift=13` | SSDs with 8 kB pages. |
| `512b` | chosen by ZFS | Disks with native 512-byte sectors, when the smaller block is wanted. |

The sector size of a pool cannot be changed later.
The matching `vfs.zfs.min_auto_ashift` is written to `/etc/sysctl.conf` of the installed system,
so a disk added to the pool later gets the same sector size.

Disks with different sector sizes (512 and 4096 bytes) can be put in one mirror: the partitions get the same size in bytes.

## Encryption

`fiozl_encryption_mode: native` adds one encrypted dataset, `<pool>/encrypted` (OpenZFS native encryption, `aes-256-gcm`),
mounted at `/encrypted`. The root filesystem is **not** encrypted, so the server boots without anybody at the console.

- The passphrase (8 to 512 bytes) comes from `fiozl_encrypt_passphrase` (keep it in `ansible-vault`;
  the role uploads it to a root-only file on MfsBSD) or from a file that is already on the host (`fiozl_encrypt_passphrase_file`).
  Its length is checked before the disks are touched.
- The dataset is created with `keylocation=prompt`: the passphrase is not stored on the disks.
- After every boot the dataset is locked. The boot does not wait for the passphrase; log in and unlock it:

```
zfs load-key <pool>/encrypted && zfs mount <pool>/encrypted
```

- While the dataset is locked, the empty directory `/encrypted` on the root filesystem is immutable (`schg`),
  so nothing can be written there in plain text by mistake.

`rc.d/zfskeys` is deliberately not enabled: `/etc/rc.conf` gets `zfskeys_enable="NO"` and `zfskeys_prompt_enable="NO"`.
Since FreeBSD 15.0 that script can ask for the passphrase on the console before the network and `sshd` are started,
and a server without console access would never come up. What can be changed on the installed server:

- **Prompt on the console during the boot** (FreeBSD 15.x), if you do have a console. The boot, and ssh with it, waits for the answer:

  ```
  sysrc zfskeys_enable=YES zfskeys_prompt_enable=YES
  ```

- **Passphrase in a file on a separate medium**, for example a USB stick, and `zfskeys_enable=YES`.
- **Passphrase from a server in the network**, with the rc script `zfsnetkey`. It works in the background: the boot and ssh do not wait.

The last two are described in the
[README of the scripts](https://github.com/click0/FreeBSD-install-scripts#readme); the role does not set them up.

## If something goes wrong

| Symptom | Meaning | What to do |
| --- | --- | --- |
| The play stops at the variable check | The combination of variables cannot work. The host was not touched. | Read the message, fix the variables. |
| The play stops after the script, with its output | The script failed. The host is still in MfsBSD. | `tmux attach -t Install_FreeBSD` on the host for the full output. Fix the cause and run the role again: it starts from clean disks. |
| `Distribution set not available` or `Distribution set not found` | The release archives cannot be fetched from `fiozl_ftphost` (or are missing in `fiozl_distdir`). The script checks this before it touches the disks, so they were not changed. | Check the URL and the network of MfsBSD, or the directory. |
| `... is damaged: its SHA-256 differs from MANIFEST` | The archive is damaged, or `MANIFEST` belongs to another build. From `fiozl_distdir` the disks were not changed. From `fiozl_ftphost` the archive was downloaded twice, the disks are already wiped and the system is not complete. | Put a good copy into the directory, or choose another mirror. After a failed download reboot into MfsBSD again, or destroy the new pool (`cd /; zpool destroy <pool>`), then run the role again. |
| `A pool named ... exists on a disk that is not part of this install` | See [Pool](#pool). The disks were not changed. | Clear the disk, add it, or rename the pool. |
| `The partitions do not fit on disk ...` | `fiozl_swap_partition_size`, `fiozl_zfs_partition_size` and the boot partitions together do not fit on that disk, or less than 64 MB is left for ZFS. The disks were not changed. | Lower the sizes. |
| `The mirror ... is also on a disk that is not part of this install`, `A mirror named 'swap' exists on a disk ...` | An old `gmirror` uses a disk outside of `fiozl_provider`. The disks were not changed. | Remove the mirror (`gmirror destroy <name>`) or add the disk. |
| `... is only an alias of ...` | `nvd0` is a link to `nda0` since FreeBSD 14 and `gpart` does not accept it. The disks were not changed. | Put the name from the message into `fiozl_provider`. |
| `WARN: time zone ... not found` at the end of the script | The release has no such zone; the system was installed with UTC. | Run `tzsetup` on the installed system, or fix `fiozl_timezone` and install again. |
| The script does not end within `fiozl_install_timeout` | Slow mirror or slow disks. | Raise the timeout; the session keeps running, look into tmux. |
| The wait for sshd fails | The system did not boot, or came up with another address. | Look at the console. Check the boot order, `fiozl_boot_mode` and the network variables. |
| The wait succeeds but the host is MfsBSD again | The server did not boot from the disks. The check sees only an ssh banner and cannot tell the two systems apart. | Change the boot order. |

## Variables

The defaults are in `defaults/main.yml`. Only `fiozl_provider` usually has to be set.

**Disks and pool**

| Variable | Default | Description |
| --- | --- | --- |
| `fiozl_provider` | `[ada0]` | Disks to install onto: `disk` or `disk=label`. |
| `fiozl_poolname` | `zroot` | Name of the pool. |
| `fiozl_mode` | by number of disks | `stripe`, `mirror`, `raidz`, `raid10`. |
| `fiozl_swap_partition_size` | `512M` | Swap partition on each disk; `0` - none. |
| `fiozl_swap_mode` | `plain` | `plain` or `mirror`, see [Disks](#disks). |
| `fiozl_zfs_partition_size` | rest of the disk | Size of the ZFS partition, e.g. `10G`. |
| `fiozl_offset_end_disk` | `2048` | Sectors left unused at the end of each disk. |
| `fiozl_ashift_disk` | `4k` | `4k`, `8k`, `512b`. |
| `fiozl_boot_mode` | `auto` | `auto`, `bios`, `uefi`, `hybrid`. |
| `fiozl_file_zfs_skeleton` | _empty_ | Path on the host to your dataset skeleton script. |
| `fiozl_url_file_zfs_skeleton` | _empty_ | URL of such a script. |

**System**

| Variable | Default | Description |
| --- | --- | --- |
| `fiozl_ftphost` | FreeBSD 15.2-RELEASE, amd64 | URL of the directory with `base.txz`, `kernel.txz`, ... A GitHub release works too: `https://github.com/<owner>/<repo>/releases/download/<tag>`. Old releases disappear from the mirrors: set the release you need. |
| `fiozl_distdir` | _empty_ | Directory on the host with the archives already in it. Nothing is downloaded then; a missing archive is an error. |
| `fiozl_install_debug` | `false` | Also unpack `base-dbg`, `lib32-dbg`, `kernel-dbg`. |
| `fiozl_hostname` | `core.domain.com` | Hostname. |
| `fiozl_timezone` | `Europe/Kyiv` | Time zone. |
| `fiozl_password` | `mfsroot123` | root password. Any characters. It is kept out of the Ansible log, but is visible in the process list of MfsBSD while the script runs. |
| `fiozl_url_ssh_key_file` | `[]` | URLs of an `authorized_keys` file. A list of mirrors: the first one that answers is used. |
| `fiozl_url_ssh_key_dir` | `[]` | URLs of a directory with `key1.pub` .. `key9.pub`. A list of mirrors as well. |

**Network**

| Variable | Default | Description |
| --- | --- | --- |
| `fiozl_gateway` | `auto` | `auto`, `DHCP` or the address of the gateway. |
| `fiozl_ip` | _empty_ | `addr/prefix` for a static address. |
| `fiozl_iface` | detected | Network interface. Required with a static `fiozl_ip`. |
| `fiozl_nameserver` | _empty_ | DNS servers, separated by commas or spaces. |

**Encryption**

| Variable | Default | Description |
| --- | --- | --- |
| `fiozl_encryption_mode` | `none` | `native` creates the encrypted dataset. |
| `fiozl_encrypt_passphrase` | _empty_ | The passphrase itself. |
| `fiozl_encrypt_passphrase_file` | _empty_ | Path on the host to a file with the passphrase; used when the previous variable is empty. |

**Run control**

| Variable | Default | Description |
| --- | --- | --- |
| `fiozl_install_timeout` | `3600` | Seconds to wait for the script. |
| `fiozl_reboot_wait` | `true` | Wait for sshd after the reboot. Turn off when the control node has no direct access to the host. |
| `fiozl_reboot_timeout` | `300` | Seconds to wait for sshd. |
| `fiozl_reboot_wait_host` | static `fiozl_ip`, else `ansible_host` | Address to wait for. |
| `fiozl_reboot_wait_port` | `22`; `ansible_port` when waiting on `ansible_host` | Port to wait for. |

## Usage

Install the role:

```
ansible-galaxy role install click0.freebsd_install_on_zfs_lite
```

Or straight from GitHub, without Ansible Galaxy - for example when Galaxy is not available.
Galaxy keeps only the list of roles, the code comes from GitHub either way. `requirements.yml`:

```yaml
- name: click0.freebsd_install_on_zfs_lite
  src: git+https://github.com/click0/ansible-freebsd-install-on-zfs-lite.git
  version: 1.3.0  # a tag from the Releases page; without this line - the main branch
```

```
ansible-galaxy role install -r requirements.yml
```

Keep the `name` line: without it the role is installed under the name of the repository and the playbooks do not find it.

A playbook: two disks in a mirror, the network as MfsBSD has it. Facts cannot be gathered on a host without Python:

```yaml
- hosts: MfsBSD_server
  gather_facts: false
  vars:
    fiozl_provider:
      - 'ada0'
      - 'ada1'
    fiozl_hostname: 'host1.example.org'
    fiozl_password: '{{ vault_root_password }}'
    fiozl_url_ssh_key_file:
      - 'https://example.org/keys/admin.pub'
  roles:
    - click0.freebsd_install_on_zfs_lite
```

An inventory:

```ini
[MfsBSD_server]
<MfsBSD_server-ip-or-fqdn>

[MfsBSD_server:vars]
ansible_user=root
ansible_password=mfsroot
executable = /usr/local/bin/bash
ansible_shell_type = csh
ansible_python_interpreter=/usr/local/bin/python3
ansible_ssh_common_args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'
# behind a bastion:
# ansible_ssh_common_args='-o ProxyCommand="ssh -W %h:%p -q my-bastion-host"'
```

- **Password.** MfsBSD is entered with a password (`mfsroot` unless it was changed), which needs `sshpass` on the control node.
- **Shell.** The login shell of root in MfsBSD is `csh`. `ansible_shell_type = csh` tells Ansible to build its commands for it;
  this is required at least when the control node is a FreeBSD host.
  The `csh` shell plugin is not part of `ansible-core`: it comes with the `ansible.posix` collection.
  The full `ansible` package includes that collection; with `ansible-core` alone install it,
  otherwise the play stops at once with `Could not find the shell plugin required (csh)`:

```
ansible-galaxy collection install ansible.posix
```

- **Python** is installed by the role under `/usr/local`.
- **Host key.** MfsBSD generates it at boot, hence the relaxed host key checking.

## Dependencies

None.

### License

BSD 3-Clause

### Author:

- Vladislav V. Prodan `<github.com/click0>`

### 🤝 Contributing

Contributions, issues and feature requests are welcome!<br>
Feel free to check [issues page](https://github.com/click0/ansible-freebsd-install-on-zfs-lite/issues).

### Show your support

Give a ⭐ if this project helped you!

<a href="https://www.buymeacoffee.com/click0" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-orange.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>
