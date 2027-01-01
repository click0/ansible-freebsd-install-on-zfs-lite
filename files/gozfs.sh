#!/bin/sh

# Current Version: 2.35

# original script by Philipp Wuensche at http://anonsvn.h3q.com/s/gpt-zfsroot.sh
# This script is considered beer ware (http://en.wikipedia.org/wiki/Beerware)
# modifyed with great help of gkontos from http://www.aisecure.net/2011/05/01/root-on-zfs-freebsd-current/
# by Olaf Klein - monkeytower internet agency http://www.monkeytower.net
#
# DISCLAIMER: Use at your own risk! Always make backups, don't blame me if this renders your system unusable or you lose any data!
#
# This only works/only tested with FreeBSD 9.0 rc2, you have been warned!
#
# Startup the FreeBSD livefs (i used memstick). Go into the Fixit console. and prepare:
# tcsh
# set autolist
# umount /tmp
# mdmfs -s 512M md1 /tmp
# ifconfig
# dhclient nfe0 (or whatever your NIC is)
# mkdir -p /tmp/bsdinstall_etc
# echo nameserver 10.0.0.1 >/etc/resolv.conf
# cd /tmp
# fetch http://www.monkeytower.net/go9.sh
# chmod +x go9.sh
#
# Execute the script with the following parameter:
#
# -p sets the geom provider to use, you can use multiple. Add a name for the GPT labels: -p ad4=black -p ad6=white
# -s sets the swap_partition_size to create, you can use k, m, g or t (1024 based), only whole numbers
# -w sets the swap mode: plain (default, a separate swap on every disk) or mirror (one swap mirrored over all disks)
# -S sets the zfs_partition_size to create, you can use k, m, g or t (1024 based), default is all available size
# -n sets the name of the zpool to create
# -m sets the zpool raid-mode, stripe (only single disk), mirror (at least two disks) and raidz (at least three disks) or raid10 with at least 4 disks
# -d sets local directory to get distribution packages from
#
# You can use more than one device, creating a mirror. To specify more than one device, use multiple -p options.
# eg. go.sh -p ad0 -p ad1 -s 512m -n tank
#
#
# in case something goes wrong and you want to start over:
# zpool destroy tank
# might be a good idea (_before_ you give it another try).
#
# enjoy. Feedback welcome to ok@monkeytower.net
#
# regards.
# olaf.

[ "${DEBUG:-}" = "1" ] && set -x

ftphost="http://ftp.de.freebsd.org/FreeBSD/releases/amd64/amd64/15.2-RELEASE"
ftp_mirror_list="ftp6.ua ftp1.fr ftp2.de"
filelist="base lib32 kernel"
filelist_debug="base-dbg lib32-dbg kernel-dbg"
filelist_optional="MANIFEST"			# only fetch; MANIFEST also has the SHA-256 of the sets
#iface_manual=YES
#manual_gw='defaultrouter="1.1.1.1"'			# gateway IP
#manual_iface='ifconfig_vtnet0="inet 1.1.1.2/24"'	# interface IP
#nameserver="8.8.8.8"							# single nameserver
#manual_gw_v6='ipv6_defaultrouter="2001:41d0:0005:1000::1"'			# gateway IP
#manual_iface_v6='ifconfig_vtnet0_ipv6=""2001:41d0:0005:1000:0000:0000:0000:abcd/64"'	# interface IP

usage="Usage: $0 -p <geom_provider> -s <swap_partition_size> -S <zfs_partition_size> -n <zpoolname> -f <ftphost>
[ -m <zpool-raidmode> -d <distribution_dir> -D <destination_dir> -o <offset_end_disk> -a <ashift_disk>
-B <boot_mode> -E <encryption_mode> -e <passphrase_file> -P <new_password> -t <timezone> -k <url_ssh_key_file> -K <url_ssh_key_dir>
-w <swap_mode> -z <file_zfs_skeleton> -Z <url_file_zfs_skeleton> -x ]
[ -g <gateway> [-i <iface>] -I <IP_address/mask> -N <dns1,dns2,...> ]

ftphost: URL of the directory with base.txz, kernel.txz, ...
  (default: ${ftphost})
boot_mode: auto (default), bios, uefi, hybrid
ashift_disk: 512b, 4k (default), 8k
  512b -- native 512-byte sectors: no gnop wrapper, no gpart alignment
          override (replaces the former gozfs_512b.sh)
  4k   -- pool ashift=12 (gnop wrapper + vfs.zfs.min_auto_ashift=12)
  8k   -- pool ashift=13 (vfs.zfs.min_auto_ashift=13, no gnop: OpenZFS 2.x
          cannot label a provider with 8K sectors)
encryption_mode: none (default), native
  When 'native': creates an extra encrypted dataset <poolname>/encrypted
  with aes-256-gcm; the rest of the system is NOT encrypted.
  Passphrase (8-512 bytes) source, in priority order:
    -e <file>  --  first line of the file (recommended; avoids shell quoting)
    \$ZFS_ENCRYPT_PASSPHRASE env var
    interactive prompt (only when a tty is attached)
  The boot never waits for the passphrase. Unlock the dataset after each boot:
    zfs load-key <poolname>/encrypted && zfs mount <poolname>/encrypted
swap_mode: plain (default), mirror
  plain  -- every disk has its own swap. If a disk with used swap dies, the
            system can stop working, even when the pool survives.
  mirror -- one swap of the size -s, mirrored over all disks (gmirror)
-x: also install debug distribution sets (base-dbg, lib32-dbg, kernel-dbg)
-N: comma- or space-separated DNS servers for the target system"

exerr() {
	printf '%b\n' "$*" >&2
	exit 1
}

while getopts p:P:s:S:n:N:h:f:m:M:o:d:D:t:g:i:I:a:B:E:e:w:z:Z:k:K:x arg; do
	case ${arg} in
	p) provider="$provider ${OPTARG}" ;;
	P) password=${OPTARG} ;;
	s) swap_partition_size=${OPTARG} ;;
	S) zfs_partition_size=${OPTARG} ;;
	n) poolname=${OPTARG} ;;
	N) nameserver=${OPTARG} ;;
	h) hostname=${OPTARG} ;;
	f) ftphost=${OPTARG:-$ftphost} ;;
	m) mode=${OPTARG} ;;
	M) ;;	# deprecated, ignored
	o) offset=${OPTARG} ;;
	d) distdir=${OPTARG} ;;	# source of local system archives
	D) destdir=${OPTARG} ;;	# mount point of the new pool
	t) timezone=${OPTARG} ;;
	g) gateway=${OPTARG} ;;
	i) iface=${OPTARG}; iface_cli=${OPTARG} ;;
	I) ip_address=${OPTARG} ;;
	a) ashift=${OPTARG} ;;
	B) boot_mode=${OPTARG} ;;
	E) encryption_mode=${OPTARG} ;;
	e) encrypt_passphrase_file=${OPTARG} ;;
	w) swap_mode=${OPTARG} ;;
	z) file_zfs_skeleton=${OPTARG} ;;
	Z) url_file_zfs_skeleton=${OPTARG} ;;
	k) ssh_key_file="${ssh_key_file} ${OPTARG}" ;;
	K) ssh_key_dir="${ssh_key_dir} ${OPTARG}" ;;
	x) install_debug=1 ;;
	?) exerr "${usage}" ;;
	esac
done
shift "$((OPTIND-1))"

if [ -z "$poolname" ] || [ -z "$provider" ]; then
	exerr "${usage}"
fi

# Require explicit -i when a static IP is given, so we don't guess the interface.
if [ -n "$ip_address" ] && [ "$ip_address" != "auto" ] && [ "$ip_address" != "DHCP" ] && [ -z "$iface_cli" ]; then
	exerr "Static -I requires an explicit -i <interface>. Given: -I $ip_address"
fi

# count the number of providers
devcount=$(echo "${provider}" | xargs -n1 | sort -u | xargs | wc -w | tr -d ' ')
if [ -z "$devcount" ] || [ "$devcount" = ' ' ] || [ "$devcount" = "0" ]; then
	exerr "${usage}"
fi

#[ -z "$distdir" ] && distdir="/mfs"
[ -z "$timezone" ] && timezone="Europe/Kyiv"
[ -z "$password" ] && password="mfsroot123"
[ -z "$hostname" ] && hostname="core.domain.com"
[ -z "$ashift" ] && ashift="4k"		# 512b, 4k or 8k
# Map the requested ashift to per-mode behaviour. 512b reproduces the old
# gozfs_512b.sh path (no gnop wrapper, no gpart alignment, ashift left to ZFS).
# 8k uses only the sysctl: "zpool create" of OpenZFS 2.x writes 4K blocks and
# fails with EINVAL on a gnop provider with 8K sectors.
case "$ashift" in
	512b)
		gpart_align_arg=""
		gnop_size=""
		min_auto_ashift_val=9
		nop_suffix=""
		;;
	4k)
		gpart_align_arg="-a 4k"
		gnop_size=4096
		min_auto_ashift_val=12
		nop_suffix=".nop"
		;;
	8k)
		gpart_align_arg="-a 8k"
		gnop_size=""
		min_auto_ashift_val=13
		nop_suffix=""
		;;
	*) exerr "Invalid ashift: $ashift. Use 512b, 4k, or 8k." ;;
esac
[ -z "$offset" ] && offset="2048"	# remainder at the end of the disc, 1 MB
									# 1 MB approximately for every full and partial 1 TB of disk capacity.
destdir=${destdir:-/mnt}
esp_size="800m"						# EFI System Partition size

# Swap mode (default: a separate swap on every disk)
[ -z "$swap_mode" ] && swap_mode="plain"
case "$swap_mode" in
	plain | mirror) ;;
	*) exerr "Invalid swap mode: $swap_mode. Use plain or mirror." ;;
esac

# Encryption mode (default: off)
[ -z "$encryption_mode" ] && encryption_mode="none"
case "$encryption_mode" in
	none|native) ;;
	*) exerr "Invalid encryption mode: $encryption_mode. Use none or native." ;;
esac

# Do not install an unencrypted system when a passphrase was given.
if [ -n "$encrypt_passphrase_file" ] && [ "$encryption_mode" = "none" ]; then
	exerr "-e <file> needs -E native."
fi

# The passphrase is kept in a shell variable only and is never written to disk.
encrypt_passphrase=""
if [ "$encryption_mode" = "native" ]; then
	if [ -n "$encrypt_passphrase_file" ]; then
		# Most shell-portable path (csh-friendly, no quoting hazards).
		[ -r "$encrypt_passphrase_file" ] || exerr "Passphrase file not readable: $encrypt_passphrase_file"
		encrypt_passphrase=$(head -n 1 "$encrypt_passphrase_file")
	elif [ -n "$ZFS_ENCRYPT_PASSPHRASE" ]; then
		encrypt_passphrase=$ZFS_ENCRYPT_PASSPHRASE
	else
		# No file, no env var: only a real terminal can supply it interactively.
		# Refuse to block forever when run unattended (e.g. detached tmux/ansible).
		[ -t 0 ] || exerr "encryption_mode=native but no passphrase: pass -e <file> or set \$ZFS_ENCRYPT_PASSPHRASE (no interactive tty)."
		printf 'Enter ZFS encryption passphrase (8-512 bytes): ' >&2
		trap 'stty echo; exit 130' INT
		stty -echo 2>/dev/null
		IFS= read -r encrypt_passphrase
		stty echo 2>/dev/null
		trap - INT
		echo >&2
	fi
	unset ZFS_ENCRYPT_PASSPHRASE
	# The limits of ZFS itself. Check them now: "zfs create" would complain only
	# after the disks have been wiped.
	encrypt_passphrase_len=$(($(printf '%s' "$encrypt_passphrase" | wc -c)))
	if [ "$encrypt_passphrase_len" -lt 8 ] || [ "$encrypt_passphrase_len" -gt 512 ]; then
		exerr "ZFS encryption passphrase must be 8-512 bytes long, got ${encrypt_passphrase_len}."
	fi
fi

# optionally add debug distribution sets
if [ "${install_debug}" = "1" ]; then
	filelist="${filelist} ${filelist_debug}"
fi

# auto-detect or validate boot mode
detect_boot_mode() {
	# MfsBSD started by GRUB (install_mfsbsd_iso.sh) on a UEFI machine reports
	# machdep.bootmethod=BIOS, because GRUB does not pass the EFI system table
	# to the kernel. That script leaves a hint in the kernel environment.
	if kenv -q mfsbsd.bootmethod 2>/dev/null | grep -qi uefi; then
		echo "uefi"
	elif sysctl -n machdep.bootmethod 2>/dev/null | grep -qi uefi; then
		echo "uefi"
	elif [ -d /sys/firmware/efi ]; then
		echo "uefi"
	else
		echo "bios"
	fi
}

if [ -z "$boot_mode" ] || [ "$boot_mode" = "auto" ]; then
	boot_mode=$(detect_boot_mode)
	echo "Auto-detected boot mode: $boot_mode"
fi

case "$boot_mode" in
	bios|uefi|hybrid) ;;
	*) exerr "Invalid boot mode: $boot_mode. Use bios, uefi, or hybrid." ;;
esac
echo "Boot mode: $boot_mode"

# autodetect physical network interfaces
iface=${iface:-"$(ifconfig -l -u | sed -e 's/lo[0-9]*//g' -e 's/enc[0-9]*//g' -e 's/gif[0-9]*//g' \
-e 's/fwe[0-9]*//g' -e 's/fwip[0-9]*//g' -e 's/ipfw[0-9]*//g' -e 's/pflog[0-9]*//g' -e 's/plip[0-9]*//g' \
-e 's/stf[0-9]*//g' -e 's/lagg[0-9]*//g' -e 's/  / /g')"}
iface=${iface:-"em0 em1 re0 igb0 vtnet0"}

# DHCP takes priority: an explicit DHCP request wins over auto-detection.
if [ "$gateway" = "DHCP" ] || [ "${ip_address}" = "DHCP" ]; then
	gateway=''
	ip_address=''
elif [ "$gateway" = "auto" ] || [ "${ip_address}" = "auto" ]; then
	gateway=$(netstat -rn4 | awk '/default/{print $2;}')
	# Prefer the interface that owns the default route, unless -i was given.
	auto_iface=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
	[ -z "$iface_cli" ] && [ -n "$auto_iface" ] && iface="$auto_iface"
	auto_ip=$(ifconfig ${iface%% *} 2>/dev/null | awk '/inet /&&$2!~/^127\./{print $2; exit}')
	auto_mask_hex=$(ifconfig ${iface%% *} 2>/dev/null | awk '/inet /&&$2!~/^127\./{print $4; exit}')
	[ -z "$auto_ip" ] && auto_ip=$(ifconfig | awk '/inet /&&$2!~/^127\./{print $2; exit}')
	[ -z "$auto_mask_hex" ] && auto_mask_hex=$(ifconfig | awk '/inet /&&$2!~/^127\./{print $4; exit}')
	if [ -n "${auto_mask_hex}" ]; then
		mask_int=$(printf '%d' "${auto_mask_hex}")
		bits=0
		while [ "${mask_int}" -ne 0 ]; do
			bits=$((bits + (mask_int & 1)))
			mask_int=$((mask_int >> 1))
		done
		ip_address="${auto_ip}/${bits}"
	else
		ip_address="${auto_ip}"
	fi
fi

if [ -n "$gateway" ] && [ -n "${ip_address}" ]; then
	iface_manual=yes
	manual_gw="defaultrouter=\"$gateway\""                             # gateway IP
	manual_iface="ifconfig_${iface%% *}=\"inet ${ip_address}\""        # interface IP with optional /CIDR
fi

sysctl kern.geom.label.gptid.enable=0
sysctl kern.geom.debugflags=16
# sysctl vfs.zfs.min_auto_ashift=13	# need module zfs

# set our default zpool mirror-mode
if [ -z "$mode" ]; then
	if [ "$devcount" -eq "1" ]; then
		mode='stripe'
	elif [ "$devcount" -eq "4" ]; then
		mode='raid10'
	else
		mode='mirror'
	fi
fi
echo $mode

sleep 1

# check the settings for the users that want to set the mode on their own
# (before any disk is touched: an unknown mode used to be noticed only after
# the disks had been wiped and repartitioned)
case "$mode" in
	stripe | mirror | raidz | raid10) ;;
	*) exerr "Invalid zpool mode: $mode. Use stripe, mirror, raidz or raid10." ;;
esac
if [ "$devcount" -eq "1" ] && [ "$mode" = "mirror" ]; then
	echo "A mirror needs at least two disks!"
	exit 1
fi
if [ "$devcount" -lt "3" ] && [ "$mode" = "raidz" ]; then
	echo "Sorry, you need at least three disks for a zfs raidz!"
	exit 1
fi
if [ "$devcount" -lt "4" ] && [ "$mode" = "raid10" ]; then
	echo "Sorry, you need at least four disks for a raid10 equivalent szenario!"
	exit 1
fi
if [ "$((devcount % 2))" -ne "0" ] && [ "$mode" = "raid10" ]; then
	echo "Sorry, you need an even number of disks for a raid10 equivalent szenario!"
	exit 1
fi

# Convert a size with an optional k, m, g or t suffix to bytes.
# $2 is the size of one unit when there is no suffix.
size_to_bytes() {
	case "$1" in
		*[kK]) _unit=1024 ;;
		*[mM]) _unit=1048576 ;;
		*[gG]) _unit=1073741824 ;;
		*[tT]) _unit=1099511627776 ;;
		*) _unit=$2 ;;
	esac
	_number=${1%[kKmMgGtT]}
	case "$_number" in
		'' | . | *[!0-9.]* | *.*.*) return 1 ;;
	esac
	echo "$_number * $_unit / 1" | bc
}

# Do the partitions fit on every disk? Called before the disks are touched.
check_size() {
	case "$swap_partition_size" in
		*.*) exerr "Invalid swap size: $swap_partition_size. Use a whole number, for example 1536m." ;;
	esac
	final_warnings=""
	if [ -n "$zfs_partition_size" ]; then
		_zfs_partition_size=$(size_to_bytes "$zfs_partition_size" 1) \
			|| exerr "Invalid ZFS partition size: $zfs_partition_size. Use for example 500m, 20g or 1t."
	fi
	for disk in $provider; do
		get_disk_labelname
		_sector=$(diskinfo "/dev/$disk" | awk '{print $2}')
		_media=$(diskinfo "/dev/$disk" | awk '{print $3}')
		[ -n "$_media" ] || exerr "ERROR: could not read the size of disk $disk"
		# /boot/pmbr counts in 512-byte sectors, UEFI does not use it
		if [ "$_sector" -gt 512 ]; then
			case "$boot_mode" in
				bios) _warn="WARN: disk $disk has ${_sector}-byte sectors and will most likely not boot through BIOS. If so, boot the server through UEFI and install with -B uefi." ;;
				hybrid) _warn="WARN: disk $disk has ${_sector}-byte sectors and will most likely boot only through UEFI." ;;
				*) _warn="" ;;
			esac
			if [ -n "$_warn" ]; then
				echo "$_warn"
				# repeated at the end of the installation
				final_warnings="${final_warnings}${_warn}\n"
			fi
		fi
		# gpart counts a size without a suffix in sectors
		_swap=$(size_to_bytes "$swap_partition_size" "$_sector") \
			|| exerr "Invalid swap size: $swap_partition_size. Use for example 512m or 4g."
		# 1 MB for the partition tables and the alignment
		_free=$((_media - 1048576 - _swap))
		if [ "$boot_mode" = "bios" ] || [ "$boot_mode" = "hybrid" ]; then
			_free=$((_free - 1024 * _sector))
		fi
		if [ "$boot_mode" = "uefi" ] || [ "$boot_mode" = "hybrid" ]; then
			_free=$((_free - $(size_to_bytes "$esp_size" "$_sector")))
		fi
		_zfs=$((${_zfs_partition_size:-$_free} - offset * _sector))
		# ZFS does not accept a device smaller than 64 MB
		if [ "$_zfs" -gt "$_free" ] || [ "$_zfs" -lt 67108864 ]; then
			exerr "ERROR: The partitions do not fit on disk $disk ($((_media / 1048576)) MB) or less than 64 MB is left for ZFS: swap ${swap_partition_size}, ZFS ${zfs_partition_size:-all the rest}, boot mode ${boot_mode}.\nThe disks were not changed."
		fi
	done
}

get_disk_labelname() {
	label=${disk##*=}
	disk=${disk%%=*}
}

# A pool with our name on a disk outside of this install makes "zpool import
# $poolname" ambiguous ("more than one matching pool"), and the new system could
# mount the wrong root. $1 is added to the message, the rest goes to zpool import.
check_other_pools() {
	_hint=$1
	shift
	if zpool import "$@" 2>/dev/null | awk -v p="$poolname" '$1 == "pool:" && $2 == p { found = 1 } END { exit !found }'; then
		zpool import "$@" 2>/dev/null
		exerr "A pool named '$poolname' exists on a disk that is not part of this install (see above).\nClear it (zpool labelclear -f <partition>), add the disk with -p, or choose another name with -n.$_hint"
	fi
}

# Print "-d <device>" for the disks outside of this install and their partitions.
other_disk_devices() {
	_all_disks=" $(sysctl -n kern.disks) "
	_our_disks=" "
	for disk in $provider; do
		get_disk_labelname
		_our_disks="$_our_disks$disk "
		# not a plain disk: can not tell which disks it uses
		case "$_all_disks" in
			*" $disk "*) ;;
			*) return ;;
		esac
	done
	for disk in $_all_disks; do
		case "$_our_disks" in
			*" $disk "*) continue ;;
		esac
		for _dev in "/dev/$disk" "/dev/$disk"[ps][0-9]*; do
			[ -e "$_dev" ] && printf ' -d %s' "$_dev"
		done
	done
}

# Print "<mirror> our" or "<mirror> other" for every component of every gmirror:
# is it on a disk of this install? Prints nothing if geom_mirror is not loaded.
list_mirrors() {
	gmirror status -s 2>/dev/null | while read -r _mirror _state _part _rest; do
		case "$_part" in
			gpt/* | label/*) _part=$(glabel status -s | awk -v p="$_part" '$1 == p { print $3 }') ;;
			diskid/*) _part=$(glabel status -s | awk -v p="$_part" 'index(p, $1) == 1 { print $3; exit }') ;;
		esac
		_where="other"
		for disk in $provider; do
			get_disk_labelname
			case "$_part" in
				"$disk" | "$disk"[ps][0-9]*) _where="our" ;;
			esac
		done
		echo "$_mirror $_where"
	done | sort -u
}

# Last checks before the disks are touched: a missing disk or distribution set
# must not be noticed only after the disks have been wiped.
_disks=" "
_labels=" "
for disk in $provider; do
	get_disk_labelname
	[ -e "/dev/$disk" ] || exerr "ERROR: disk $disk does not exist"
	case "$_disks" in
		*" $disk "*) exerr "ERROR: disk $disk is given more than once.\nThe disks were not changed." ;;
	esac
	case "$_labels" in
		*" $label "*) exerr "ERROR: label $label is given to more than one disk, every disk needs its own.\nThe disks were not changed." ;;
	esac
	_disks="$_disks$disk "
	_labels="$_labels$label "
	# gpart does not follow links such as nvd0 -> nda0 (NVMe, FreeBSD 14 and later)
	if [ -L "/dev/$disk" ]; then
		_real=$(readlink "/dev/$disk")
		_real=${_real##*/}
		[ "$label" = "$disk" ] || _real="$_real=$label"
		exerr "ERROR: $disk is only an alias of ${_real%%=*}, gpart does not accept it. Use: -p $_real\nThe disks were not changed."
	fi
done
swap_partition_size=${swap_partition_size:-"0"}
check_size
if [ "$swap_mode" = "mirror" ]; then
	[ "$devcount" -ge 2 ] || exerr "The swap mirror (-w mirror) needs at least two disks."
	[ "$swap_partition_size" != "0" ] || exerr "The swap mirror (-w mirror) needs the size of the swap, use -s."
	if ! kldstat -q -m g_mirror; then
		kldload geom_mirror || exerr "The kernel module geom_mirror is not available, -w mirror can not be used.\nThe disks were not changed."
		# it waits 4 seconds for the missing disks of an old mirror before it shows it
		sleep 6
	fi
	if list_mirrors | grep -qx "mirror/swap other"; then
		gmirror status swap
		exerr "A mirror named 'swap' exists on a disk that is not part of this install (see above).\nRemove it (gmirror destroy swap) or add the disk with -p.\nThe disks were not changed."
	fi
fi
for _mirror in $(list_mirrors | awk '{ print $1 }' | uniq -d); do
	gmirror status "${_mirror#mirror/}"
	exerr "The mirror /dev/$_mirror is also on a disk that is not part of this install (see above).\nRemove it (gmirror destroy ${_mirror#mirror/}) or add the disk with -p.\nThe disks were not changed."
done
if zpool list -H -o name 2>/dev/null | grep -qx "$poolname"; then
	exerr "A pool named '$poolname' is already imported. Export or destroy it, or choose another name with -n.\nThe disks were not changed."
fi
# An old pool on the disks of this install is fine, it is going to be wiped.
other_devices=$(other_disk_devices)
if [ -n "$other_devices" ]; then
	check_other_pools "\nThe disks were not changed." $other_devices
fi

# SHA-256 of a set in MANIFEST, empty if there is none
manifest_sum() {
	[ -s "$manifest" ] && command -v sha256 >/dev/null || return 0
	awk -v name="$1.txz" '$1 == name && length($2) == 64 { print tolower($2); exit }' "$manifest"
}

# Compare a file with the SHA-256 of its set in MANIFEST: check_sum <set> <file>
# A set without a SHA-256 is accepted, there was a warning about it before.
check_sum() {
	_sum=$(manifest_sum "$1")
	[ -n "$_sum" ] || return 0
	[ "$(sha256 -q "$2")" = "$_sum" ] || return 1
	echo "$1.txz: SHA-256 matches MANIFEST"
}

if [ -n "$distdir" ]; then
	[ -d "$distdir" ] || exerr "Distribution directory not found: $distdir"
	# absolute path: the sets are unpacked after "cd $destdir"
	distdir=$(cd "$distdir" && pwd) || exit 1
	for file in ${filelist}; do
		[ -r "$distdir/$file.txz" ] || exerr "Distribution set not found: $distdir/$file.txz"
	done
else
	ftphost=${ftphost%/}
	for file in ${filelist}; do
		fetch -T 30 -s "$ftphost/$file.txz" >/dev/null \
			|| exerr "Distribution set not available: $ftphost/$file.txz\nCheck the network and -f <ftphost>, or use -d <distribution_dir>. The disks were not changed."
	done
fi

# MANIFEST is optional: a source without it is used unchecked, with a warning.
if [ -n "$distdir" ]; then
	manifest="$distdir/MANIFEST"
else
	manifest=/tmp/gozfs.MANIFEST
	rm -f "$manifest"
	fetch --retry -T 30 -o "$manifest" "$ftphost/MANIFEST"
fi
if [ ! -s "$manifest" ]; then
	echo "WARN: no MANIFEST in ${distdir:-$ftphost}, the distribution sets will not be checked"
elif ! command -v sha256 >/dev/null; then
	echo "WARN: this system has no sha256, the distribution sets will not be checked"
else
	for file in ${filelist}; do
		[ -n "$(manifest_sum "$file")" ] \
			|| echo "WARN: MANIFEST has no SHA-256 of $file.txz, this set will not be checked"
	done
fi
if [ -n "$distdir" ]; then
	for file in ${filelist}; do
		check_sum "$file" "$distdir/$file.txz" \
			|| exerr "$distdir/$file.txz is damaged: its SHA-256 differs from MANIFEST.\nThe disks were not changed."
	done
fi

# stop swapping
for swapdev in $(swapinfo 2>/dev/null | awk 'NR>1 && $1 ~ /^\//{print $1}'); do
	swapoff "$swapdev"
done

# Remove old mirrors from our disks, or the partitions can not be deleted.
# "gmirror stop" is not enough: the mirror would start again at once.
for _mirror in $(list_mirrors | awk '$2 == "our" { print $1 }'); do
	gmirror destroy "${_mirror#mirror/}" || exerr "Could not remove the old mirror /dev/$_mirror, is it in use?\nThe partitions were not changed."
done

echo "Creating GPT label on disks:"
for disk in $provider; do
	get_disk_labelname
	echo " -> $disk"
	# against PR 196102
	# todo need to do tests
	gpart recover /dev/$disk 2>/dev/null
	if (gpart show /dev/$disk 2>/dev/null | grep -E -v '=>| - free -|^$'); then
		disk_index_list="$(gpart show /dev/$disk | grep -E -v '=>| - free -|^$' | awk '{print $3;}' | sort -r)"
		for disk_index in ${disk_index_list}; do
			# wipe the labels of an old mirror or pool: they outlive "gpart delete"
			for part in "/dev/${disk}p${disk_index}" "/dev/${disk}s${disk_index}"; do
				[ -e "$part" ] || continue
				gmirror clear "$part" >/dev/null 2>&1
				zpool labelclear -f "$part" >/dev/null 2>&1
			done
			gpart delete -i ${disk_index} /dev/$disk || exit 1
		done
	fi
	zpool labelclear -f $disk >/dev/null 2>&1
	gpart destroy -F $disk >/dev/null 2>&1
	gpart create -s gpt $disk >/dev/null
done

# Once more, now that the target disks are clean and every pool that is still
# visible lives elsewhere: the check above looks only at plain disks.
check_other_pools ""

# Create BIOS boot partition
if [ "$boot_mode" = "bios" ] || [ "$boot_mode" = "hybrid" ]; then
	echo "Creating GPT BIOS boot partition on disks:"
	counter=0
	for disk in $provider; do
		get_disk_labelname
		echo " ->  ${disk}"
		gpart add -s 1024 -t freebsd-boot ${gpart_align_arg} -l boot-${counter} $disk >/dev/null
		counter=$((counter + 1))
	done
fi

# Create EFI System Partition
if [ "$boot_mode" = "uefi" ] || [ "$boot_mode" = "hybrid" ]; then
	echo "Creating EFI System Partition (${esp_size}) on disks:"
	counter=0
	for disk in $provider; do
		get_disk_labelname
		echo " ->  ${disk}"
		gpart add -s ${esp_size} -t efi ${gpart_align_arg} -l efi-${label} $disk >/dev/null
		counter=$((counter + 1))
	done
fi

swap_parts=""
if [ "${swap_partition_size}" ] && [ "${swap_partition_size}" != "0" ]; then
	echo "Creating GPT swap partition with size ${swap_partition_size} on disks: "
	for disk in $provider; do
		get_disk_labelname
		echo " ->  ${disk} (Label: ${label})"
		gpart add -s "${swap_partition_size}" -t freebsd-swap ${gpart_align_arg} -l swap-"${label}" ${disk} >/dev/null
		if [ "$swap_mode" = "mirror" ]; then
			swap_parts="$swap_parts /dev/gpt/swap-${label}"
		else
			swapon /dev/gpt/swap-${label}
		fi
	done
	if [ "$swap_mode" = "mirror" ]; then
		echo "Creating the swap mirror /dev/mirror/swap"
		# "prefer" is needed for crash dumps, see gmirror(8). "-F": swap is empty
		# after a crash, there is nothing to synchronize
		gmirror label -F -b prefer swap ${swap_parts} || exerr "Could not create the swap mirror"
		for _i in 1 2 3 4 5; do
			[ -e /dev/mirror/swap ] && break
			sleep 1
		done
		swapon /dev/mirror/swap || exerr "Could not use the swap mirror"
	fi
fi

# The ZFS partition has the same size on all disks: what fits on the smallest one.
# In bytes, because the disks can have sectors of different size.
zfs_bytes=""
for disk in $provider; do
	get_disk_labelname
	sector_size=$(diskinfo "/dev/$disk" | awk '{print $2}')
	if [ -n "$zfs_partition_size" ]; then
		disk_bytes=$((_zfs_partition_size - offset * sector_size))
	else
		free_sectors=$(gpart show $disk | grep '\- free \-' | tail -n 1 | awk '{print $2}')
		disk_bytes=$(((free_sectors - offset) * sector_size))
	fi
	if [ -z "$zfs_bytes" ] || [ "$disk_bytes" -lt "$zfs_bytes" ]; then
		zfs_bytes=$disk_bytes
	fi
done

echo "Creating GPT ZFS partition with size $((zfs_bytes / 1048576)) MB on disks: "
counter=0
if [ "$mode" = "raid10" ]; then
	labellist=" mirror "
fi
for disk in $provider; do
	get_disk_labelname
	echo " ->  ${disk} (Label: ${label})"
	sector_size=$(diskinfo "/dev/$disk" | awk '{print $2}')
	gpart add -t freebsd-zfs -s $((zfs_bytes / sector_size)) ${gpart_align_arg} -l system-${label} ${disk} >/dev/null

	counter=$((counter + 1))
	labellist="${labellist} gpt/system-${label}${nop_suffix}"
	if [ "$((counter % 2))" -eq "0" ] && [ "$devcount" -ne "$counter" ] && [ "$mode" = "raid10" ]; then
		labellist="${labellist} mirror "
	fi
done

# show list GPT label
ls -l /dev/gpt/

# Make first partition active so the BIOS boots from it
# see https://forums.freebsd.org/threads/freebsd-gpt-uefi.42781/#post-238472

if ! /sbin/kldstat -m zfs >/dev/null 2>&1; then
	/sbin/kldload zfs >/dev/null 2>&1
fi
# The module is usually loaded already (mfsbsd, or the "zpool labelclear"
# above), so the sysctl must not depend on the kldload.
sysctl vfs.zfs.min_auto_ashift=${min_auto_ashift_val} # need module zfs
if [ -n "${gnop_size}" ] && ! /sbin/kldstat -m g_nop >/dev/null 2>&1; then
	/sbin/kldload geom_nop.ko >/dev/null 2>&1
fi

# we need to create /boot/zfs so zpool.cache can be written.
[ ! -d /boot/zfs ] && mkdir /boot/zfs

# create gnop wrapper to force ashift on disks that report 512-byte sectors
if [ -n "${gnop_size}" ]; then
	for disk in $provider; do
		get_disk_labelname
		# leftover of an interrupted run
		[ -e "/dev/gpt/system-${label}.nop" ] && gnop destroy -f "/dev/gpt/system-${label}.nop"
		gnop create -S ${gnop_size} /dev/gpt/system-${label} >/dev/null
	done
	# Show gnop output
	gnop list
fi

zpool_option="-o altroot=$destdir -o cachefile=/tmp/zpool.cache"
# Create the pool and the rootfs

if [ "$mode" = "raidz" ]; then
	zpool create -f ${zpool_option} $poolname raidz ${labellist} || exit
fi
if [ "$mode" = "mirror" ]; then
	zpool create -f ${zpool_option} $poolname mirror ${labellist} || exit
fi
if [ "$mode" = "stripe" ]; then
	zpool create -f ${zpool_option} $poolname ${labellist} || exit
fi
if [ "$mode" = "raid10" ]; then
	zpool create -f ${zpool_option} $poolname ${labellist} || exit
fi

if [ "$(zpool list -H -o name $poolname)" != "$poolname" ]; then
	echo "ERROR: Could not create zpool $poolname"
	exit 1
fi

zpool export $poolname

# destroy gnop (only created for 4k/8k)
if [ -n "${gnop_size}" ]; then
	for disk in $provider; do
		get_disk_labelname
		gnop destroy /dev/gpt/system-${label}.nop >/dev/null
	done
fi
ls -l /dev/gpt/
sleep 3
zpool import ${zpool_option} $poolname || exerr "Could not import pool $poolname"
zpool status
gpart show

# pool-wide properties
zfs set compression=lz4 $poolname
zfs set atime=off $poolname
zfs set acltype=nfsv4 $poolname
zfs set xattr=sa $poolname
zfs set reservation=50M $poolname
zfs set mountpoint=none $poolname
zfs set canmount=off $poolname
zfs set freebsd:boot-environment=1 $poolname

# Boot Environment container and default BE
zfs create -o canmount=off -o mountpoint=none $poolname/ROOT
zfs create -o mountpoint=/ $poolname/ROOT/default || exerr "Could not create $poolname/ROOT/default"
zpool set bootfs=$poolname/ROOT/default $poolname

if [ -n "${url_file_zfs_skeleton}" ]; then
	fetch -o /tmp/zfs_skeleton.sh "${url_file_zfs_skeleton}" && poolname="$poolname" sh /tmp/zfs_skeleton.sh
else
	if [ -n "${file_zfs_skeleton}" ]; then
		if [ -f "${file_zfs_skeleton}" ]; then
			# shellcheck source=zfs_skeleton.example
			. "${file_zfs_skeleton}"
		fi
	fi
fi

if [ -z "${url_file_zfs_skeleton}" ] && [ -z "${file_zfs_skeleton}" ]; then

# /usr and /var are shared-container datasets (canmount=off)
zfs create -o canmount=off      -o mountpoint=/usr              $poolname/usr
zfs create -o canmount=off      -o mountpoint=/var              $poolname/var
zfs create                      -o mountpoint=/tmp              -o exec=on      -o setuid=off   $poolname/tmp
zfs create                      -o exec=on      -o setuid=off   $poolname/usr/ports
zfs create -o compression=off   -o exec=off     -o setuid=off   $poolname/usr/ports/distfiles
zfs create -o compression=off   -o exec=off     -o setuid=off   $poolname/usr/ports/packages
zfs create                      -o exec=on      -o setuid=off   $poolname/usr/src
zfs create                      -o exec=on      -o setuid=off   $poolname/usr/home
zfs create                      -o exec=off     -o setuid=off   $poolname/var/audit
zfs create                      -o exec=off     -o setuid=off   $poolname/var/crash
zfs create                      -o exec=off     -o setuid=off   $poolname/var/log
zfs create -o compression=gzip  -o exec=off     -o setuid=off   $poolname/var/mail
zfs create                      -o exec=on      -o setuid=off   $poolname/var/tmp

fi

# Optional: create encrypted dataset (ZFS native encryption, OpenZFS 2.0+)
if [ "$encryption_mode" = "native" ]; then
	echo "Creating encrypted dataset $poolname/encrypted (aes-256-gcm)"
	# stdin is not a tty here, so zfs reads the passphrase from the pipe
	printf '%s\n' "$encrypt_passphrase" | zfs create \
		-o encryption=aes-256-gcm \
		-o keyformat=passphrase \
		-o keylocation=prompt \
		-o mountpoint=/encrypted \
		"$poolname/encrypted" \
		|| exerr "Failed to create encrypted dataset (does the pool support feature@encryption?)"
	unset encrypt_passphrase
fi

zpool export $poolname
zpool import -f -d /dev/gpt/ -o altroot=$destdir -o cachefile=/tmp/zpool.cache $poolname \
	|| exerr "Could not import pool $poolname"
# never unpack the system into the live (memory) filesystem
[ "$(zfs get -H -o value mounted "$poolname/ROOT/default" 2>/dev/null)" = "yes" ] \
	|| exerr "$poolname/ROOT/default is not mounted on $destdir"

# The import above did not load the key, so /encrypted is now the bare mount
# point on the unencrypted root. Make it immutable: nothing can be written there
# in plain text while the dataset is locked.
if [ "$encryption_mode" = "native" ]; then
	chflags schg "$destdir/encrypted" || echo "WARN: could not protect $destdir/encrypted"
fi

zfs list

chmod 1777 $destdir/tmp
cd $destdir || exit
[ ! -d "$destdir/home" ] && ln -s usr/home home
chmod 1777 $destdir/var/tmp

mkdir -p $destdir/etc
### Add swap info
cat <<EOF >$destdir/etc/fstab
#/etc/fstab

# Device		Mountpoint	FStype		Options	Dump	Pass#
EOF
if [ "$swap_mode" = "mirror" ]; then
	echo "Adding the swap mirror in fstab: /dev/mirror/swap"
	printf '/dev/mirror/swap\tnone\t\tswap\tsw\t0\t0\n' >>"$destdir/etc/fstab"
elif [ "$swap_partition_size" ] && [ "$swap_partition_size" != "0" ]; then
	echo "Adding swap partitions in fstab:"
	for disk in $provider; do
		get_disk_labelname
		echo " ->  /dev/gpt/swap-${label}"
		printf '/dev/gpt/swap-%s\tnone\t\tswap\tsw\t0\t0\n' "${label}" >>"$destdir/etc/fstab"
		#		swapon /dev/gpt/swap-${label}
	done
else
	touch $destdir/etc/fstab
fi

cat $destdir/etc/fstab

### Downloading system archive files

cd "${destdir:-/}" || exit
for file in ${filelist}; do
	if [ "x$distdir" = "x" ]; then
		# Through a file on the new pool: only a checked set is unpacked, and
		# the memory of a live system is too small for it.
		set_file="$destdir/$file.txz"
		for attempt in 1 2; do
			rm -f "$set_file"
			fetch --retry -o "$set_file" "$ftphost/$file.txz" \
				|| exerr "Could not download $ftphost/$file.txz"
			check_sum "$file" "$set_file" && break
			[ "$attempt" = 1 ] \
				|| exerr "$ftphost/$file.txz is damaged: its SHA-256 differs from MANIFEST.\nThe new system is not complete."
			echo "WARN: SHA-256 of $file.txz differs from MANIFEST, downloading it again"
		done
		tar --unlink -xpJf "$set_file" || exit
		rm -f "$set_file"
	else
		tar --unlink -xpJf "$distdir/$file.txz" || exit
	fi
done
for file in ${filelist_optional}; do
	if [ "$file" = "MANIFEST" ]; then	# downloaded before the disks were changed
		[ -s "$manifest" ] || continue
		mkdir -p /usr/freebsd-dist/
		cp -p "$manifest" /usr/freebsd-dist/MANIFEST
		[ "x$distdir" = "x" ] && cp -p "$manifest" "$destdir/MANIFEST"
	elif [ "x$distdir" = "x" ]; then
		fetch --retry -o "$destdir" "$ftphost/$file"
	fi
done

cp /tmp/zpool.cache $destdir/boot/zfs/zpool.cache

cat <<EOF >$destdir/etc/rc.conf
zfs_enable="YES"
hostname="$hostname"
sshd_enable="YES"
sshd_flags="-oPort=22 -oCompression=yes -oPermitRootLogin=yes -oPasswordAuthentication=yes -oUseDNS=no"
dumpdev="AUTO"
EOF

if [ "$encryption_mode" = "native" ]; then
	cat <<EOF >>$destdir/etc/rc.conf

# $poolname/encrypted stays locked after a boot, the boot does not wait for the
# passphrase. Set both to YES to be asked for it on the console (FreeBSD 15.x):
# the boot, and ssh with it, then waits for the answer.
zfskeys_enable="NO"
zfskeys_prompt_enable="NO"

EOF
fi

# apply DNS settings to target
if [ -n "$nameserver" ]; then
	ns_list=$(echo "$nameserver" | tr ',' ' ')
	cat <<EOF >"$destdir/etc/resolvconf.conf"
name_servers="${ns_list}"
resolv_conf_local_only="NO"
EOF
	: >"$destdir/etc/resolv.conf"
	for ns in $ns_list; do
		echo "nameserver $ns" >>"$destdir/etc/resolv.conf"
	done
elif [ "${iface_manual}" = "yes" ] && [ -s /etc/resolv.conf ]; then
	# Static network without -N: no DHCP will ever write resolv.conf on the
	# target, so inherit the resolvers of the running installer.
	grep '^nameserver' /etc/resolv.conf >"$destdir/etc/resolv.conf"
fi

if [ "${iface_manual}" = "1" ] || [ "${iface_manual}" = "yes" ] || [ "${iface_manual}" = "YES" ]; then
	cat <<EOF >>$destdir/etc/rc.conf
${manual_gw}
${manual_iface}
ifconfig_enc0="NOAUTO"

EOF
	for interface in ${iface}; do
		echo ifconfig_${interface}_ipv6=\"inet6 accept_rtadv\" >>$destdir/etc/rc.conf
	done
	echo ipv6_activate_all_interfaces=\"YES\" >>$destdir/etc/rc.conf
	echo " " >>$destdir/etc/rc.conf
	if [ -n "${manual_gw_v6}" ] && [ -n "${manual_iface_v6}" ]; then
		cat <<EOF >>$destdir/etc/rc.conf
${manual_gw_v6}
${manual_iface_v6}

EOF
	fi
else
	echo 'ifconfig_DEFAULT="SYNCDHCP"' >>$destdir/etc/rc.conf
	echo 'ifconfig_enc0="NOAUTO"' >>$destdir/etc/rc.conf
	for interface in ${iface}; do
		echo ifconfig_$interface=\"DHCP\" >>$destdir/etc/rc.conf
		echo ifconfig_${interface}_ipv6=\"inet6 accept_rtadv\" >>$destdir/etc/rc.conf
	done
	echo ipv6_activate_all_interfaces=\"YES\" >>$destdir/etc/rc.conf
	echo " " >>$destdir/etc/rc.conf
fi

cat $destdir/etc/rc.conf

# put ssh_key
root_dir=$destdir/root/.ssh
mkdir -p "${root_dir}" >/dev/null 2>&1
chmod 700 ${root_dir}
# Each option takes a list of mirrors: the first URL that yields a key wins.
# The URL is fetched directly (no ping probe): ICMP is often filtered and a
# host:port authority is not something ping understands.
# ${ssh_key_dir}/key[1..9].pub
if [ -n "${ssh_key_dir}" ]; then
	for url in ${ssh_key_dir}; do
		got_key=no
		for i in $(jot 9); do
			fetch -T 10 -qo - "$url/key$i.pub" >>"${root_dir}/authorized_keys" 2>/dev/null && got_key=yes
		done
		[ "$got_key" = "yes" ] && break
		echo "WARN: no ssh keys fetched from $url"
	done
fi

if [ -n "${ssh_key_file}" ]; then
	for ssh_key in ${ssh_key_file}; do
		fetch -T 10 -qo - "${ssh_key}" >>"${root_dir}/authorized_keys" && break
		echo "WARN: cannot fetch ssh keys from ${ssh_key}"
	done
fi

if [ -s "${root_dir}/authorized_keys" ]; then
	chmod 600 "${root_dir}/authorized_keys"
elif [ -n "${ssh_key_dir}${ssh_key_file}" ]; then
	echo "WARN: no ssh keys were installed for root"
	rm -f "${root_dir}/authorized_keys"
fi

# The loader calls the screen "vidconsole" under BIOS and "efi" under UEFI.
# With the wrong name the boot menu is shown on the serial port only.
case "$boot_mode" in
	uefi) loader_console="comconsole,efi" ;;
	hybrid) loader_console="comconsole,efi,vidconsole" ;;
	*) loader_console="comconsole,vidconsole" ;;
esac

cat <<EOF >>$destdir/boot/loader.conf
zfs_load="YES"
vfs.root.mountfrom="zfs:$poolname/ROOT/default"
kern.geom.label.gptid.enable=0
kern.geom.label.disk_ident.enable=0
debug.acpi.disabled="thermal"

## enable vt text mode
#hw.vga.textmode=0

# for Linode Shell
boot_multicons="YES"
boot_serial="YES"
comconsole_speed="115200"
console="$loader_console"

## Minimize mode
#beastie_disable="YES"
#autoboot_delay="-1"

EOF

if [ "$swap_mode" = "mirror" ]; then
	cat <<EOF >>$destdir/boot/loader.conf
# for the swap mirror
geom_mirror_load="YES"

EOF
fi

# If the memory is 3GB or less, then we reduce the allocated memory for ZFS
if [ "$(sysctl -n hw.realmem)" -lt "$(((3 * 1024 * 1024 * 1024) + 2000))" ]; then
	cat <<EOF >>$destdir/boot/loader.conf
# with 1-3 GB Memory
vfs.zfs.arc_max="200M"
#
EOF
fi

# Keep the ashift chosen with -a for vdevs and pools created later: a disk can
# hide its 4K sectors, the default of ZFS is then 512 bytes.
cat <<EOF >>$destdir/etc/sysctl.conf

# smallest ashift for new vdevs and pools: 9 - 512 bytes, 12 - 4K, 13 - 8K
vfs.zfs.min_auto_ashift=${min_auto_ashift_val}
EOF

# Options for tmux
echo "set-option -g history-limit 300000" >>$destdir/root/.tmux.conf

# Install bootcode of the new system, not of the running one: an older gptzfsboot
# can not read the pool any more after "zpool upgrade" in the new system.
if [ "$boot_mode" = "bios" ] || [ "$boot_mode" = "hybrid" ]; then
	echo
	echo "Installing BIOS bootcode on disks: "
	for disk in $provider; do
		get_disk_labelname
		echo " ->  ${disk}"
		gpart bootcode -b "$destdir/boot/pmbr" -p "$destdir/boot/gptzfsboot" -i 1 $disk
	done
fi

if [ "$boot_mode" = "uefi" ] || [ "$boot_mode" = "hybrid" ]; then
	echo
	echo "Installing UEFI loader on disks: "
	for disk in $provider; do
		get_disk_labelname
		echo " ->  ${disk}"
		newfs_msdos -F 32 -c 1 /dev/gpt/efi-${label}
		efi_mount=$(mktemp -d)
		mount -t msdosfs /dev/gpt/efi-${label} ${efi_mount}
		mkdir -p ${efi_mount}/EFI/BOOT
		cp $destdir/boot/loader.efi ${efi_mount}/EFI/BOOT/BOOTX64.efi
		# also install as the FreeBSD-specific path
		mkdir -p ${efi_mount}/EFI/FreeBSD
		cp $destdir/boot/loader.efi ${efi_mount}/EFI/FreeBSD/loader.efi
		umount ${efi_mount}
		rmdir ${efi_mount}
	done
fi

cd /

# mount devfs for chroot-time commands (sendmail/newaliases need /dev/null)
mount -t devfs devfs "$destdir/dev"

# set localtime inside the new system
# tzdata older than 2022b (FreeBSD 13.0) knows Kyiv only by the old name
if [ "$timezone" = "Europe/Kyiv" ] && [ ! -f "$destdir/usr/share/zoneinfo/$timezone" ]; then
	timezone="Europe/Kiev"
fi
if [ -f "$destdir/usr/share/zoneinfo/$timezone" ]; then
	chroot "$destdir" ln -sf "/usr/share/zoneinfo/$timezone" /etc/localtime \
		|| echo "WARN: failed to set /etc/localtime"
else
	_warn="WARN: time zone $timezone not found, the new system uses UTC. Run tzsetup there to change it."
	echo "$_warn"
	final_warnings="${final_warnings}${_warn}\n"
fi

# hostname + mail aliases inside chroot
env HOSTNAME_="$hostname" chroot "$destdir" /bin/sh -c \
	'hostname "$HOSTNAME_"
	# dma (default MTA since 14.0) has no aliases database to rebuild
	grep -q "^newaliases.*/dma" /etc/mail/mailer.conf 2>/dev/null || make -C /etc/mail aliases' \
	|| echo "WARN: chroot setup (hostname/aliases) failed"

# set root password on target
echo "$password" | pw -V "$destdir/etc" usermod root -h 0 \
	|| echo "WARN: failed to set root password"

# unmount devfs from outside chroot
umount "$destdir/dev" || echo "WARN: could not unmount $destdir/dev"

# create Ansible completion marker inside target system (survives reboot)
marker_name=$(basename "$(test -L "$0" && readlink "$0" || echo "$0")").completed
touch "$destdir/root/$marker_name"

zfs umount -a
if [ "$swap_mode" = "mirror" ]; then
	swapoff /dev/mirror/swap
else
	for disk in $provider; do
		get_disk_labelname
		swapoff /dev/gpt/swap-${label}
	done
fi

echo zpool status:
zpool status
echo
echo "Please reboot the system from the harddisk(s), remove the FreeBSD media from you cdrom!"
if [ -n "$final_warnings" ]; then
	echo
	printf '%b' "$final_warnings"
fi
if [ "$encryption_mode" = "native" ]; then
	echo
	echo "$poolname/encrypted stays locked after every boot. To unlock it, log in and run:"
	echo "  zfs load-key $poolname/encrypted && zfs mount $poolname/encrypted"
fi

zpool export -f $poolname

# Drop a completion marker on the live (installer) host as well: after the pool
# is exported the in-target marker is no longer reachable, so an orchestrator
# watching /root/<script>.completed needs this one to detect the finished run.
touch "/root/$marker_name"
