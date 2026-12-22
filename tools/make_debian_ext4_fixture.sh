#!/usr/bin/env bash
# Construct a stock Debian bookworm userspace from a fixed archive snapshot.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="$ROOT/.debian-fixture"
IMAGE="$CACHE/nvme-ext4-debian.img"
SNAPSHOT=https://snapshot.debian.org/archive/debian/20250115T000000Z/
if [[ "$EUID" != 0 ]]; then
    echo 'Run sudo make debian-fixture (root is required to preserve Debian file ownership).' >&2
    exit 1
fi
for tool in mmdebstrap mkfs.ext4 debugfs chroot truncate openssl mknod cc; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
if [[ -L "$CACHE" || ( -e "$CACHE" && ! -d "$CACHE" ) ]]; then
    echo "Refusing non-directory or symbolic-link fixture cache: $CACHE" >&2
    exit 1
fi
mkdir -p "$CACHE"
if [[ -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$CACHE"
fi
WORK="$(mktemp -d "$CACHE/.work.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
CONTENT="$WORK/root"
export SOURCE_DATE_EPOCH=1736899200
mmdebstrap --mode=root --architectures=amd64 --variant=minbase \
    --include=sysvinit-core,login,passwd,util-linux,libpam-modules \
    --aptopt='Acquire::Check-Valid-Until "false"' \
    bookworm "$CONTENT" "deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] $SNAPSHOT bookworm main"
# libc ttyname() enumerates /dev when procfs is not mounted. The
# kernel virtualizes this device on open/stat, but getdents64 still needs the
# matching character-device directory entry in the packed fixture.
mkdir -p "$CONTENT/dev"
if [[ -L "$CONTENT/dev/ttyS0" || ( -e "$CONTENT/dev/ttyS0" && ! -c "$CONTENT/dev/ttyS0" ) ]]; then
    echo 'Debian /dev/ttyS0 exists but is not a character device.' >&2
    exit 1
fi
if [[ ! -e "$CONTENT/dev/ttyS0" ]]; then
    mknod "$CONTENT/dev/ttyS0" c 4 64
fi
chown 0:5 "$CONTENT/dev/ttyS0"
chmod 0620 "$CONTENT/dev/ttyS0"
# The kernel can read the tty policy at boot but cannot create this file in
# Debian's large /etc directory yet. Prepare the serial entry before mkfs.
if [[ -e "$CONTENT/etc/securetty" && ! -f "$CONTENT/etc/securetty" ]]; then
    echo 'Debian /etc/securetty is not a regular file.' >&2
    exit 1
fi
touch "$CONTENT/etc/securetty"
grep -Fxq ttyS0 "$CONTENT/etc/securetty" || printf 'ttyS0\n' >> "$CONTENT/etc/securetty"
chown root:root "$CONTENT/etc/securetty"
chmod 0644 "$CONTENT/etc/securetty"
# Record the actual ELF contract before packing the unmodified Debian init and linker.
python3 "$ROOT/tools/inspect_debian_elf.py" "$CONTENT"
# Configure stock init/getty/login; do not replace or patch Debian executables.
printf 'assembly\n' > "$CONTENT/etc/hostname"
mkdir -p "$CONTENT/usr/local/sbin"
cat > "$CONTENT/usr/local/sbin/pa-stage7-init" <<'INIT'
#!/bin/sh
# This fixture boots without mounting procfs/tmpfs. Remove any stale
# maintenance-mode lock. The serial tty record was prepared in the image
# before boot because creating a new file in Debian's large /etc is unsupported.
rm -f /etc/nologin /run/nologin /var/run/nologin
# sysinit normally mounts tmpfs on /run. This kernel has no mount syscall yet,
# so prepare the small set of writable runtime records that login needs.
mkdir -p /run /var/log
: > /run/utmp
: > /var/log/wtmp
: > /var/log/btmp
chown root:utmp /run/utmp /var/log/wtmp /var/log/btmp
chmod 0664 /run/utmp /var/log/wtmp /var/log/btmp
exec /usr/local/sbin/pa-stage7-nss-check
INIT
chmod 0755 "$CONTENT/usr/local/sbin/pa-stage7-init"
cat > "$CONTENT/usr/local/sbin/pa-stage7-login" <<'LOGIN'
#!/bin/sh
# Record agetty's handoff arguments without changing the stock login binary
# or exposing the password typed at the prompt.
echo PA_DEBIAN_LOGIN_HANDOFF
printf 'PA_DEBIAN_LOGIN_ARGC=%s\\n' "$#"
stage7_argument=no
for argument do
    printf 'PA_DEBIAN_LOGIN_ARG=%s\\n' "$argument"
    if [ "$argument" = stage7 ]; then
        stage7_argument=yes
    fi
done
if [ "$stage7_argument" = yes ]; then
    echo PA_DEBIAN_LOGIN_ARG_STAGE7
else
    echo PA_DEBIAN_LOGIN_ARG_MISSING
fi
if /usr/bin/getent passwd stage7 >/dev/null 2>&1; then
    echo PA_DEBIAN_LOGIN_NSS_STAGE7_OK
else
    echo PA_DEBIAN_LOGIN_NSS_STAGE7_FAILED
fi
# Capture the context used by shadow login and PAM without recording secrets.
echo PA_DEBIAN_LOGIN_DIAGNOSTICS_BEGIN
/usr/bin/id
/usr/bin/tty
if /usr/bin/tty -s; then
    echo PA_DEBIAN_ISATTY_OK
else
    echo PA_DEBIAN_ISATTY_FAILED
fi
if /usr/bin/stty -a >/dev/null 2>&1; then
    echo PA_DEBIAN_TCGETS_OK
else
    echo PA_DEBIAN_TCGETS_FAILED
fi
if /usr/bin/stty -echo && /usr/bin/stty echo; then
    echo PA_DEBIAN_TCSETS_OK
else
    echo PA_DEBIAN_TCSETS_FAILED
    exit 1
fi
/usr/bin/stat -c 'PA_DEBIAN_STAT=%a %u:%g %n' /bin/login /dev/ttyS0 /dev/tty /dev/console 2>&1
for lock in /etc/nologin /run/nologin /var/run/nologin; do
    if [ -e "$lock" ] || [ -L "$lock" ]; then
        echo "PA_DEBIAN_NOLOGIN_LOCK_AT_HANDOFF=$lock"
        /usr/bin/stat -c 'PA_DEBIAN_NOLOGIN_STAT=%F %a %u:%g %n' "$lock" 2>&1 || true
    else
        echo "PA_DEBIAN_NOLOGIN_CLEAR_AT_HANDOFF=$lock"
    fi
done
for module in pam_unix.so pam_deny.so pam_permit.so pam_loginuid.so pam_motd.so pam_env.so pam_group.so pam_limits.so pam_lastlog.so pam_mail.so pam_keyinit.so pam_selinux.so pam_systemd.so; do
    module_path="/lib/x86_64-linux-gnu/security/$module"
    if [ -r "$module_path" ]; then
        /usr/bin/stat -c 'PA_DEBIAN_PAM_MODULE=%F %a %u:%g %s %n' "$module_path"
    else
        echo "PA_DEBIAN_PAM_MODULE_MISSING=$module_path"
    fi
done
for policy in /etc/pam.d/login /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-session /etc/pam.d/common-password; do
    echo "PA_DEBIAN_PAM_FILE=$policy"
    if [ -f "$policy" ]; then
        /bin/cat "$policy"
    else
        echo PA_DEBIAN_PAM_FILE_MISSING
    fi
done
echo PA_DEBIAN_LOGIN_DIAGNOSTICS_END
# agetty passes -- as its argument separator. Remove it before
# forwarding the already-separated username to Debian's stock login.
if [ "${1-}" = "--" ]; then
    shift
    echo PA_DEBIAN_LOGIN_SEPARATOR_STRIPPED
fi
if [ "$#" -ne 1 ]; then
    echo PA_DEBIAN_LOGIN_ARGUMENT_COUNT_INVALID
    exit 1
fi
# The diagnostic PAM client authenticated with the stock auth modules
# already loaded. Stock login returned PAM_MODULE_UNKNOWN when only pam_unix
# was preloaded, so also keep pam_permit resident: common-auth invokes it
# after pam_unix succeeds. Leave the other modules on their normal load path
# to preserve room for stock login and its dependencies.
export LD_PRELOAD=/usr/local/lib/pa-pam-status-trace.so:/lib/x86_64-linux-gnu/security/pam_unix.so:/lib/x86_64-linux-gnu/security/pam_permit.so
echo PA_DEBIAN_PAM_STATUS_TRACE_PRELOAD_SET
# PAM conversation opens /dev/tty, not merely stdin. If getty left the
# terminal attached to a different/no session, create a session leader and
# acquire the already-open serial terminal before starting stock login.
if (exec 9<>/dev/tty && /usr/bin/stty -echo <&9 && /usr/bin/stty echo <&9) 2>/dev/null; then
    echo PA_DEBIAN_CONTROLLING_TTY_RDWR_OK
    PA_STAGE7_PROBE_PASSWORD=assembly-test /usr/local/sbin/pa-stage7-pam-probe
    exec /bin/login "$@"
else
    echo PA_DEBIAN_CONTROLLING_TTY_RDWR_MISSING
    exec /usr/bin/setsid --ctty --wait /bin/login "$@"
fi
LOGIN
chmod 0755 "$CONTENT/usr/local/sbin/pa-stage7-login"
# Keep Debian's authentication policy stock: the acceptance test must
# exercise the unmodified PAM stack and /bin/login end to end. The login
# wrapper above prints the policy for diagnosis without changing it.
cat > "$CONTENT/etc/inittab" <<'INITTAB'
id:2:initdefault:
si::sysinit:/usr/local/sbin/pa-stage7-init
s0:2345:respawn:/sbin/agetty -L -l /usr/local/sbin/pa-stage7-login 115200 ttyS0 vt100
INITTAB
cat > "$CONTENT/usr/local/sbin/pa-stage7-nss-check" <<'CHECK'
#!/bin/sh
echo PA_DEBIAN_NSS_PROBE_STARTED
for lock in /etc/nologin /run/nologin /var/run/nologin; do
    if [ -e "$lock" ]; then
        echo PA_DEBIAN_NOLOGIN_LOCK_PRESENT
        exit 1
    fi
done
if ! grep -Fxq ttyS0 /etc/securetty; then
    echo PA_DEBIAN_SECURETTY_MISSING
    exit 1
fi
passwd_line=$(/usr/bin/getent passwd stage7) || {
    echo PA_DEBIAN_PASSWD_LOOKUP_FAILED
    exit 1
}
shadow_line=$(/usr/bin/getent shadow stage7) || {
    echo PA_DEBIAN_SHADOW_LOOKUP_FAILED
    exit 1
}
uid=$(printf '%s\n' "$passwd_line" | cut -d: -f3)
home=$(printf '%s\n' "$passwd_line" | cut -d: -f6)
shell=$(printf '%s\n' "$passwd_line" | cut -d: -f7)
printf 'PA_DEBIAN_PASSWD_UID=%s HOME=%s SHELL=%s\n' "$uid" "$home" "$shell"
case "$uid" in ''|*[!0-9]*) echo PA_DEBIAN_UID_INVALID; exit 1 ;; esac
if [ ! -d "$home" ]; then
    echo PA_DEBIAN_HOME_MISSING
    exit 1
fi
if [ ! -x "$shell" ]; then
    echo PA_DEBIAN_SHELL_NOT_EXECUTABLE
    exit 1
fi
if ! grep -Fxq "$shell" /etc/shells; then
    echo PA_DEBIAN_SHELL_NOT_LISTED
    exit 1
fi
if ! /sbin/runuser -u stage7 -- /usr/bin/id >/dev/null 2>&1; then
    echo PA_DEBIAN_RUNUSER_FAILED
    exit 1
fi
shadow_aging=$(printf '%s\n' "$shadow_line" | cut -d: -f3-8)
printf 'PA_DEBIAN_UTC_EPOCH=%s\n' "$(/usr/bin/date -u +%s)"
printf 'PA_DEBIAN_SHADOW_AGING=%s\n' "$shadow_aging"
case "$shadow_line" in stage7:\$6\$*) echo PA_DEBIAN_SHADOW_SHA512 ;; *) echo PA_DEBIAN_SHADOW_HASH_UNEXPECTED ;; esac
echo PA_DEBIAN_NSS_OK
CHECK
chmod 0755 "$CONTENT/usr/local/sbin/pa-stage7-nss-check"
chroot "$CONTENT" /usr/sbin/useradd -m -s /bin/sh stage7
# Disposable local QEMU-only account; no network or host credentials.
# Use a pinned SHA-512-crypt hash so host defaults cannot change the credential.
password_hash="$(openssl passwd -6 -salt stage7fixture 'assembly-test')"
chroot "$CONTENT" /usr/sbin/usermod --password "$password_hash" stage7
unset password_hash
# Keep this disposable account valid even if the guest clock starts behind
# the host clock used to build the ext4 image.
chroot "$CONTENT" /usr/bin/chage -d 1 -m 0 -M 99999 -I -1 -E -1 stage7
# Fail fixture construction rather than ship a locked or missing test account.
if [[ "$(chroot "$CONTENT" /usr/bin/passwd -S stage7 | awk '{print $2}')" != "P" ]]; then
    echo 'The Debian fixture account does not have an active password.' >&2
    exit 1
fi

# Build a diagnostic-only PAM client against the fixture's exact runtime
# libpam. It supplies the disposable test password through PAM's conversation
# callback and proves whether the unmodified login service accepts the account.
# Stock /bin/login still runs afterward and remains the end-to-end test.
cc -std=c11 -O2 -Wall -Wextra -Werror \
    -L "$CONTENT/lib/x86_64-linux-gnu" \
    -Wl,-rpath,/lib/x86_64-linux-gnu \
    "$ROOT/tools/debian_pam_probe.c" \
    -o "$CONTENT/usr/local/sbin/pa-stage7-pam-probe" \
    -l:libpam.so.0 -ldl
chmod 0755 "$CONTENT/usr/local/sbin/pa-stage7-pam-probe"
# Interpose only the public PAM call boundaries in stock login. Every call is
# forwarded unchanged; the helper records numeric return codes, never secrets.
mkdir -p "$CONTENT/usr/local/lib"
cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
    "$ROOT/tools/debian_pam_status_trace.c" \
    -o "$CONTENT/usr/local/lib/pa-pam-status-trace.so" -ldl
chmod 0755 "$CONTENT/usr/local/lib/pa-pam-status-trace.so"
ln -s sbin/init "$CONTENT/init"
printf 'Hello from the Project Assembly ext4 test image.\n' > "$CONTENT/hello.txt"
chmod 0644 "$CONTENT/hello.txt"
# Fixed package archive, geometry, UUID and hash seed; not a byte-identical image.
truncate -s 512M "$WORK/debian.img"
E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" mkfs.ext4 -q -F -b 4096 \
    -L PA-STAGE7 -U 5041534d-0000-4000-8000-000000000007 \
    -E hash_seed=5041534d-0000-4000-8000-000000000008,root_owner=0:0 \
    -d "$CONTENT" "$WORK/debian.img"
# Verify the account database records were included in the completed image.
account_info="$(debugfs -R 'cat /etc/passwd' "$WORK/debian.img" 2>/dev/null \
    | awk -F: '$1 == "stage7" { print $2 ":" $7; exit }')"
image_password_hash="$(debugfs -R 'cat /etc/shadow' "$WORK/debian.img" 2>/dev/null \
    | awk -F: '$1 == "stage7" { print $2; exit }')"
expected_password_hash="$(openssl passwd -6 -salt stage7fixture 'assembly-test')"
securetty_entry="$(debugfs -R 'cat /etc/securetty' "$WORK/debian.img" 2>/dev/null \
    | grep -Fx 'ttyS0' || true)"
shadow_stat="$(debugfs -R 'stat /etc/shadow' "$WORK/debian.img" 2>/dev/null)"
tty_stat="$(debugfs -R 'stat /dev/ttyS0' "$WORK/debian.img" 2>/dev/null)"
securetty_stat="$(debugfs -R 'stat /etc/securetty' "$WORK/debian.img" 2>/dev/null)"
if [[ -z "$tty_stat" || "$account_info" != "x:/bin/sh" || "$image_password_hash" != "$expected_password_hash" \
    || "$securetty_entry" != "ttyS0" || -z "$shadow_stat" || -z "$securetty_stat" ]] \
    || ! grep -q 'Type: regular' <<< "$shadow_stat" \
    || ! grep -q 'Type: regular' <<< "$securetty_stat" \
    || ! grep -q 'Type: character special' <<< "$tty_stat"; then
    echo 'The packaged Debian image has an unexpected stage7 password record.' >&2
    exit 1
fi
# ext4 root i_links_count is two plus its immediate child directories.
# mkfs.ext4 creates lost+found itself; all other root directories come from
# the mmdebstrap tree. Cross-check the on-disk inode against that entry set.
root_child_dirs="$(find "$CONTENT" -mindepth 1 -maxdepth 1 -type d -printf '.' | wc -c)"
expected_root_links=$((root_child_dirs + 3))
root_stat="$(debugfs -R 'stat <2>' "$WORK/debian.img" 2>/dev/null)"
root_links="$(sed -nE 's/.*Links:[[:space:]]*([0-9]+).*/\1/p' <<< "$root_stat")"
if [[ ! "$root_links" =~ ^[0-9]+$ || "$root_links" -ne "$expected_root_links" ]]; then
    printf 'Debian root link count mismatch: debugfs=%s expected=%s (child directories=%s plus lost+found and dot entries)\n' \
        "${root_links:-missing}" "$expected_root_links" "$root_child_dirs" >&2
    exit 1
fi
chmod 0644 "$WORK/debian.img"
if [[ -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$WORK/debian.img"
fi
mv -f "$WORK/debian.img" "$IMAGE"
printf 'Created %s from %s\n' "$IMAGE" "$SNAPSHOT"
