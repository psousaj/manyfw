#!/usr/bin/env bash
# ManyFW release installer.
#
# Installs one root-owned system copy by default, like other firewall tools:
# everything runs as the invoking user and sudo is used once, at the end, to
# copy the already verified binary. --user installs without root instead.
# Everything lives in functions and runs from `main` on the last line, so a
# truncated download (curl | bash) executes nothing.
set -euo pipefail

REPO="psousaj/manyfw"
RELEASES="https://github.com/${REPO}/releases"
# System-wide location of the default install. The packaged recovery services
# (packaging/systemd, packaging/openrc) run /usr/bin/manyfw.
SYSTEM_DIR="${MANYFW_SYSTEM_DIR:-/usr/bin}"
VERSION_PATTERN='^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$'

RESET='' BLUE='' GREEN='' YELLOW='' RED=''

info() { printf '%s[ManyFW]%s %s\n' "$BLUE" "$RESET" "$*"; }
success() { printf '%s[ManyFW] ✓%s %s\n' "$GREEN" "$RESET" "$*"; }
warn() { printf '%s[ManyFW] !%s %s\n' "$YELLOW" "$RESET" "$*"; }
die() {
  printf '%s[ManyFW] ✗%s %s\n' "$RED" "$RESET" "$*" >&2
  exit 1
}
step() { info "[$1/$2] $3"; }

usage() {
  cat <<'EOF'
ManyFW release installer

Usage: install.sh [VERSION|latest] [--user | --dir DIR] [--uninstall] [--help]

Installs or updates the manyfw executable. Without options it installs the
latest release once, root-owned, into /usr/bin: read-only commands then run
as any user and privileged ones as 'sudo manyfw <command>'. Download and
verification run as the invoking user; sudo is used only to copy the verified
binary and to check which manyfw root resolves.

  VERSION       Release to install, for example 0.4.0 (default: latest)
  --user        Install for the current user in ~/.local/bin without sudo.
                Enough for the read-only commands; sudo will not find this
                copy and the privileged experimental commands refuse it.
  --dir DIR     Like --user, but into DIR (also: MANYFW_INSTALL_DIR)
  --system      The default, stated explicitly
  --uninstall   Remove only the manyfw executable from the selected location,
                preserving services, configuration, transaction state, and
                firewall rules
  --help        Show this help

Set NO_COLOR to disable colors.
EOF
}

setup_colors() {
  if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    RESET=$'\033[0m'
    BLUE=$'\033[1;34m'
    GREEN=$'\033[1;32m'
    YELLOW=$'\033[1;33m'
    RED=$'\033[1;31m'
  fi
}

require_commands() {
  local command
  for command in "$@"; do
    command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
  done
}

fetch() {
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location "$@"
}

# Prints `manyfw X.Y.Z` when the file at $1 is a ManyFW executable.
manyfw_version_of() {
  local reported
  reported="$("$1" --version 2>/dev/null)" || return 1
  [[ "${reported#manyfw }" =~ $VERSION_PATTERN && "$reported" == manyfw\ * ]] || return 1
  printf '%s\n' "$reported"
}

# Runs a command as root only for system installs; never for user installs.
as_owner() {
  if [[ "$SCOPE" != system || "$(id -u)" -eq 0 ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    die "installing into $INSTALL_DIR needs root: rerun this installer as root, or use --user for an install without root"
  fi
}

# Fails before any download when a system install cannot obtain root.
require_owner_access() {
  if [[ "$SCOPE" == system && "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 \
      || die "installing into $INSTALL_DIR needs root and sudo was not found: rerun this installer as root, or use --user for an install without root"
  fi
}

detect_target() {
  local arch libc ldd_output
  [[ "$(uname -s)" == Linux ]] \
    || die "unsupported operating system; ManyFW releases currently target Linux only"
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
  if [[ -f /etc/alpine-release ]]; then
    libc=musl
  else
    require_commands ldd
    ldd_output="$(ldd --version 2>&1 || true)"
    if grep -qi musl <<<"$ldd_output"; then
      libc=musl
    elif grep -Eqi 'gnu libc|glibc' <<<"$ldd_output"; then
      libc=gnu
    else
      die "could not identify libc (GNU or musl) from ldd"
    fi
  fi
  printf '%s-unknown-linux-%s\n' "$arch" "$libc"
}

# Resolves `latest` through the release page redirect, which needs neither
# the rate-limited API nor a JSON parser.
resolve_version() {
  local requested=$1 effective tag
  if [[ "$requested" != latest ]]; then
    requested="${requested#v}"
    [[ "$requested" =~ $VERSION_PATTERN ]] || die "invalid version: $requested"
    printf '%s\n' "$requested"
    return
  fi
  effective="$(fetch --output /dev/null --write-out '%{url_effective}' "${RELEASES}/latest")" \
    || die "could not resolve the latest release"
  tag="${effective##*/}"
  [[ "$effective" == */releases/tag/v* && "${tag#v}" =~ $VERSION_PATTERN ]] \
    || die "could not resolve the latest release"
  printf '%s\n' "${tag#v}"
}

download_verified_archive() {
  local version=$1 archive=$2 work=$3 base
  base="${RELEASES}/download/v${version}"
  fetch --output "${work}/${archive}" "${base}/${archive}" \
    || die "release v${version} has no artifact ${archive}"
  fetch --output "${work}/${archive}.sha256" "${base}/${archive}.sha256" \
    || die "could not download the checksum for ${archive}"
  awk -v expected="$archive" \
    '$2 == expected || $2 == "*" expected { found = 1 } END { exit !found }' \
    "${work}/${archive}.sha256" || die "checksum file does not match ${archive}"
  (cd "$work" && sha256sum --check --status "${archive}.sha256") \
    || die "SHA-256 verification failed"
}

extract_validated_binary() {
  local version=$1 archive=$2 work=$3 mode entry
  while read -r mode entry; do
    if [[ "$mode" == d && "$entry" == ./ ]]; then continue; fi
    [[ "$mode" == - ]] || die "non-regular file in release archive: $entry"
    case "$entry" in
      ./manyfw | ./README.md | ./LICENSE) ;;
      *) die "unexpected path in release archive: $entry" ;;
    esac
  done < <(tar -tvzf "${work}/${archive}" | awk '{print substr($0, 1, 1), $NF}')
  tar -xzf "${work}/${archive}" -C "$work" --no-same-owner --no-same-permissions
  [[ -f "${work}/manyfw" && ! -L "${work}/manyfw" ]] \
    || die "archive does not contain a regular manyfw executable"
  [[ "$("${work}/manyfw" --version)" == "manyfw ${version}" ]] \
    || die "downloaded binary version does not match v${version}"
}

# Refuses anything at the destination that is not a previous ManyFW binary.
existing_version() {
  local destination=$1 reported
  if [[ -L "$destination" ]]; then die "refusing to overwrite symlink at $destination"; fi
  [[ -e "$destination" ]] || return 0
  [[ -f "$destination" ]] || die "refusing to overwrite non-regular file at $destination"
  reported="$(manyfw_version_of "$destination")" \
    || die "refusing to overwrite unrecognized file at $destination"
  printf '%s\n' "${reported#manyfw }"
}

place_binary() {
  local source=$1 destination=$2 staged="$2.new.$$"
  if [[ "$SCOPE" == system ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then
      info "sudo is used now, only to copy the verified binary into $INSTALL_DIR and to check which manyfw root resolves"
    fi
    as_owner install -o root -g root -m 0755 "$source" "$staged"
  else
    mkdir -p -- "$INSTALL_DIR" 2>/dev/null || true
    [[ -d "$INSTALL_DIR" && -w "$INSTALL_DIR" ]] \
      || die "cannot write to $INSTALL_DIR; choose a writable --dir, or omit --user and --dir for the root-owned system install"
    install -m 0755 "$source" "$staged"
  fi
  as_owner mv -f -- "$staged" "$destination"
}

warn_about_nftables() {
  # Only asks nft for its version: the installer never reads firewall state.
  if ! nft --version >/dev/null 2>&1; then
    warn "nftables required for the experimental Apply: the nft tool was not found. Read-only commands work without it; kernel support is checked at runtime."
  fi
}

# After a system install, asks root's own command lookup (sudo's secure_path,
# or the current PATH when already root) which manyfw a bare `sudo manyfw`
# runs, so a stale copy earlier in that PATH cannot silently win.
check_root_resolution() {
  local destination=$1 resolved
  resolved="$(as_owner sh -c 'command -v manyfw' 2>/dev/null || true)"
  if [[ "$resolved" == "$destination" ]]; then
    success "As root, manyfw resolves to $destination: use sudo manyfw <command>"
  elif [[ -z "$resolved" ]]; then
    warn "root does not find manyfw in its PATH; run it by path: sudo $destination <command>"
  else
    warn "As root, manyfw resolves to $resolved, which shadows $destination. Remove that copy, or run sudo $destination <command>"
  fi
}

post_install_notes() {
  local destination=$1
  if [[ "$SCOPE" == system ]]; then
    check_root_resolution "$destination"
    return
  fi
  case ":${PATH}:" in
    *":${INSTALL_DIR%/}:"*) ;;
    *) info "$INSTALL_DIR is not in PATH; add it, for example: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
  esac
  info "Read-only commands run as your user. sudo does not look in $INSTALL_DIR, so 'sudo manyfw' will not find this copy: privileged experimental commands need the root-owned system copy: rerun this installer without --user or --dir."
}

install_release() {
  local requested=$1 target version archive work destination current
  require_commands curl tar sha256sum install uname awk mktemp grep id
  require_owner_access
  step 1 5 "Detecting Linux architecture and libc"
  target="$(detect_target)"
  warn_about_nftables
  step 2 5 "Resolving release (${requested})"
  version="$(resolve_version "$requested")"
  archive="manyfw-${target}-${version}.tar.gz"
  work="$(mktemp -d)" || die "could not create temporary directory"
  # shellcheck disable=SC2064
  trap "rm -rf -- '$work'" EXIT
  step 3 5 "Downloading and verifying SHA-256 checksum"
  download_verified_archive "$version" "$archive" "$work"
  step 4 5 "Validating release archive and executable"
  extract_validated_binary "$version" "$archive" "$work"
  destination="${INSTALL_DIR%/}/manyfw"
  current="$(existing_version "$destination")"
  if [[ -n "$current" ]]; then
    info "Existing installation detected: manyfw $current"
    step 5 5 "Updating ManyFW $current to $version"
  else
    step 5 5 "Installing ManyFW $version"
  fi
  place_binary "${work}/manyfw" "$destination"
  success "Installed manyfw $version to $destination"
  post_install_notes "$destination"
}

uninstall() {
  local destination="${INSTALL_DIR%/}/manyfw" installed
  require_owner_access
  step 1 1 "Removing the ManyFW executable from $destination"
  [[ ! -L "$destination" ]] || die "refusing to remove symlink at $destination"
  if [[ ! -e "$destination" ]]; then
    success "ManyFW is already absent from $destination"
    return
  fi
  [[ -f "$destination" ]] || die "refusing to remove non-regular file at $destination"
  installed="$(manyfw_version_of "$destination")" \
    || die "refusing to remove unrecognized file at $destination"
  if [[ "$SCOPE" != system && ! -w "$INSTALL_DIR" ]]; then
    die "cannot write to $INSTALL_DIR"
  fi
  as_owner rm -- "$destination"
  success "Removed $installed; no other files or system state were changed"
}

main() {
  local version=latest mode=install directory="" system=no user=no
  setup_colors
  while (($#)); do
    case "$1" in
      --help | -h)
        usage
        exit 0
        ;;
      --uninstall) mode=uninstall ;;
      --system) system=yes ;;
      --user) user=yes ;;
      --dir)
        [[ $# -ge 2 && -n "$2" ]] || die "--dir needs a directory"
        directory=$2
        shift
        ;;
      --dir=*) directory="${1#--dir=}" ;;
      --*) die "unknown option: $1 (use --help)" ;;
      *)
        [[ "$version" == latest ]] || die "only one version may be specified"
        version=$1
        ;;
    esac
    shift
  done
  [[ "$system" == no || -z "$directory" ]] || die "--system and --dir cannot be combined"
  [[ "$system" == no || "$user" == no ]] || die "--system and --user cannot be combined"
  [[ "$user" == no || -z "$directory" ]] || die "--user and --dir cannot be combined"

  # SCOPE and INSTALL_DIR are read by the helpers above. An explicit directory
  # (flag or environment) is always an unprivileged install into it.
  if [[ -n "$directory" ]]; then
    SCOPE=user
    INSTALL_DIR=$directory
  elif [[ "$user" == yes ]]; then
    SCOPE=user
    [[ -n "${HOME:-}" ]] || die "HOME is not set; pass --dir"
    INSTALL_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
  elif [[ "$system" == no && -n "${MANYFW_INSTALL_DIR:-}" ]]; then
    SCOPE=user
    INSTALL_DIR=$MANYFW_INSTALL_DIR
  else
    SCOPE=system
    INSTALL_DIR=$SYSTEM_DIR
  fi

  if [[ "$mode" == uninstall ]]; then
    uninstall
  else
    install_release "$version"
  fi
}

main "$@"
