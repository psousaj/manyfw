#!/usr/bin/env bash
# Download and verify the pinned guest base images into $MANYFW_VM_ROOT/images.
# CI runs this once and caches the directory for every suite job.
set -euo pipefail
KVM=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/vm-lib.sh
source "$KVM/lib/vm-lib.sh"
for tool in curl sha256sum sha512sum qemu-img; do require_command "$tool"; done
ensure_base_image
ensure_alpine_image
ensure_debian_image
ensure_alma_image
ls -l "$IMAGES_DIR"
