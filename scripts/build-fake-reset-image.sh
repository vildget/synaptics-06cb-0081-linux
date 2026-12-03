#!/usr/bin/env bash
# scripts/build-fake-reset-image.sh
# Build and install an opt-in Wine image that synthetically accepts the
# factory-reset-like 10 00 00 bulk write instead of aborting or sending it
# to the sensor. The default localhost/wine:validity image is untouched.

set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
    echo "Error: this script must be run as root (use sudo)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINER_DIR="${SCRIPT_DIR}/container"
IMAGE_TAG="localhost/wine:validity-fake-reset"
ARCHIVE="/opt/synaptics-bio/wine-validity-fake-reset.tar.zst"
STATIC_STORE="/usr/share/synaptics-bio/containers-storage"
# Must match scripts/setup-system-image-store.sh; Podman binds this path into
# the store metadata and refuses to open it with a different run root.
RUN_ROOT="/run/synaptics-bio/containers-setup-run"

REBUILD=0
for arg in "$@"; do
    case "${arg}" in
        --rebuild|-f)
            REBUILD=1
            ;;
        -h|--help)
            echo "Usage: $0 [--rebuild]"
            echo ""
            echo "Reuses the already-built image unless --rebuild is given or"
            echo "fake-reset.patch has changed since that image was built."
            echo "The archive is always refreshed from the selected image."
            exit 0
            ;;
        *)
            echo "Error: unknown option '${arg}'." >&2
            exit 1
            ;;
    esac
done

for cmd in podman zstd zstdcat sha256sum; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Error: required command '${cmd}' not found." >&2
        exit 1
    fi
done

echo "=========================================================="
echo "  Synaptics 06cb:0081 Opt-in Fake-Reset Wine Image Build"
echo "=========================================================="
echo "Image tag : ${IMAGE_TAG}"
echo "Archive   : ${ARCHIVE}"
echo "Store     : ${STATIC_STORE}"
echo ""

if [ ! -f "${CONTAINER_DIR}/Containerfile" ] || [ ! -f "${CONTAINER_DIR}/fake-reset.patch" ]; then
    echo "Error: Containerfile or fake-reset.patch missing in ${CONTAINER_DIR}." >&2
    exit 1
fi

PATCH_SHA="$(sha256sum "${CONTAINER_DIR}/fake-reset.patch" | awk '{print $1}')"
ECDSA_SHA="$(sha256sum "${CONTAINER_DIR}/ecdsa-sign-setup.patch" | awk '{print $1}')"
CONTAINERFILE_SHA="$(sha256sum "${CONTAINER_DIR}/Containerfile" | awk '{print $1}')"
SHAS="${PATCH_SHA}${ECDSA_SHA}${CONTAINERFILE_SHA}"
COMBINED_SHA="$(printf '%s' "${SHAS}" | sha256sum | awk '{print $1}')"
IMAGE_PATCH_SHA="$(podman image inspect --format '{{ index .Config.Labels "synaptics.fake-reset-patch" }}' "${IMAGE_TAG}" 2>/dev/null || true)"
IMAGE_CONTAINERFILE_SHA="$(podman image inspect --format '{{ index .Config.Labels "synaptics.containerfile-sha" }}' "${IMAGE_TAG}" 2>/dev/null || true)"

NEED_BUILD=0
if [ "${REBUILD}" -eq 1 ] || ! podman image exists "${IMAGE_TAG}" >/dev/null 2>&1; then
    NEED_BUILD=1
elif [ "${IMAGE_PATCH_SHA}" != "${COMBINED_SHA}" ]; then
    echo "container inputs (fake-reset.patch/ecdsa-sign-setup.patch/Containerfile) changed since ${IMAGE_TAG} was built; rebuilding."
    NEED_BUILD=1
fi

if [ "${NEED_BUILD}" -eq 1 ]; then
    echo "[1/4] Building Wine with FAKE_RESET=1..."
    podman build \
        --build-arg FAKE_RESET=1 \
        --build-arg FAKE_RESET_PATCH_SHA="${COMBINED_SHA}" \
        --build-arg CONTAINERFILE_SHA="${CONTAINERFILE_SHA}" \
        -t "${IMAGE_TAG}" \
        -f "${CONTAINER_DIR}/Containerfile" "${CONTAINER_DIR}"
else
    echo "[1/4] Reusing existing ${IMAGE_TAG} build. Use --rebuild to force a rebuild."
fi

echo "[2/4] Exporting image archive..."
mkdir -p "$(dirname "${ARCHIVE}")"
# Always overwrite: an older archive may contain a previous shim revision.
podman save "${IMAGE_TAG}" | zstd -T0 -q -f -o "${ARCHIVE}"
chmod 644 "${ARCHIVE}"

echo "[3/4] Loading image into the shared read-only image store..."
# Clean up the mistaken run root from an earlier failed attempt, if present.
rm -rf /run/synaptics-bio/containers-fake-reset-run
mkdir -p "${STATIC_STORE}" "${RUN_ROOT}"
zstdcat "${ARCHIVE}" | podman --root "${STATIC_STORE}" --runroot "${RUN_ROOT}" load
podman --root "${STATIC_STORE}" --runroot "${RUN_ROOT}" tag "${IMAGE_TAG}" wine:validity-fake-reset 2>/dev/null || true
rm -rf "${RUN_ROOT}"
podman --root "${STATIC_STORE}" --runroot "${RUN_ROOT}" image exists "${IMAGE_TAG}"

echo "[4/4] Applying read permissions..."
chmod -R a+rX "${STATIC_STORE}"

echo ""
echo "Done. The default image is unchanged."
echo "Run: sudo synaptics-bio-enroll --fake-reset <username> [slot]"
