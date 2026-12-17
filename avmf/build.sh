#!/bin/bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -eo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly EDK2_DIR="${EDK2_DIR:-${REPO_ROOT}/../edk2}"
readonly BUILD_TYPE="${BUILD_TYPE:-DEBUG}"
readonly TOOLCHAIN="${TOOLCHAIN:-CLANGDWARF}"
readonly ARCH="${ARCH:-X64}"
readonly WORKSPACE_DIR="${WORKSPACE_DIR:-${REPO_ROOT}/target/avmf}"

if [[ ! -f "${EDK2_DIR}/edksetup.sh" ]]; then
    echo "error: EDK2_DIR (${EDK2_DIR}) does not contain edksetup.sh" >&2
    exit 1
fi

mkdir -p "${WORKSPACE_DIR}/Conf"

export WORKSPACE="${WORKSPACE_DIR}"
export PACKAGES_PATH="${SCRIPT_DIR}:${EDK2_DIR}"
export EDK_TOOLS_PATH="${EDK2_DIR}/BaseTools"
export CONF_PATH="${WORKSPACE_DIR}/Conf"

# edksetup.sh may reference unset variables (e.g. PYTHON_COMMAND)
source "${EDK2_DIR}/edksetup.sh" BaseTools >/dev/null
set -u

build \
    -n "$(nproc)" \
    -a "${ARCH}" \
    -t "${TOOLCHAIN}" \
    -b "${BUILD_TYPE}" \
    -p AliothPkg/AliothPkgX64.dsc

readonly FV_DIR="${WORKSPACE_DIR}/Build/AliothX64/${BUILD_TYPE}_${TOOLCHAIN}/FV"
cp "${FV_DIR}/OVMF.fd" "${FV_DIR}/AVMF.fd"
echo "Built: ${FV_DIR}/AVMF.fd"
