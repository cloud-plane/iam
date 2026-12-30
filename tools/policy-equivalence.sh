#!/usr/bin/env bash
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
#
# Compare the decisions of the policies in the working tree with those of a
# base revision (default: main) over generated credentials and resources.
set -euo pipefail
base="${1:-main}"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
git archive "$base" policy | tar -x -C "$dir"
OLD_POLICY_DIR="$dir/policy" cargo test --release -p openstack-keystone-policy-regorus \
  test_decisions_equal -- --ignored --nocapture
