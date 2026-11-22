#!/usr/bin/env bash
# Run the synthetic TCP/TLS and local-tool checks with the prebuilt Linux binaries.
set -euo pipefail
cd "$(dirname "$0")/../.."
bin_dir="${1:-$PWD/.superpowers/native-check}"
export LLM_GUARD_TEST_BINARY="$bin_dir/llm-guard"
log_dir=$(mktemp -d)
trap 'rm -rf -- "$log_dir"' EXIT
check() {
    local suite=$1 name=$2
    "$bin_dir/$suite.test" -test.v -test.timeout=5m -test.run "^$name$" | tee "$log_dir/$name"
    if ! grep -q "^--- PASS: $name " "$log_dir/$name"; then
        echo "Тест $name не подтвердил нативный запуск." >&2
        return 1
    fi
}
check guard TestProxyEndToEnd
check guard TestUnsupportedNeverReachesUpstream
check guard TestSyntheticProviderMatrixNative
check cli TestCLIReloadRetainsHistory
check acceptance TestCodexLocalExecSynthetic
