#!/usr/bin/env bash
# Real end-to-end smoke test for issue #49's release pipeline
# (.goreleaser.yml): there is no application-level unit-test seam for
# "does a cross-compiled, signed, tagged release actually work" --
# release tooling, not application logic -- so this runs goreleaser's
# own `--snapshot --clean` dry-run mode (no git tag needed, nothing
# published, no network calls to GitHub Releases or the Homebrew tap)
# against the real .goreleaser.yml and asserts on its real output: all 4
# platform archives exist, the one matching this host's own GOOS/GOARCH
# is actually extracted and executed (not just "the file is present"),
# its -version output proves the -X ldflags genuinely fired, the archive
# contains README.md/LICENSE, and checksums.txt verifies against the
# real archive bytes. Signing is deliberately NOT exercised here --
# cosign's keyless flow needs a real GitHub Actions-issued OIDC token,
# unavailable locally and not something to fake; that half is proven for
# real in CI instead, by .github/workflows/release.yml's PR-triggered
# snapshot job (id-token: write).
#
# It also starts from an unbuilt admin UI and then runs the released binary
# with an empty environment, proving /ui/ is bundled by the release config
# itself. The release's UI build (`npm ci`) is the one step needing network.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist_dir="$repo_root/dist"
ui_dist_dir="$repo_root/internal/webui/dist"
port="${GATEWAY_E2E_RELEASE_PORT:-18749}"
base="http://127.0.0.1:${port}"

pass=0
fail=0

check() {
	local desc="$1" got="$2" want="$3"
	if [[ "$got" == "$want" ]]; then
		echo "  ok   - $desc"
		pass=$((pass + 1))
	else
		echo "  FAIL - $desc (got: $got, want: $want)"
		fail=$((fail + 1))
	fi
}

check_contains() {
	local desc="$1" haystack="$2" needle="$3"
	if [[ "$haystack" == *"$needle"* ]]; then
		echo "  ok   - $desc"
		pass=$((pass + 1))
	else
		echo "  FAIL - $desc (expected to find: $needle)"
		fail=$((fail + 1))
	fi
}

work_dir="" # set below, after the goreleaser-installed check -- initialized
# here so cleanup() (registered via trap next, before that check runs)
# never dereferences an unset variable under set -u if the script exits
# early (e.g. goreleaser missing). Flagged by Copilot's review on PR #50.
gw_pid=""
cleanup() {
	if [[ -n "$gw_pid" ]]; then
		kill "$gw_pid" 2>/dev/null || true
		wait "$gw_pid" 2>/dev/null || true
	fi
	rm -rf "$dist_dir"
	[[ -n "$work_dir" ]] && rm -rf "$work_dir"
}
trap cleanup EXIT

if ! command -v goreleaser >/dev/null 2>&1; then
	echo "goreleaser is not installed -- required for this check (issue #49)." >&2
	echo "Install it: https://goreleaser.com/install/ (e.g. 'brew install goreleaser' on macOS)." >&2
	exit 1
fi

work_dir="$(mktemp -d)"

# A tag checkout has no built UI: drop any leftover from `make web`, so the
# assertions below can't pass on a previous build's assets.
find "$ui_dist_dir" -mindepth 1 ! -name .gitkeep -delete

echo "==> running the real release pipeline in snapshot mode (no tag, no publish, no signing)"
(cd "$repo_root" && goreleaser release --snapshot --clean --skip=publish,announce,sign,homebrew >"$work_dir/goreleaser.log" 2>&1) \
	|| { echo "goreleaser snapshot build failed; log:" >&2; cat "$work_dir/goreleaser.log" >&2; exit 1; }

echo "==> the 4 expected platform archives actually exist"
for os in linux darwin; do
	for arch in amd64 arm64; do
		archive=$(find "$dist_dir" -maxdepth 1 -name "spidercob-gateway_*_${os}_${arch}.tar.gz" | head -1)
		check "archive exists: ${os}/${arch}" "$([[ -n "$archive" ]] && echo yes || echo no)" "yes"
	done
done

echo "==> a real checksums.txt exists and verifies against the real archive bytes"
check "checksums.txt exists" "$([[ -f "$dist_dir/checksums.txt" ]] && echo yes || echo no)" "yes"
# set -e would otherwise abort the whole script the instant this fails,
# skipping the structured FAIL report below entirely -- errexit is
# disabled around just this one command so checksum_status can actually
# capture the real exit code, not have it swallowed. Flagged by
# Copilot's review on PR #50.
set +e
(
	cd "$dist_dir"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum -c checksums.txt >"$work_dir/checksum-verify.log" 2>&1
	else
		shasum -a 256 -c checksums.txt >"$work_dir/checksum-verify.log" 2>&1
	fi
)
checksum_status=$?
set -e
check "every archive's checksum matches its real bytes" "$([[ "$checksum_status" -eq 0 ]] && echo yes || echo no)" "yes"
if [[ "$checksum_status" -ne 0 ]]; then
	cat "$work_dir/checksum-verify.log" >&2
fi

echo "==> extracting and actually executing the archive matching this host (proves the binary isn't just present, but real and runnable)"
host_os=$(go env GOOS)
host_arch=$(go env GOARCH)
host_archive=$(find "$dist_dir" -maxdepth 1 -name "spidercob-gateway_*_${host_os}_${host_arch}.tar.gz" | head -1)
if [[ -z "$host_archive" ]]; then
	echo "no archive found for this host's platform (${host_os}/${host_arch}) -- cannot execute it" >&2
	exit 1
fi

extract_dir="$work_dir/extracted"
mkdir -p "$extract_dir"
tar -xzf "$host_archive" -C "$extract_dir"

check "archive contains README.md" "$([[ -f "$extract_dir/README.md" ]] && echo yes || echo no)" "yes"
check "archive contains LICENSE" "$([[ -f "$extract_dir/LICENSE" ]] && echo yes || echo no)" "yes"
check "archive contains the spidercob binary" "$([[ -x "$extract_dir/spidercob" ]] && echo yes || echo no)" "yes"

version_output=$("$extract_dir/spidercob" -version)
check_contains "the real binary's -version output identifies itself" "$version_output" "spidercob"
check_contains "the real binary's -version output does NOT show the plain-go-build default (proves -X ldflags actually fired)" "$version_output" "SNAPSHOT"
if [[ "$version_output" == *"dev (commit none"* ]]; then
	echo "  FAIL - -version output still shows the unbuilt default -- goreleaser's -X ldflags did not take effect: $version_output"
	fail=$((fail + 1))
else
	echo "  ok   - -version output is not the unbuilt default"
	pass=$((pass + 1))
fi

echo "==> the released binary serves its bundled admin UI, with no Node.js or source tree available"
cat >"$extract_dir/ready.json" <<EOF
{
  "listen": "127.0.0.1:${port}",
  "issuer": "${base}",
  "nodes": [{ "name": "demo", "upstream_url": "http://127.0.0.1:9" }]
}
EOF
(cd "$extract_dir" && exec env -i ./spidercob -config ready.json >"$work_dir/gateway.log" 2>&1) &
gw_pid=$!
for _ in $(seq 1 50); do
	curl -sf "${base}/healthz" >/dev/null 2>&1 && break
	sleep 0.2
done
if ! kill -0 "$gw_pid" 2>/dev/null || ! curl -sf "${base}/healthz" >/dev/null 2>&1; then
	echo "released gateway never became healthy; log:" >&2
	cat "$work_dir/gateway.log" >&2
	exit 1
fi

# fetch <path> writes the body to $work_dir/body and prints "<status> <content-type>".
fetch() {
	: >"$work_dir/body"
	curl -s -o "$work_dir/body" -w '%{http_code} %{content_type}' "${base}$1"
}

check_contains "GET /ui/ returns 200 HTML" "$(fetch /ui/)" "200 text/html"
index_html=$(cat "$work_dir/body")
check_contains "GET /ui/ is the built admin UI" "$index_html" '<div id="root">'
assets=$(grep -oE '(src|href)="/ui/[^"]+"' <<<"$index_html" | cut -d'"' -f2 || true)
check_contains "index.html references a script bundle" "$assets" ".js"
check_contains "index.html references a stylesheet" "$assets" ".css"
for asset in $assets; do
	case "$asset" in
	*.js) want="200 text/javascript" ;;
	*.css) want="200 text/css" ;;
	*.svg) want="200 image/svg+xml" ;;
	*) want="200 " ;;
	esac
	check_contains "GET ${asset} returns ${want}" "$(fetch "$asset")" "$want"
	check "GET ${asset} has a non-empty body" "$([[ -s "$work_dir/body" ]] && echo yes || echo no)" "yes"
done
check "the release leaves the tracked dist/.gitkeep in place" "$([[ -f "$ui_dist_dir/.gitkeep" ]] && echo yes || echo no)" "yes"

echo
echo "==> ${pass} passed, ${fail} failed"
if [[ "$fail" -gt 0 ]]; then
	echo "goreleaser log:" >&2
	cat "$work_dir/goreleaser.log" >&2
	exit 1
fi
