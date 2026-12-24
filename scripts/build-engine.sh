#!/bin/bash
# Prepares what the app carries besides its own code, in .engine/:
#   sing-box                   the connection engine, for Intel and Apple Silicon
#   geosite-category-ir.srs    names of Iranian sites
#   geoip-ir.srs               addresses in Iran
#   sing-box-license.txt
# The engine is built from its published source. Go checks that source against
# the public checksum database, and the lists have fixed checksums below.
# Needs Go 1.24 or later. Finished files are kept, so later runs are instant.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version=1.14.10
tags=with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn
out="$PWD/.engine"
mkdir -p "$out"

stamp="$version $tags"
if [ ! -x "$out/sing-box" ] || [ "$(cat "$out/version" 2>/dev/null)" != "$stamp" ]; then
  command -v go >/dev/null || { echo "Install Go first: https://go.dev/dl" >&2; exit 1; }
  export GOPATH="$out/go" GOFLAGS=-modcacherw CGO_ENABLED=1
  unset GOBIN
  slices=()
  for arch in amd64 arm64; do
    echo "Building sing-box $version for $arch"
    GOOS=darwin GOARCH=$arch go install -trimpath -tags "$tags" \
      -ldflags "-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=$version" \
      "github.com/sagernet/sing-box/cmd/sing-box@v$version"
    # Go puts builds for the other architecture in a folder of their own.
    if [ "$(go env GOHOSTARCH)" = "$arch" ]; then slices+=("$GOPATH/bin/sing-box"); else slices+=("$GOPATH/bin/darwin_$arch/sing-box"); fi
  done
  lipo -create "${slices[@]}" -output "$out/sing-box"
  cp "$GOPATH/pkg/mod/github.com/sagernet/sing-box@v$version/LICENSE" "$out/sing-box-license.txt"
  chmod 644 "$out/sing-box-license.txt"
  echo "$stamp" > "$out/version"
fi

list() { # name repository commit checksum
  if [ "$(shasum -a 256 "$out/$1" 2>/dev/null | cut -d ' ' -f 1)" != "$4" ]; then
    curl -fsSL --retry 5 --retry-all-errors --max-time 60 -o "$out/$1" "https://raw.githubusercontent.com/SagerNet/$2/$3/$1"
    [ "$(shasum -a 256 "$out/$1" | cut -d ' ' -f 1)" = "$4" ] || { echo "$1 doesn't match its checksum" >&2; exit 1; }
  fi
}
list geosite-category-ir.srs sing-geosite ed62e028649df8e8120d5b304e268417768c1089 1466772407db3baad2ad3ecfcb9d020ff428c91cc4a57f27d1c207c4594dfb19
list geoip-ir.srs sing-geoip c948ee42f8a031c96bda72b172dc97a9906083d5 af643c7985f21f13fb2e2ea3876e915af3564fcad5ddd62688f1b55b50fb11b8
echo "$out/sing-box ($(lipo -archs "$out/sing-box"))"
