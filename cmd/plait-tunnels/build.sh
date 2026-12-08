#!/usr/bin/env bash
# Builds PlaitOS's system tunnel binaries (tailscaled with the CLI built in, and plait-tunnels) for the phone and
# copies them into the ROM overlay. Uses Tailscale's own Go toolchain (~/.cache/tailscale-go, fetched by ./tool/go).
#   cmd/plait-tunnels/build.sh [arm64|amd64] [DEST]   (default arm64, DEST = plait-os rom-overlay/vendor/plait/tunnels)
set -euo pipefail
cd "$(dirname "$0")/../.."
ARCH=${1:-arm64}
DEST=${2:-$HOME/Projects/plait-os/rom-overlay/vendor/plait/tunnels}
export GOTOOLCHAIN=local PATH="$(./tool/go env GOROOT)/bin:$PATH"
# Only what a phone uses: the CLI, the OS router, NAT traversal, MagicDNS, Android's resolver for lookups
TAGS=$(go run ./cmd/featuretags --min --add=cli,osrouter,nattraversal,udptransport,portmapper,dns,ipnbus,health,bakedroots,gro,tailnetlock,peerapiclient,peerapiserver,c2n,captiveportal,dnsresolvecache,clientmetrics,syspolicy,androiddns)
mkdir -p "$DEST"
GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags "$TAGS" -o "$DEST/tailscaled" ./cmd/tailscaled
GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$DEST/plait-tunnels" ./cmd/plait-tunnels
ls -la "$DEST/tailscaled" "$DEST/plait-tunnels"
