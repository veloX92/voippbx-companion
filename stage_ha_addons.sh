#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 ADDON_REPOSITORY_DIRECTORY" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
destination=$1
mkdir -p "$destination"
cp "$root/push_bridge/ha_addon/repository.yaml" "$destination/"
for addon in voippbx_bridge voippbx_push_relay; do
    case "$addon" in
        voippbx_bridge) module=push_bridge; metadata=$root/push_bridge/ha_addon/voippbx_bridge ;;
        voippbx_push_relay) module=push_relay; metadata=$root/push_relay/ha_addon ;;
    esac
    mkdir -p "$destination/$addon/src"
    cp "$metadata/Dockerfile" "$metadata/config.yaml" "$metadata/run.sh" "$metadata/DOCS.md" "$destination/$addon/"
    cp "$root/$module/go.mod" "$destination/$addon/src/"
    cp -R "$root/$module/cmd" "$root/$module/internal" "$destination/$addon/src/"
done
cp "$root/push_bridge/LICENSE" "$destination/voippbx_bridge/"
