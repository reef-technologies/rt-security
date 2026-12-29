#!/usr/bin/env bash
# Gives an image in the registry another tag, for the publishing workflow. The registry gets a copy of the
# very same manifest: hosts check the signature of its digest, and pushing the image again may change that.
#
# Usage: move_tag.sh <image> <digest> <tag>
set -euo pipefail
docker buildx imagetools create --prefer-index=false -t "$1:$3" "$1@$2"
now=$(docker buildx imagetools inspect "$1:$3" --format '{{.Manifest.Digest}}')
if [ "$now" != "$2" ]; then
  echo "the tag $3 has the digest $now instead of $2" >&2
  exit 1
fi
