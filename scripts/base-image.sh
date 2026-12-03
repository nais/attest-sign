#!/usr/bin/env bash
#
# Finds an image's base image (its final FROM) and writes it as an attestation predicate.
#
# Usage: base-image.sh <image>[:tag]@sha256:<digest> <predicate.json>
#
# BuildKit attaches SLSA provenance to the image index. It names every image the build used, in
# any stage; the base image is the one whose layers the image's layers start with. With several,
# the longest prefix wins. The predicate written is:
#
#   {"name": "cgr.dev/chainguard/static", "tag": "latest", "digest": "sha256:..."}
#
# Docker Hub images are named docker.io/<namespace>/<name>, e.g. docker.io/library/golang, and
# read through mirror.gcr.io when it has them, to spare Docker Hub's rate limit. The tag is empty
# if the build referred to the base by digest only, or by several tags.
#
# The image read is the linux/amd64 one, else the first in the index; its platform decides which
# image of a multi-platform base is compared.
#
# Exit status:
#   0  the predicate was written
#   3  the base image cannot be known: the image has no BuildKit provenance, no image the
#      provenance names is its base (FROM scratch), or two different images fit equally well
#   *  an error, such as an unreachable registry or a candidate that could not be read. Any
#      unreadable candidate is an error, even when another covers every layer: it could have the
#      same layers and be the real FROM. Nothing is written: guessing would attest the wrong base.
#
# Needs oras and jq, and credentials for private images in the docker config oras reads.

set -euo pipefail

readonly usage="usage: base-image.sh <image>[:tag]@sha256:<digest> <predicate.json>"
readonly exit_unknown=3
readonly runtime_os=linux runtime_arch=amd64
readonly max_provenance_bytes=$((4 * 1024 * 1024))
readonly docker_hub_mirror=mirror.gcr.io

# log reports progress on stderr; stdout carries only the result.
log() { echo "base-image: $1" >&2; }

fail() {
  echo "base-image: $1" >&2
  exit 1
}

unknown() {
  echo "base-image: base image unknown: $1" >&2
  exit "$exit_unknown"
}

image_ref="${1:?$usage}"
predicate_file="${2:?$usage}"
[[ $image_ref == *@sha256:* ]] || fail "image must be <image>@sha256:<digest>: $image_ref"
repo="${image_ref%@*}"
# Drop a tag, which follows the last slash; a colon before it is a registry port.
[[ ${repo##*/} != *:* ]] || repo="${repo%:*}"
[[ $repo == */* ]] || fail "image has no registry: $image_ref"

# select_platform picks, from an index's .manifests, the image for platform $p: an exact match,
# else the only one with the same OS and architecture (variants are often left out, e.g. arm64
# and arm64/v8).
# shellcheck disable=SC2016 # jq, not shell, variables
readonly select_platform='
  def select_platform($p):
    [.manifests[] | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest")
      | select(.platform.os == $p.os and .platform.architecture == $p.architecture)] as $same
    | ([$same[] | select((.platform.variant // "") == ($p.variant // ""))] | first)
      // (if ($same | length) == 1 then $same[0] else null end);'

index="$(oras manifest fetch "$image_ref")"
# mediaType is optional in an OCI index, so it is recognized by its manifests.
jq -e '.manifests | type == "array"' >/dev/null <<<"$index" ||
  unknown "image is not an index, so it has no BuildKit provenance"

image_desc="$(jq -c --arg os "$runtime_os" --arg arch "$runtime_arch" "$select_platform"'
  select_platform({os: $os, architecture: $arch})
  // ([.manifests[] | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest")] | first)
  // empty' <<<"$index")"
[ -n "$image_desc" ] || unknown "index has no image"
image_digest="$(jq -r .digest <<<"$image_desc")"
platform="$(jq -c '.platform // {os: "linux", architecture: "amd64"}' <<<"$image_desc")"

attestation_digest="$(jq -r --arg d "$image_digest" '
  [.manifests[] | select(.annotations["vnd.docker.reference.type"] == "attestation-manifest"
    and .annotations["vnd.docker.reference.digest"] == $d)] | first | .digest // ""' <<<"$index")"
[ -n "$attestation_digest" ] || unknown "image has no BuildKit attestation"

provenance_layer="$(oras manifest fetch "$repo@$attestation_digest" | jq -c '
  [.layers[] | select(.mediaType == "application/vnd.in-toto+json"
    and (.annotations["in-toto.io/predicate-type"] == "https://slsa.dev/provenance/v1"
      or .annotations["in-toto.io/predicate-type"] == "https://slsa.dev/provenance/v0.2"))] | first // empty')"
[ -n "$provenance_layer" ] || unknown "attestation has no SLSA provenance"
size="$(jq -r '.size | if type == "number" then . else -1 end' <<<"$provenance_layer")"
((size >= 0)) || fail "provenance layer has no size"
((size <= max_provenance_bytes)) || fail "provenance is $size bytes, more than $max_provenance_bytes"
provenance="$(oras blob fetch --output - "$repo@$(jq -r .digest <<<"$provenance_layer")")"

# Docker images the provenance names, one per line: name|tag|digest. Not tab-separated: read
# would merge the tabs around an empty tag.
candidates="$(jq -r '
  def decode: gsub("%2F"; "/"; "i") | gsub("%3A"; ":"; "i") | gsub("%40"; "@");
  (.predicate.buildDefinition.resolvedDependencies // .predicate.materials // [])[]
  | select(.uri | startswith("pkg:docker/"))
  | (.uri | ltrimstr("pkg:docker/") | split("?")) as [$path, $query]
  | ($path | split("@")) as [$name, $version]
  | (($query // "") | split("&") | map(select(startswith("digest="))) | first // "" | ltrimstr("digest=") | decode) as $qdigest
  | (if .digest.sha256 then "sha256:" + .digest.sha256 else $qdigest end) as $digest
  | select($digest | test("^sha256:[0-9a-f]{64}$"))
  | ($name | decode | split("/")) as $parts
  | (if ($parts | length) == 1 then ["docker.io", "library"] + $parts
     elif ($parts[0] | test("[.:]") or . == "localhost") then $parts
     else ["docker.io"] + $parts end | join("/")) as $repo
  | (($version // "") | decode | if startswith("sha256:") then "" else . end) as $tag
  | [$repo, $tag, $digest] | join("|")' <<<"$provenance" | sort -u)"
[ -n "$candidates" ] || unknown "provenance names no image"

image_layers="$(oras manifest fetch "$repo@$image_digest" | jq -r '.layers[].digest')"
image_layer_count="$(grep -c . <<<"$image_layers" || true)"
log "image $repo@${image_ref#*@}: its $(jq -r '[.os, .architecture, .variant // empty] | join("/")' <<<"$platform") image ${image_digest:0:19}… has $image_layer_count layers"
log "provenance names $(grep -c . <<<"$candidates") images; a base is one whose layers the image's start with"

# fetch_manifest prints the manifest of name@digest, reading Docker Hub images from its mirror
# when the mirror has them.
fetch_manifest() {
  if [[ $1 == docker.io/* ]] && oras manifest fetch "$docker_hub_mirror/${1#docker.io/}@$2" 2>/dev/null; then
    return 0
  fi
  oras manifest fetch "$1@$2"
}

# layers prints the layers of name@digest for the image's platform.
layers() {
  local manifest platform_digest
  manifest="$(fetch_manifest "$1" "$2")" || return 1
  if jq -e '.manifests' >/dev/null <<<"$manifest"; then
    platform_digest="$(jq -r --argjson p "$platform" "$select_platform"'select_platform($p) | .digest // ""' <<<"$manifest")"
    [ -n "$platform_digest" ] || return 1
    manifest="$(fetch_manifest "$1" "$platform_digest")" || return 1
  fi
  jq -r '.layers[].digest' <<<"$manifest"
}

# The bases found: every candidate whose layers are the longest prefix of the image's.
bases=() base_layer_count=0 unreadable=()
while IFS='|' read -r name tag digest; do
  label="$name${tag:+:$tag}@${digest:0:19}…"
  if ! candidate_layers="$(layers "$name" "$digest")"; then
    log "  $label: could not be read"
    unreadable+=("$name@$digest")
    continue
  fi
  count="$(grep -c . <<<"$candidate_layers" || true)"
  if ((count == 0)) || [ "$(head -n "$count" <<<"$image_layers")" != "$candidate_layers" ]; then
    log "  $label: $count layers, not a base"
    continue
  fi
  log "  $label: $count layers, a base"
  ((count >= base_layer_count)) || continue
  ((count == base_layer_count)) || bases=()
  bases+=("$name|$tag|$digest")
  base_layer_count="$count"
done <<<"$candidates"

# An unreadable candidate might be the base: it could match more layers than the base found, or
# the same layers with different metadata (FROM an image that only adds labels).
if ((${#unreadable[@]} > 0)); then
  fail "could not read ${unreadable[*]}, which might be the base image"
fi
((${#bases[@]} > 0)) || unknown "no image the provenance names is a base of the image (FROM scratch?)"

# Ties: the same image under several tags is that image, with no tag; different images with the
# same layers (FROM an image that only adds metadata) cannot be told apart.
base="$(printf '%s\n' "${bases[@]}" | jq -Rnc '
  [inputs | split("|") | {name: .[0], tag: .[1], digest: .[2]}]
  | if (map([.name, .digest]) | unique | length) > 1 then empty
    elif length > 1 then .[0] + {tag: ""}
    else .[0] end')"
[ -n "$base" ] || unknown "images with the same layers fit equally well: ${bases[*]}"
printf '%s\n' "$base" >"$predicate_file"
echo "base image: $base"
