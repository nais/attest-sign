#!/usr/bin/env bash
#
# Tests for scripts/base-image.sh, against a fake oras that serves manifests and blobs from a
# temporary directory. Layers are numbered; image <n> has digest sha256:000…<n>.
#
#   distroless  layers [1]           a published base: an index for amd64 and arm64
#   app-base    layers [1 2]         a team's own base, FROM distroless
#   golang      layers [7]           a builder stage on Docker Hub, served by its mirror
#   app         layers [1 2 3]       FROM app-base: the longest prefix beats distroless

set -euo pipefail

# shellcheck source=test/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
script="$repo/scripts/base-image.sh"
readonly exit_unknown=3

registry="$(mktemp -d)"
trap 'rm -rf "$registry"' EXIT
export REGISTRY="$registry" PATH="$registry/bin:$PATH"

# key names the file a reference is stored in. Exported for the fake oras.
key() { printf '%s' "$1" | tr '/:@' '___'; }
export -f key

mkdir -p "$registry/bin"
cat >"$registry/bin/oras" <<'EOF'
#!/usr/bin/env bash
# Fake oras: "manifest fetch <ref>" and "blob fetch --output - <ref>", served from $REGISTRY.
set -euo pipefail
case "$1 $2" in
  "manifest fetch") ref="$3" ;;
  "blob fetch") ref="$5" ;;
  *) echo "fake oras: unsupported: $*" >&2; exit 2 ;;
esac
# Like the real oras, name:tag@digest is fetched by digest.
name="${ref%@*}"
[[ ${name##*/} != *:* ]] || name="${name%:*}"
ref="$name@${ref#*@}"
echo "$ref" >>"$REGISTRY/fetched"
file="$REGISTRY/$(key "$ref")"
[ -f "$file" ] || { echo "fake oras: not found: $ref" >&2; exit 1; }
cat "$file"
EOF
chmod +x "$registry/bin/oras"

sha() { printf 'sha256:%064d' "$1"; }
hex() { sha "$1" | cut -c8-; }

# put stores a document under ref.
put() { printf '%s' "$2" >"$registry/$(key "$1")"; }

# image stores, under repo@sha(n), an image manifest with the given layers.
image() {
  local repo="$1" n="$2"
  shift 2
  local digests=()
  for l in "$@"; do digests+=("$(sha "$l")"); done
  put "$repo@$(sha "$n")" "$(jq -nc '{mediaType: "application/vnd.oci.image.manifest.v1+json",
    layers: [$ARGS.positional[] | {digest: .}]}' --args "${digests[@]}")"
}

# platform_index stores, under repo@sha(n), an index of platform images: pairs of
# "os/arch[/variant]" and image number.
platform_index() {
  local repo="$1" n="$2"
  shift 2
  local entries=()
  while (($# > 0)); do
    entries+=("$(jq -nc --arg p "$1" --arg d "$(sha "$2")" '($p | split("/")) as $p
      | {digest: $d, platform: ({os: $p[0], architecture: $p[1]} + if $p[2] then {variant: $p[2]} else {} end)}')")
    shift 2
  done
  put "$repo@$(sha "$n")" "$(printf '%s\n' "${entries[@]}" | jq -sc '{mediaType: "application/vnd.oci.image.index.v1+json", manifests: .}')"
}

# material returns a provenance dependency on a Docker image.
material() { jq -nc --arg uri "pkg:docker/$1" --arg sha "$(hex "$2")" '{uri: $uri, digest: {sha256: $sha}}'; }

# built stores, under repo@sha(n), an index without mediaType holding the image sha(img) for
# platform, built from materials (a JSON array), with BuildKit provenance. Options first:
#   --no-size  the provenance layer has no size
#   --arm64    also an arm64 image, listed first, whose attestation names nothing
built() {
  local with_size=true arm=false
  while [[ $1 == --* ]]; do
    case "$1" in --no-size) with_size=false ;; --arm64) arm=true ;; esac
    shift
  done
  local repo="$1" n="$2" img="$3" platform="$4" materials="$5"
  local att=$((n + 1)) prov=$((n + 2))
  local provenance
  provenance="$(jq -nc --argjson m "$materials" '{predicateType: "https://slsa.dev/provenance/v1",
    predicate: {buildDefinition: {resolvedDependencies: $m}}}')"
  put "$repo@$(sha "$prov")" "$provenance"
  put "$repo@$(sha "$att")" "$(jq -nc --arg d "$(sha "$prov")" --argjson size "${#provenance}" --argjson with_size "$with_size" '
    {layers: [{mediaType: "application/vnd.in-toto+json", digest: $d,
      annotations: {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"}}
      + if $with_size then {size: $size} else {} end]}')"
  put "$repo@$(sha "$n")" "$(jq -nc --arg img "$(sha "$img")" --arg att "$(sha "$att")" \
    --arg arm_img "$(sha 901)" --arg arm_att "$(sha 902)" --argjson platform "$platform" --argjson arm "$arm" '
    def attestation($for; $d): {digest: $d, platform: {os: "unknown", architecture: "unknown"},
      annotations: {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": $for}};
    {manifests: ((if $arm then [{digest: $arm_img, platform: {os: "linux", architecture: "arm64"}},
        attestation($arm_img; $arm_att)] else [] end)
      + [{digest: $img, platform: $platform}, attestation($img; $att)])}')"
}

amd64='{"os":"linux","architecture":"amd64"}'
distroless=gcr.io/distroless/static-debian12
platform_index "$distroless" 10 linux/arm64 12 linux/amd64 11
image "$distroless" 11 1
image "$distroless" 12 99
image ghcr.io/navikt/app-base 20 1 2
image mirror.gcr.io/library/golang 30 7
golang="$(material "golang@1.27?platform=linux%2Famd64" 30)"
distroless_m="$(material "$distroless@nonroot?platform=linux%2Famd64" 10)"
app_base="$(material "ghcr.io/navikt/app-base@$(sha 20 | sed 's/:/%3A/')?platform=linux%2Famd64" 20)"
source_m='{"uri":"https://github.com/navikt/app.git#main","digest":{"sha1":"abc"}}'
predicate="$registry/predicate.json"

# run runs the script on a reference. It sets exit_status, and leaves the predicate, if one was
# written, in $predicate and the references fetched in $registry/fetched.
run() {
  rm -f "$predicate" "$registry/fetched"
  exit_status=0
  bash "$script" "$1" "$predicate" >/dev/null 2>"$registry/stderr" || exit_status=$?
}

base() { jq -c . "$predicate"; }
ok() { echo "ok: $1"; }
want() { jq -nc --arg name "$1" --arg tag "$2" --arg digest "$(sha "$3")" '{name: $name, tag: $tag, digest: $digest}'; }

# The longest prefix wins, the arm64 image is ignored, a digest-only base has no tag, Docker Hub
# is read through its mirror, a non-image source is skipped, and an index needs no mediaType.
app=europe-north1-docker.pkg.dev/nais-io/team/app
built --arm64 "$app" 100 103 "$amd64" "[$golang, $distroless_m, $app_base, $source_m]"
image "$app" 103 1 2 3
run "$app:1.0@$(sha 100)"
assert_eq "app exit" "$exit_status" 0
assert_eq "app base" "$(base)" "$(want ghcr.io/navikt/app-base "" 20)"
grep -q "^mirror.gcr.io/library/golang@" "$registry/fetched" || fail "golang not read through the mirror"
if grep -q "^docker.io/" "$registry/fetched"; then fail "Docker Hub read although the mirror has the image"; fi
ok "longest prefix wins; arm64 ignored; digest-only base has no tag; Docker Hub read via mirror"

# A registry with a port; a base read from an index for the image's platform keeps its tag.
lean=localhost:5000/team/lean
built "$lean" 200 203 "$amd64" "[$golang, $distroless_m]"
image "$lean" 203 1 4
run "$lean:2@$(sha 200)"
assert_eq "port exit" "$exit_status" 0
assert_eq "port base" "$(base)" "$(want "$distroless" nonroot 10)"
ok "registry with a port; base from a multi-platform index keeps its tag"

# An arm64/v8 image without an amd64 one, against a base that leaves the variant out.
arm=europe-north1-docker.pkg.dev/nais-io/team/arm
built "$arm" 300 303 '{"os":"linux","architecture":"arm64","variant":"v8"}' "[$distroless_m]"
image "$arm" 303 99 5
run "$arm@$(sha 300)"
assert_eq "arm64 exit" "$exit_status" 0
assert_eq "arm64 base" "$(base)" "$(want "$distroless" nonroot 10)"
ok "arm64/v8 image without amd64 matches a base without variant"

# FROM scratch: the provenance names only the builder.
scratch=europe-north1-docker.pkg.dev/nais-io/team/scratch
built "$scratch" 400 403 "$amd64" "[$golang]"
image "$scratch" 403 5
run "$scratch@$(sha 400)"
assert_eq "scratch exit" "$exit_status" "$exit_unknown"
[ ! -e "$predicate" ] || fail "scratch: wrote a predicate"
grep -q "scratch" "$registry/stderr" || fail "scratch: reason not given"
ok "FROM scratch: unknown, with a reason"

# A single manifest has no BuildKit attestations.
image "$scratch" 410 1 2
run "$scratch@$(sha 410)"
assert_eq "single manifest exit" "$exit_status" "$exit_unknown"
ok "single manifest (no provenance): unknown"

# A candidate that cannot be read might be the base when the match found is shorter: an error.
private=europe-north1-docker.pkg.dev/nais-io/team/private
private_base="$(material "ghcr.io/team/private-base@1" 600)"
built "$private" 500 503 "$amd64" "[$distroless_m, $private_base]"
image "$private" 503 1 2 3
run "$private@$(sha 500)"
assert_eq "unreadable candidate exit" "$exit_status" 1
[ ! -e "$predicate" ] || fail "unreadable candidate: attested a shorter match"
ok "unreadable candidate that might be the base: error, nothing attested"

# Even when the match covers every layer: the unreadable one could have the same layers.
built "$private" 510 513 "$amd64" "[$distroless_m, $private_base]"
image "$private" 513 1
run "$private@$(sha 510)"
assert_eq "unreadable, full match exit" "$exit_status" 1
[ ! -e "$predicate" ] || fail "unreadable candidate, full match: attested a possibly wrong base"
ok "unreadable candidate, even with a full match: error, nothing attested"

# The same image under two tags: that image, without a tag.
tags=europe-north1-docker.pkg.dev/nais-io/team/tags
built "$tags" 710 713 "$amd64" "[$app_base, $(material "ghcr.io/navikt/app-base@latest" 20)]"
image "$tags" 713 1 2 3
run "$tags@$(sha 710)"
assert_eq "two tags exit" "$exit_status" 0
assert_eq "two tags base" "$(base)" "$(want ghcr.io/navikt/app-base "" 20)"
ok "same image under two tags: attested without a tag"

# Two images with the same layers, as FROM an image that only adds labels: unknown.
image ghcr.io/navikt/labelled 700 1 2
built "$tags" 720 723 "$amd64" "[$app_base, $(material "ghcr.io/navikt/labelled@1" 700)]"
image "$tags" 723 1 2 3
run "$tags@$(sha 720)"
assert_eq "same layers exit" "$exit_status" "$exit_unknown"
ok "different images with the same layers: unknown"

# A provenance layer without a size is refused rather than read unbounded.
built --no-size "$tags" 730 733 "$amd64" "[$app_base]"
image "$tags" 733 1 2 3
run "$tags@$(sha 730)"
assert_eq "no size exit" "$exit_status" 1
ok "provenance layer without a size: refused"

# A reference without a digest is refused.
run "$app:1.0"
assert_eq "tag only exit" "$exit_status" 1
ok "reference without a digest: refused"

echo "PASS: base-image.sh tests"
