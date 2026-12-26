#!/usr/bin/env bash
# The checks before a commit, a release, and the binary it comes with.
#
#   ./scripts/dev.sh check           all that needs no IDA: formats, lints, the unit, file and docs tests
#   ./scripts/dev.sh release X.Y.Z   the version in every file that has it, checked, committed and tagged
#   ./scripts/dev.sh dist            the release's Linux binary, in target/dist: with musl-gcc, jq and
#                                    `rustup target add x86_64-unknown-linux-musl`
#
# The whole suite needs IDA: run `cargo test` before a release.
set -euo pipefail
cd "$(dirname "$0")/.."

ruff=ruff@0.17.8  # a new one can ask for more: raised by hand

files='Cargo.toml Cargo.lock docs/INSTALL.md docs/PLAN.md'

fail() {
    echo "$1" >&2
    exit "${2:-1}"
}

check() {
    cargo fmt --all --check
    uvx -q "$ruff" check -q python tests docs/img
    uvx -q "$ruff" format -q --check python tests docs/img
    cargo clippy -q --workspace --all-targets --locked -- -D warnings
    cargo test -q --workspace --locked --lib --test files --test py --test docs
}

# set_version FILE LINE: NEW for OLD in FILE's line that LINE (sed) finds
set_version() {
    now=$(sed "$2" "$1")
    [ "$now" != "$(cat "$1")" ] || fail "$1 doesn't have $old"
    printf '%s\n' "$now" > "$1"
}

release() {
    new=$1
    echo "$new" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || fail "not a version: $new" 2
    old=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
    if [ "$new" = "$old" ] || [ "$(printf '%s\n' "$old" "$new" | sort -V | tail -1)" = "$old" ]; then
        fail "$new isn't after $old" 2
    fi
    [ -z "$(git status --porcelain)" ] || fail "commit the changes first"
    [ -z "$(git tag -l "v$new")" ] || fail "there is a tag v$new already"
    was=$(echo "$old" | sed 's/\./\\./g')

    # nothing was changed in them: a release that fails leaves them so
    # shellcheck disable=SC2064,SC2086
    trap "git restore -- $files; echo 'no release: the version is $old still' >&2" EXIT
    trap 'exit 1' INT TERM
    set_version Cargo.toml "s/^version = \"$was\"/version = \"$new\"/"
    set_version Cargo.lock "/^name = \"rda\"/,/^\$/s/^version = \"$was\"/version = \"$new\"/"
    set_version docs/INSTALL.md "/^rda  *ok  $was /s/$was/$new/"
    set_version docs/PLAN.md "s/^As of .* (rda $was)/As of $(date +%F) (rda $new)/"
    check
    # shellcheck disable=SC2086
    git commit -q -m "chore: release $new" -- $files
    trap - EXIT INT TERM
    git tag -a "v$new" -m "rda $new"
    git log --oneline --decorate -1
}

# The binary links no library of the system's. The archive has the licences
# of what is in it: the crates, Rust's own library and musl (rust.html).
dist() {
    triple=x86_64-unknown-linux-musl
    built=${CARGO_TARGET_DIR:-target}
    out=$built/dist
    crates=$(cargo metadata -q --format-version 1 --locked --filter-platform $triple |
        jq -r '.packages[] | select(.source) | "\(.name)-\(.version) \(.manifest_path)"')
    cargo build -q --release --locked --target $triple
    rm -rf "$out"
    mkdir -p "$out/rda/licenses"
    cp "$built/$triple/release/rda" LICENSE LICENSE-EXCEPTION "$out/rda"
    cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$out/rda/licenses/rust.html"
    while read -r crate manifest; do
        to=$(realpath -m "$out/rda/licenses/$crate")
        mkdir "$to"
        (cd "${manifest%/*}" && find . -type f -regextype posix-extended \
            -iregex '.*/(licen[cs]e|unlicense|copying|copyright|notice)[^/]*' \
            -exec cp --parents -t "$to" {} +)
        [ -n "$(ls "$to")" ] || cp "$manifest" "$to"  # it names its licence only
    done <<<"$crates"
    tar -C "$out" --sort=name --owner=0 --group=0 --numeric-owner -czf "$out/rda-$triple.tar.gz" rda
    "$out/rda/rda" --version
    ls -l "$out/rda-$triple.tar.gz"
}

case ${1-} in
check) check ;;
release) release "${2:?the version}" ;;
dist) dist ;;
*) sed -n '2,9s/^# \{0,1\}//p' scripts/dev.sh; exit 2 ;;
esac
