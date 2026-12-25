#!/bin/sh
# The checks before a commit, and a release.
#
#   ./scripts/dev.sh check           all that needs no IDA: formats, lints, the unit, file and docs tests
#   ./scripts/dev.sh release X.Y.Z   the version in every file that has it, checked, committed and tagged
#
# The whole suite needs IDA: run `cargo test` before a release.
set -eu
cd "$(dirname "$0")/.."

ruff=ruff@0.17.8  # a new one can ask for more: raised by hand

files='Cargo.toml Cargo.lock docs/INSTALL.md docs/PLAN.md'

fail() {
    echo "$1" >&2
    exit "${2:-1}"
}

check() {
    cargo fmt --check
    uvx -q "$ruff" check -q python tests docs/img
    uvx -q "$ruff" format -q --check python tests docs/img
    cargo clippy -q --all-targets --locked -- -D warnings
    cargo test -q --locked --lib --test files --test py --test docs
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

case ${1-} in
check) check ;;
release) release "${2:?the version}" ;;
*) sed -n '2,7s/^# \{0,1\}//p' scripts/dev.sh; exit 2 ;;
esac
