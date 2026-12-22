#!/bin/sh
# Installs `latch` and `latchd` from a GitHub release.
#
#   install.sh [--version <version>] [--prefix <directory>] [--modify-path]
#              [--allow-downgrade] [--checksum-only]
#
# See docs/install.md. This script never uses sudo, and it changes no shell
# start-up file unless --modify-path is given. Everything is downloaded to a
# temporary directory and checked there; the installed programs are replaced
# only when every check has passed.
#
# It is POSIX sh. All of it is in functions that the last line calls, so a
# download of this script that was cut short does nothing.

set -eu

# The release workflow writes the repository it runs in here.
default_repository="Jccorzo/latch"

# The oldest glibc the *-linux-gnu build runs on. packaging/build-release.sh
# has the same number: keep the two equal.
glibc_floor_major=2
glibc_floor_minor=35

usage() {
    cat <<'END'
Install latch and latchd from a GitHub release.

Usage: install.sh [options]

Options:
  --version <version>  Install this version, for example 0.1.0 (default: the
                       latest release)
  --prefix <dir>       Install to <dir>/bin (default: ~/.latch, so ~/.latch/bin)
  --modify-path        Add the directory to PATH in your shell's start-up file
  --allow-downgrade    Replace a newer installed version with an older one
  --checksum-only      Do not check the signature, even when gh or cosign is
                       installed
  --help               Print this text

Environment:
  LATCH_VERSION        As --version
  LATCH_REPOSITORY     Download from this GitHub repository (owner/name)
  LATCH_BASE_URL       For testing only: download from this URL instead of
                       https://github.com/<owner>/<name>/releases
END
}

say() { printf '%s\n' "$*"; }
fail() {
    printf 'latch install: %s\n' "$1" >&2
    shift
    for hint in "$@"; do printf '  %s\n' "$hint" >&2; done
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

work=""
staged_latch=""
staged_latchd=""
clean_up() {
    [ -z "$staged_latch" ] || rm -f "$staged_latch"
    [ -z "$staged_latchd" ] || rm -f "$staged_latchd"
    [ -z "$work" ] || rm -rf "$work"
}

# Sets `target`, or stops when there is no build for this machine.
detect_target() {
    system=$(uname -s)
    machine=$(uname -m)
    case "$machine" in
        x86_64 | amd64) machine=x86_64 ;;
        aarch64 | arm64) machine=aarch64 ;;
        *) fail "there is no Latch build for $system on $machine" \
            "Builds exist for x86_64 and aarch64. See docs/install.md to build from source." ;;
    esac
    case "$system" in
        Linux)
            if [ "$(getconf LONG_BIT 2>/dev/null || echo 64)" = 32 ]; then
                fail "this is a 32-bit system; Latch is built for 64-bit systems only"
            fi
            # Musl systems have no answer here, or an error.
            glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
            if new_enough_glibc "$glibc"; then
                target=$machine-unknown-linux-gnu
            elif [ "$machine" = x86_64 ]; then
                # A static build, which needs no C library.
                target=x86_64-unknown-linux-musl
            else
                fail "the aarch64 Linux build needs glibc $glibc_floor_major.$glibc_floor_minor or newer; this system has ${glibc:-no glibc}" \
                    "See docs/install.md to build from source."
            fi
            ;;
        Darwin)
            # A shell running under Rosetta calls an Apple silicon Mac x86_64.
            if [ "$machine" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
                machine=aarch64
            fi
            target=$machine-apple-darwin
            ;;
        MINGW* | MSYS* | CYGWIN*)
            fail "Latch does not support Windows yet" \
                "install.ps1 is prepared for when it does. WSL counts as Linux: run this script inside it." ;;
        *) fail "there is no Latch build for $system" "Builds exist for Linux and macOS." ;;
    esac
}

new_enough_glibc() { # "glibc 2.39"
    case "$1" in "glibc "[0-9]*.[0-9]*) ;; *) return 1 ;; esac
    libc_version=${1#glibc }
    libc_major=${libc_version%%.*}
    libc_minor=${libc_version#*.}
    libc_minor=${libc_minor%%[!0-9]*}
    [ "$libc_major" -gt "$glibc_floor_major" ] ||
        { [ "$libc_major" -eq "$glibc_floor_major" ] && [ "$libc_minor" -ge "$glibc_floor_minor" ]; }
}

# Downloads `$base/$1` to `$2`. Returns 1 when that fails.
fetch() {
    if have curl; then
        if [ -n "${LATCH_BASE_URL:-}" ]; then
            curl -fsSL --retry 2 -o "$2" "$base/$1"
        else
            curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$base/$1"
        fi
    elif have wget; then
        # GNU wget tries 20 times, for minutes. BusyBox's tries once and does
        # not know the option.
        if wget --help 2>&1 | grep -q -e --tries; then
            wget -q --tries=3 -O "$2" "$base/$1"
        else
            wget -q -O "$2" "$base/$1"
        fi
    else
        fail "neither curl nor wget is installed"
    fi || { rm -f "$2"; return 1; }
}

sha256_of() {
    if have sha256sum; then
        sha256sum <"$1"
    elif have shasum; then
        shasum -a 256 <"$1"
    else
        openssl dgst -sha256 -r <"$1"
    fi | cut -d ' ' -f 1
}

check_version_text() {
    case "$1" in
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) fail "\"$1\" is not a version; expected something like 0.1.0" ;;
    esac
    case "$1" in *[!0-9A-Za-z.-]*) fail "\"$1\" is not a version; expected something like 0.1.0" ;; esac
}

# Succeeds when version $1 is older than version $2. The order is the one of
# semantic versioning: 0.1.0-rc.2 < 0.1.0-rc.10 < 0.1.0.
is_older() {
    awk -v a="$1" -v b="$2" '
        function compare_part(x, y) {
            if (x ~ /^[0-9]+$/ && y ~ /^[0-9]+$/) return (x + 0 < y + 0) ? -1 : (x + 0 > y + 0)
            if (x ~ /^[0-9]+$/) return -1
            if (y ~ /^[0-9]+$/) return 1
            return ((x "") < (y "")) ? -1 : ((x "") > (y ""))
        }
        function compare(x, y,    dx, dy, xs, ys, nx, ny, i, c) {
            dx = index(x, "-"); dy = index(y, "-")
            nx = split(dx ? substr(x, 1, dx - 1) : x, xs, ".")
            split(dy ? substr(y, 1, dy - 1) : y, ys, ".")
            for (i = 1; i <= nx; i++) if ((c = compare_part(xs[i], ys[i])) != 0) return c
            if (!dx || !dy) return dx ? -1 : (dy ? 1 : 0)
            nx = split(substr(x, dx + 1), xs, "."); ny = split(substr(y, dy + 1), ys, ".")
            for (i = 1; i <= nx && i <= ny; i++) if ((c = compare_part(xs[i], ys[i])) != 0) return c
            return nx < ny ? -1 : (nx > ny)
        }
        BEGIN { exit compare(a, b) < 0 ? 0 : 1 }'
}

# Prints the version of the program $1 (named $2), or nothing.
version_of() {
    [ -x "$1" ] || return 0
    answer=$("$1" --version 2>/dev/null </dev/null || true)
    case "$answer" in "$2 "[0-9]*) printf '%s\n' "${answer#"$2" }" ;; esac
}

# Checks who built the archive, when a tool that can do it is installed.
# The checksum alone comes from the same place as the archive: it finds a
# damaged download, not a forged release.
check_signature() {
    skipped="Only the checksum was checked: it finds a damaged download, not a forged release."
    if [ "$checksum_only" = yes ]; then
        say "Signature: not checked (--checksum-only). $skipped"
        return
    fi
    workflow=$repository/.github/workflows/release.yml
    advice="If you accept that, run this again with --checksum-only."
    if have gh && gh attestation verify --help 2>/dev/null | grep -q -e --bundle; then
        fetch "download/v$version/provenance.sigstore.json" "$work/provenance.sigstore.json" ||
            fail "release v$version has no build provenance (provenance.sigstore.json); every Latch release should" "$advice"
        gh attestation verify "$work/$archive" --bundle "$work/provenance.sigstore.json" \
            --repo "$repository" --signer-workflow "$workflow" --source-ref "refs/tags/v$version" \
            >"$work/verify.log" 2>&1 || {
            cat "$work/verify.log" >&2
            fail "gh could not confirm that $repository built $archive; nothing was installed" \
                "Without network access to Sigstore this fails too. $advice"
        }
        say "Signature: gh confirms that $archive was built by $workflow at v$version."
    elif have cosign && cosign verify-blob --help 2>/dev/null | grep -q -e --trusted-root; then
        fetch "download/v$version/SHA256SUMS.sigstore.json" "$work/SHA256SUMS.sigstore.json" ||
            fail "release v$version has no signature (SHA256SUMS.sigstore.json); every Latch release should" "$advice"
        # cosign 2 must be told about this bundle format; cosign 3 has no
        # other and no flag for it.
        new_format=""
        if cosign verify-blob --help 2>/dev/null | grep -q -e --new-bundle-format; then
            new_format=--new-bundle-format
        fi
        cosign verify-blob $new_format --bundle "$work/SHA256SUMS.sigstore.json" \
            --certificate-identity "https://github.com/$workflow@refs/tags/v$version" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \
            "$work/SHA256SUMS" >"$work/verify.log" 2>&1 || {
            cat "$work/verify.log" >&2
            fail "cosign could not confirm that $repository signed SHA256SUMS; nothing was installed" \
                "Without network access to Sigstore this fails too. $advice"
        }
        say "Signature: cosign confirms that SHA256SUMS was signed by $workflow at v$version."
    else
        say "Signature: not checked, because neither gh nor cosign (a recent version) is installed."
        say "  $skipped"
    fi
}

shell_file() {
    case "${SHELL:-}" in
        */zsh) printf '%s\n' "${ZDOTDIR:-$HOME}/.zshrc" ;;
        */bash)
            # Terminal windows on macOS start login shells, which do not read
            # .bashrc.
            if [ "$(uname -s)" = Darwin ]; then
                printf '%s\n' "$HOME/.bash_profile"
            else
                printf '%s\n' "$HOME/.bashrc"
            fi
            ;;
        */fish) printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/latch.fish" ;;
        *) printf '%s\n' "$HOME/.profile" ;;
    esac
}

set_up_path() {
    start_up=$(shell_file)
    case "$start_up" in
        *.fish) line="set -gx PATH '$bin' \$PATH" ;;
        *) line="export PATH='$bin':\"\$PATH\"" ;;
    esac
    case "$bin" in
        *"'"* | *\\* | *:*)
            say "PATH: $bin cannot be written into a start-up file or PATH safely. Add it yourself."
            return
            ;;
    esac
    if [ "$modify_path" = yes ]; then
        if [ -f "$start_up" ] && grep -qxF "$line" "$start_up"; then
            say "PATH: $start_up already adds $bin."
        else
            mkdir -p "$(dirname "$start_up")"
            printf '\n# Added by the Latch installer.\n%s\n' "$line" >>"$start_up"
            say "PATH: added $bin in $start_up. Open a new terminal to use it."
        fi
        return
    fi
    case ":$PATH:" in
        *":$bin:"*)
            found=$(command -v latch || true)
            [ "$found" = "$bin/latch" ] || say "PATH: note that \`latch\` runs $found, which comes before $bin."
            ;;
        *)
            say "PATH: $bin is not on it. Add this line to $start_up, or run this again with --modify-path:"
            say "  $line"
            ;;
    esac
}

next_steps() {
    say ""
    say "Next:"
    say "  latchd        start the daemon"
    say "  latch init    connect your coding agent and pair a phone"
    say "To verify a download by hand, or to uninstall: docs/install.md in https://github.com/$repository"
}

main() {
    repository=${LATCH_REPOSITORY:-$default_repository}
    version=${LATCH_VERSION:-}
    prefix=""
    modify_path=no
    allow_downgrade=no
    checksum_only=no
    while [ $# -gt 0 ]; do
        case "$1" in
            --version | --prefix)
                [ $# -ge 2 ] && [ -n "$2" ] || fail "$1 needs a value"
                case "$1" in --version) version=$2 ;; --prefix) prefix=$2 ;; esac
                shift
                ;;
            --version=*) version=${1#*=} ;;
            --prefix=*)
                prefix=${1#*=}
                [ -n "$prefix" ] || fail "--prefix needs a value"
                ;;
            --modify-path) modify_path=yes ;;
            --allow-downgrade) allow_downgrade=yes ;;
            --checksum-only) checksum_only=yes ;;
            --help | -h) usage; exit 0 ;;
            *) fail "unknown option $1" "See --help." ;;
        esac
        shift
    done
    case "$repository" in
        */*/* | *[!0-9A-Za-z._/-]* | /* | */) fail "\"$repository\" is not a GitHub repository; expected owner/name" ;;
        */*) ;;
        *) fail "\"$repository\" is not a GitHub repository; expected owner/name" ;;
    esac
    base=${LATCH_BASE_URL:-https://github.com/$repository/releases}
    [ -z "${LATCH_BASE_URL:-}" ] || say "Testing: downloading from $base (LATCH_BASE_URL)."
    [ -n "${HOME:-}" ] || fail "HOME is not set"
    if [ -z "$prefix" ]; then
        prefix=$HOME/.latch
        private_prefix=yes
    else
        private_prefix=no
        case "$prefix" in /*) ;; *) prefix=$(pwd)/$prefix ;; esac
    fi
    bin=$prefix/bin
    for program in latch latchd; do
        [ ! -d "$bin/$program" ] || fail "$bin/$program is a directory"
    done

    detect_target
    have sha256sum || have shasum || have openssl ||
        fail "cannot check a download: none of sha256sum, shasum and openssl is installed"

    trap clean_up EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    work=$(mktemp -d "${TMPDIR:-/tmp}/latch-install.XXXXXX")

    # The checksums file also says which version is the latest one, so there
    # is no request to GitHub's API and its rate limit.
    if [ -n "$version" ]; then
        version=${version#v}
        check_version_text "$version"
        sums_path=download/v$version/SHA256SUMS
    else
        sums_path=latest/download/SHA256SUMS
    fi
    fetch "$sums_path" "$work/SHA256SUMS" ||
        fail "cannot download $base/$sums_path" \
            "Either there is no network, or there is no such release. Pre-releases are not \"latest\": name one with --version."
    if [ -z "$version" ]; then
        version=$(sed -n "s/^[0-9a-f]\{64\} [ *]latch-v\([0-9][0-9A-Za-z.-]*\)-$target\.tar\.gz\$/\1/p" "$work/SHA256SUMS")
        [ -n "$version" ] || fail "the latest release has no build for $target"
        check_version_text "$version"
    fi
    archive=latch-v$version-$target.tar.gz
    expected=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$work/SHA256SUMS")
    [ -n "$expected" ] || fail "release v$version has no build for $target"
    case "$expected" in *[!0-9a-f]*) expected=bad ;; esac
    [ ${#expected} -eq 64 ] || fail "SHA256SUMS of release v$version is damaged: no single checksum for $archive"

    installed=$(version_of "$bin/latch" latch)
    if [ -n "$installed" ]; then
        if [ "$installed" = "$version" ] && [ "$(version_of "$bin/latchd" latchd)" = "$version" ]; then
            say "Latch $version is already installed in $bin."
            set_up_path
            next_steps
            return
        fi
        if [ "$allow_downgrade" = no ] && is_older "$version" "$installed"; then
            fail "Latch $installed is installed, which is newer than $version; nothing was changed" \
                "To replace it with the older version, run this again with --allow-downgrade."
        fi
    fi

    say "Downloading Latch $version for $target."
    fetch "download/v$version/$archive" "$work/$archive" ||
        fail "cannot download $base/download/v$version/$archive; nothing was changed"
    actual=$(sha256_of "$work/$archive")
    if [ "$actual" != "$expected" ]; then
        fail "the checksum of $archive is wrong; nothing was changed" "expected $expected" "got      $actual"
    fi
    say "Checksum: $actual matches SHA256SUMS."
    check_signature

    mkdir "$work/unpacked"
    tar -xzof "$work/$archive" -C "$work/unpacked" || fail "cannot unpack $archive; nothing was changed"
    top=$work/unpacked/latch-v$version-$target

    # The data directory is for this user only; latchd insists on it too.
    if [ "$private_prefix" = yes ] && [ ! -e "$prefix" ]; then
        (umask 077 && mkdir "$prefix")
    fi
    mkdir -p "$bin"
    # Copied next to the final place first: a rename inside one directory is
    # one step, and it works while the old program is running.
    staged_latch=$bin/.latch.new.$$
    staged_latchd=$bin/.latchd.new.$$
    for program in latch latchd; do
        [ -f "$top/$program" ] && [ ! -h "$top/$program" ] || fail "$archive does not hold $program; nothing was changed"
        cp "$top/$program" "$bin/.$program.new.$$"
        chmod 755 "$bin/.$program.new.$$"
        if [ "$(version_of "$bin/.$program.new.$$" "$program")" != "$version" ]; then
            "$bin/.$program.new.$$" --version >&2 </dev/null || true
            fail "the downloaded $program does not run on this machine; nothing was changed"
        fi
    done
    mv -f "$staged_latchd" "$bin/latchd"
    staged_latchd=""
    mv -f "$staged_latch" "$bin/latch"
    staged_latch=""
    if [ -n "$installed" ]; then
        say "Replaced Latch $installed with $version in $bin."
        say "If latchd is running, it is still the old version. Stop it and start it again; see"
        say "\"Upgrade\" in docs/install.md."
    else
        say "Installed latch and latchd $version in $bin."
    fi
    set_up_path
    next_steps
}

main "$@"
