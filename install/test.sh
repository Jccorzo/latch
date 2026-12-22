#!/usr/bin/env bash
# Tests install.sh against made-up releases on a local HTTP server.
#
#   install/test.sh [shell ...]        (default: every one of dash, bash and
#                                       busybox that is installed)
#
# Needs python3 and curl. Everything happens in a temporary directory with its
# own HOME; nothing outside it is touched. The programs in the releases are
# small shell scripts that answer `--version`. To install a real build, see
# "Testing" in docs/releasing.md.

# shellcheck disable=SC2012,SC2016 # names here are known; stand-ins expand later

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d "${TMPDIR:-/tmp}/latch-install-test.XXXXXX")
server_pid=""
finish() {
    [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true
    rm -rf "$root"
}
trap finish EXIT

# --- the releases -----------------------------------------------------------

www=$root/www
targets="x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-gnu aarch64-apple-darwin x86_64-apple-darwin"

make_release() { # version
    local version=$1 dir=$www/download/v$1 target name program
    mkdir -p "$dir"
    for target in $targets; do
        name=latch-v$version-$target
        mkdir -p "$root/build/$name"
        for program in latch latchd; do
            printf '#!/bin/sh\n# %s\necho "%s %s"\n' "$target" "$program" "$version" >"$root/build/$name/$program"
            chmod 755 "$root/build/$name/$program"
        done
        tar -czf "$dir/$name.tar.gz" -C "$root/build" "$name"
    done
    echo "a provenance file" >"$dir/provenance.sigstore.json"
    echo "a signature file" >"$dir/SHA256SUMS.sigstore.json"
    (cd "$dir" && sha256sum latch-*.tar.gz >SHA256SUMS)
}
make_release 0.9.0
make_release 0.10.0
make_release 0.10.0-rc.1
mkdir -p "$www/latest"
ln -s ../download/v0.10.0 "$www/latest/download"

# Damaged in different ways.
make_release 1.0.0
echo x >>"$www/download/v1.0.0/latch-v1.0.0-x86_64-unknown-linux-gnu.tar.gz"
make_release 1.0.1 # listed, but the file is not there
rm "$www/download/v1.0.1/latch-v1.0.1-x86_64-unknown-linux-gnu.tar.gz"
make_release 1.0.2 # not listed
sed -i.bak '/x86_64-unknown-linux-gnu/d' "$www/download/v1.0.2/SHA256SUMS"
make_release 1.0.3 # the server closes the connection half way
make_release 1.0.4 # does not run here
name=latch-v1.0.4-x86_64-unknown-linux-gnu
printf '#!/bin/sh\necho "no such library" >&2\nexit 127\n' >"$root/build/$name/latchd"
tar -czf "$www/download/v1.0.4/$name.tar.gz" -C "$root/build" "$name"
(cd "$www/download/v1.0.4" && sha256sum latch-*.tar.gz >SHA256SUMS)
make_release 1.0.5 # no provenance and no signature
rm "$www"/download/v1.0.5/*.sigstore.json

cat >"$root/server.py" <<'PY'
import functools, http.server, sys

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if "/download/v1.0.3/latch-" in self.path:
            # Announces 100000 bytes, sends 500, and closes.
            self.send_response(200)
            self.send_header("Content-Length", "100000")
            self.end_headers()
            self.wfile.write(b"x" * 500)
            self.close_connection = True
        else:
            super().do_GET()
    def log_message(self, *args):
        pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=sys.argv[1]))
print(server.server_port, flush=True)
server.serve_forever()
PY
python3 "$root/server.py" "$www" >"$root/port" &
server_pid=$!
for _ in $(seq 100); do [ -s "$root/port" ] && break; sleep 0.1; done
url=http://127.0.0.1:$(cat "$root/port")

# --- helpers ----------------------------------------------------------------

# A PATH with only what the script may need, so that a gh or cosign on this
# machine changes nothing. Tests put stand-ins into $fake. Each tool is a
# wrapper that runs it with the PATH of this script, as it would run anywhere
# else.
tools=$root/tools
mkdir -p "$tools"
for tool in awk cat chmod cp curl cut dirname grep mkdir mktemp mv openssl rm sed sha256sum tar tr wget; do
    if command -v "$tool" >/dev/null; then
        printf '#!/bin/sh\nPATH=%q\nexport PATH\nexec %s "$@"\n' "$PATH" "$tool" >"$tools/$tool"
        chmod 755 "$tools/$tool"
    fi
done

passed=0
shell=""
begin() { # name: a fresh HOME and fresh stand-ins
    test_name=$1
    home=$(mktemp -d "$root/home.XXXXXX")
    fake=$(mktemp -d "$root/fake.XXXXXX")
    log=$root/log
    login_shell=/bin/bash
    platform Linux x86_64 "glibc 2.39"
}
platform() { # system, machine, glibc
    stand_in uname "case \"\$1\" in -s) echo '$1' ;; -m) echo '$2' ;; esac"
    stand_in getconf "case \"\$1\" in LONG_BIT) echo 64 ;; *) [ -n '$3' ] && echo '$3' ;; esac"
}
stand_in() { # name, body
    printf '#!/bin/sh\n%s\n' "$2" >"$fake/$1"
    chmod 755 "$fake/$1"
}
install() { # options...
    # shellcheck disable=SC2086 # $shell may be two words
    env -i HOME="$home" PATH="$fake:$tools" TMPDIR="$home" SHELL="$login_shell" LATCH_BASE_URL="$url" \
        ${LATCH_VERSION:+LATCH_VERSION="$LATCH_VERSION"} $shell "$here/install.sh" "$@" >"$log" 2>&1
}
die() {
    echo "FAILED ($shell): $test_name: $1" >&2
    sed 's/^/    /' "$log" >&2
    exit 1
}
works() { install "$@" || die "expected success"; }
refuses() { # text, options...
    local text=$1
    shift
    if install "$@"; then die "expected a failure"; fi
    says "$text"
}
says() { grep -qF -- "$1" "$log" || die "the output does not say: $1"; }
installed() { # version, [directory]
    local dir=${2:-$home/.latch/bin} program
    for program in latch latchd; do
        [ "$("$dir/$program" --version)" = "$program $1" ] || die "$program $1 is not installed"
    done
    clean "$dir"
}
nothing_installed() { [ ! -e "$home/.latch" ] || die "something was left in ~/.latch"; clean; }
clean() { # [directory]: no temporary files, only the two programs
    [ -z "$(find "$home" -maxdepth 1 -name 'latch-install.*')" ] || die "the temporary directory was left behind"
    if [ -n "${1:-}" ]; then
        [ "$(ls -A "$1" | tr '\n' ' ')" = "latch latchd " ] || die "unexpected files: $(ls -A "$1")"
    fi
}
ok() { passed=$((passed + 1)); }

# --- the tests --------------------------------------------------------------

run_all() {
    begin "latest release"
    works
    installed 0.10.0
    says "Signature: not checked, because neither gh nor cosign"
    says "$home/.latch/bin is not on it"
    [ "$(stat -c %a "$home/.latch" 2>/dev/null || stat -f %Lp "$home/.latch")" = 700 ] || die ".latch is open to others"
    [ "$(ls -A "$home")" = .latch ] || die "something else was written to HOME: $(ls -A "$home")"
    ok

    test_name="run again"
    before=$(ls -li "$home/.latch/bin")
    works
    says "already installed"
    [ "$before" = "$(ls -li "$home/.latch/bin")" ] || die "the programs were replaced"
    ok

    test_name="repair a half installation"
    rm "$home/.latch/bin/latchd"
    works
    installed 0.10.0
    ok

    begin "upgrade, then refuse a downgrade, then allow it"
    works --version 0.9.0
    installed 0.9.0
    works
    says "Replaced Latch 0.9.0 with 0.10.0"
    installed 0.10.0
    refuses "newer than 0.9.0; nothing was changed" --version v0.9.0
    installed 0.10.0
    refuses "newer than 0.10.0-rc.1" --version 0.10.0-rc.1
    works --version 0.9.0 --allow-downgrade
    installed 0.9.0
    works --version 0.10.0-rc.1
    works
    installed 0.10.0
    ok

    begin "LATCH_VERSION and --prefix"
    LATCH_VERSION=0.9.0 works --prefix "$home/a b"
    installed 0.9.0 "$home/a b/bin"
    [ ! -e "$home/.latch" ] || die ".latch was written as well"
    ok

    begin "wrong checksum"
    refuses "checksum of latch-v1.0.0-x86_64-unknown-linux-gnu.tar.gz is wrong" --version 1.0.0
    nothing_installed
    ok

    begin "a failure keeps the installed version"
    works --version 0.9.0
    for version in 1.0.0 1.0.1 1.0.2 1.0.3 1.0.4; do
        refuses "" --version $version
        installed 0.9.0
    done
    ok

    begin "missing file"
    refuses "cannot download" --version 1.0.1
    nothing_installed
    refuses "release v1.0.2 has no build for x86_64-unknown-linux-gnu" --version 1.0.2
    nothing_installed
    refuses "no such release" --version 7.7.7
    nothing_installed
    ok

    begin "interrupted download"
    refuses "cannot download" --version 1.0.3
    nothing_installed
    ok

    begin "a program that does not run"
    refuses "the downloaded latchd does not run on this machine" --version 1.0.4
    [ -z "$(ls -A "$home/.latch/bin")" ] || die "files were left behind"
    ok

    begin "each platform gets its build"
    while IFS='|' read -r system machine glibc target; do
        platform "$system" "$machine" "$glibc"
        rm -rf "$home/.latch"
        works
        grep -q "^# $target\$" "$home/.latch/bin/latch" || die "$system $machine $glibc did not get $target"
    done <<END
Linux|x86_64|glibc 2.35|x86_64-unknown-linux-gnu
Linux|x86_64|glibc 2.34|x86_64-unknown-linux-musl
Linux|amd64||x86_64-unknown-linux-musl
Linux|aarch64|glibc 2.41|aarch64-unknown-linux-gnu
Linux|aarch64|glibc 3.0|aarch64-unknown-linux-gnu
Darwin|arm64||aarch64-apple-darwin
Darwin|x86_64||x86_64-apple-darwin
END
    stand_in sysctl "echo 1" # a shell under Rosetta
    rm -rf "$home/.latch"
    works
    grep -q "^# aarch64-apple-darwin\$" "$home/.latch/bin/latch" || die "Rosetta was not noticed"
    ok

    begin "unsupported platforms"
    platform Linux riscv64 "glibc 2.39"
    refuses "no Latch build for Linux on riscv64"
    platform Linux aarch64 ""
    refuses "needs glibc 2.35 or newer; this system has no glibc"
    platform FreeBSD x86_64 ""
    refuses "no Latch build for FreeBSD"
    platform MINGW64_NT-10.0 x86_64 ""
    refuses "does not support Windows yet"
    nothing_installed
    ok

    begin "--modify-path writes one line, once"
    works --modify-path
    works --modify-path
    [ "$(grep -c "$home/.latch/bin" "$home/.bashrc")" = 1 ] || die "not exactly one line in .bashrc"
    [ "$(HOME=$home PATH=$tools "$BASH" -c '. "$HOME/.bashrc"; command -v latch')" = "$home/.latch/bin/latch" ] ||
        die "the line does not work"
    login_shell=/usr/bin/zsh
    works --modify-path
    grep -q "$home/.latch/bin" "$home/.zshrc" || die "nothing in .zshrc"
    ok

    begin "bad options"
    refuses "unknown option" --sudo
    refuses "needs a value" --prefix
    refuses "is not a version" --version ../../evil
    refuses "is not a version" --version 'a.b.c'
    nothing_installed
    ok

    # The stand-ins record how they were called. That the real tools accept
    # these arguments is a separate check: see docs/releasing.md.
    begin "gh confirms, refuses, or has nothing to check"
    stand_in gh 'case "$*" in *--help) echo " --bundle " ;; *) echo "$@" >"$HOME/gh-args" ;; esac'
    works
    says "Signature: gh confirms"
    grep -qF -- "--repo Jccorzo/latch --signer-workflow Jccorzo/latch/.github/workflows/release.yml --source-ref refs/tags/v0.10.0" \
        "$home/gh-args" || die "gh was called with: $(cat "$home/gh-args")"
    rm -rf "$home/.latch"
    refuses "has no build provenance" --version 1.0.5
    nothing_installed
    stand_in gh 'case "$*" in *--help) echo " --bundle " ;; *) echo "bad signature"; exit 1 ;; esac'
    refuses "bad signature"
    nothing_installed
    works --checksum-only
    says "not checked (--checksum-only)"
    ok

    begin "cosign confirms or refuses"
    stand_in gh 'echo "unknown command" >&2; exit 1' # too old for attestations
    stand_in cosign 'case "$*" in *--help) echo " --trusted-root " ;; *) echo "$@" >"$HOME/cosign-args" ;; esac'
    works
    says "Signature: cosign confirms"
    grep -qF -- "--certificate-identity https://github.com/Jccorzo/latch/.github/workflows/release.yml@refs/tags/v0.10.0" \
        "$home/cosign-args" || die "cosign was called with: $(cat "$home/cosign-args")"
    rm -rf "$home/.latch"
    stand_in cosign 'case "$*" in *--help) echo " --trusted-root " ;; *) exit 1 ;; esac'
    refuses "cosign could not confirm"
    nothing_installed
    ok

    begin "without curl"
    if [ -e "$tools/wget" ]; then
        mv "$tools/curl" "$tools/curl.off"
        works
        installed 0.10.0
        rm -rf "$home/.latch"
        refuses "" --version 1.0.3
        nothing_installed
        mv "$tools/curl.off" "$tools/curl"
        ok
    else
        echo "  skipped: no wget"
    fi
}

begin "cut short"
shell=/bin/sh
head -c 9000 "$here/install.sh" >"$root/short.sh"
env -i HOME="$home" PATH="$fake:$tools" LATCH_BASE_URL="$url" /bin/sh "$root/short.sh" >"$log" 2>&1 || true
nothing_installed
ok

if [ $# -eq 0 ]; then
    for candidate in dash bash "busybox sh"; do
        # shellcheck disable=SC2086 # "busybox sh" is two words
        if command -v ${candidate%% *} >/dev/null; then set -- "$@" "$candidate"; fi
    done
fi
for wanted in "$@"; do
    # The full path: the tests run with their own PATH.
    # shellcheck disable=SC2086
    shell="$(command -v ${wanted%% *})"
    case "$wanted" in *" "*) shell="$shell ${wanted#* }" ;; esac
    passed_before=$passed
    run_all
    echo "$wanted: $((passed - passed_before)) tests passed"
done
echo "install.sh: all $passed tests passed"
