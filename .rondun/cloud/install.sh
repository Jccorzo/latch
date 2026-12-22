#!/bin/sh
# rondun cloud install. Written by `rondun connect --cloud`; the next connect replaces
# edits and `rondun disconnect --cloud` removes it.
#
# Installs the rondun command in a Linux cloud sandbox, as the cloud's setup step or at the
# first hook:
#   sh .rondun/cloud/install.sh
#
# 1. Linux only, x86_64 or arm64; anything else does nothing.
# 2. The version: the one pinned below, with its SHA-256 pinned too, while the team's server
#    still accepts it. When the server says it is too old, the newest release, and then every
#    copy of its SHA256SUMS that answers (the product's domain, GitHub Releases) must agree.
#    The server never keeps old clients working, so a fixed old pin would break every sandbox
#    at its next release. Run `rondun connect --cloud <tool>` again to pin the new version.
# 3. Download, check the SHA-256, and rename into place: ~/.rondun/cloud/<version>/rondun,
#    with ~/.rondun/bin/rondun pointing at it, and ~/.rondun/cloud/installed written
#    last. A half download is never run.
# 4. On any failure it says why on stderr and exits 0, so the tool keeps working; the session
#    then shows as "seen on GitHub" only.
#
# Needs sh, curl or wget, tar with gzip, and sha256sum. No Node, Bun, Python or Rust.

PIN_VERSION=''
PIN_SHA256_X86_64=''
PIN_SHA256_AARCH64=''
SERVER_URL='https://api.rondun.com'
DOWNLOAD_BASE="${RONDUN_DOWNLOAD_BASE:-https://rondun.com}"
GITHUB_REPOSITORY="${RONDUN_GITHUB_REPOSITORY-rondun/rondun}"

say() { printf 'rondun cloud install: %s\n' "$*" >&2; }

fetch() { # url file [seconds]
  proto='=https'
  case $1 in http://127.0.0.1[:/]*|http://localhost[:/]*) proto='=http,https' ;; esac
  if command -v curl >/dev/null 2>&1; then
    curl --proto "$proto" -fsSL --connect-timeout 5 --max-time "${3:-30}" -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T "${3:-30}" -O "$2" "$1"
  else
    say "needs curl or wget"; return 1
  fi
}

ver_ge() { # a b: whether version a >= version b
  a=$1 b=$2
  for _ in 1 2 3; do
    x=${a%%.*} y=${b%%.*}
    [ "$x" -gt "$y" ] && return 0
    [ "$x" -lt "$y" ] && return 1
    a=${a#*.} b=${b#*.}
  done
  return 0
}

is_version() {
  case $1 in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
  [ "$(printf '%s' "$1" | tr -cd . | wc -c | tr -d ' ')" = 2 ]
}

sum_line() { # sums-file archive
  awk -v f="$2" '$2 == f || $2 == "*" f || $2 == "./" f { print $1; exit }' "$1"
}

main() {
  [ "$(uname -s)" = Linux ] || { say "only for Linux cloud sandboxes"; return 0; }
  case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 pinned_sum=$PIN_SHA256_X86_64 ;;
    aarch64|arm64) arch=aarch64 pinned_sum=$PIN_SHA256_AARCH64 ;;
    *) say "no build for $(uname -m)"; return 0 ;;
  esac
  archive="rondun-$arch-unknown-linux-musl.tar.gz"
  case $PIN_VERSION in @*) PIN_VERSION="" ;; esac
  case $pinned_sum in @*) pinned_sum="" ;; esac
  case $SERVER_URL in @*) SERVER_URL="" ;; esac
  case $DOWNLOAD_BASE in @*|*.invalid|*.invalid/*) DOWNLOAD_BASE="" ;; esac
  case $GITHUB_REPOSITORY in @*) GITHUB_REPOSITORY="" ;; esac
  DOWNLOAD_BASE=${DOWNLOAD_BASE%/}
  home="${RONDUN_HOME:-$HOME/.rondun}"

  tmp=$(mktemp -d) || return 1
  trap 'rm -rf "$tmp"' EXIT

  # The lowest version the team's server accepts, when it answers.
  minimum=""
  if [ -n "$SERVER_URL" ] && fetch "${SERVER_URL%/}/v0/version" "$tmp/version" 5 2>/dev/null; then
    minimum=$(sed -n 's/.*"minimum_client_version"[[:space:]]*:[[:space:]]*"\([0-9.]*\)".*/\1/p' "$tmp/version")
    is_version "$minimum" || minimum=""
  fi

  # Each place: the folder of a version, with VERSION in it, and its newest-version file.
  folders="" latests=""
  if [ -n "$DOWNLOAD_BASE" ]; then
    folders="$DOWNLOAD_BASE/download/VERSION" latests="$DOWNLOAD_BASE/download/latest"
  fi
  if [ -n "$GITHUB_REPOSITORY" ]; then
    folders="$folders https://github.com/$GITHUB_REPOSITORY/releases/download/vVERSION"
    latests="$latests https://github.com/$GITHUB_REPOSITORY/releases/latest/download/latest"
  fi

  version="" expected=""
  if [ -n "$PIN_VERSION" ] && [ -n "$pinned_sum" ] &&
    { [ -z "$minimum" ] || ver_ge "$PIN_VERSION" "$minimum"; }; then
    version=$PIN_VERSION expected=$pinned_sum
  else
    for url in $latests; do
      if fetch "$url" "$tmp/latest" 10 2>/dev/null; then
        candidate=$(tr -d ' \r\n' < "$tmp/latest")
        if is_version "$candidate"; then version=$candidate; break; fi
      fi
    done
    [ -n "$version" ] || { say "no place says which version is the newest"; return 0; }
    if [ -n "$minimum" ] && ! ver_ge "$version" "$minimum"; then
      say "the newest release, $version, is older than the server's minimum, $minimum"; return 0
    fi
    # Every copy of SHA256SUMS that answers must give the same line.
    n=0
    for folder in $folders; do
      url=$(printf '%s' "$folder" | sed "s/VERSION/$version/")
      n=$((n + 1))
      fetch "$url/SHA256SUMS" "$tmp/sums$n" 15 2>/dev/null || continue
      line=$(sum_line "$tmp/sums$n" "$archive")
      [ -n "$line" ] || continue
      if [ -z "$expected" ]; then expected=$line
      elif [ "$expected" != "$line" ]; then
        say "the download places disagree about $archive's SHA-256; nothing was installed"; return 0
      fi
    done
    [ -n "$expected" ] || { say "no SHA256SUMS for $version"; return 0; }
    [ -z "$PIN_VERSION" ] || say "the pinned $PIN_VERSION is older than the server accepts; installing $version. Run \`rondun connect --cloud <tool>\` to pin it."
  fi

  dir="$home/cloud/$version"
  if [ ! -x "$dir/rondun" ]; then
    got=""
    for folder in $folders; do
      url=$(printf '%s' "$folder" | sed "s/VERSION/$version/")
      fetch "$url/$archive" "$tmp/$archive" 60 2>/dev/null || continue
      actual=$(sha256sum "$tmp/$archive" | cut -d' ' -f1)
      if [ "$actual" = "$expected" ]; then got=$url; break; fi
      say "$archive from $url doesn't match its SHA-256; refused"
    done
    [ -n "$got" ] || { say "couldn't download rondun $version"; return 0; }
    mkdir -p "$tmp/x" "$dir" || return 1
    tar -xzf "$tmp/$archive" -C "$tmp/x" || return 1
    binary=$(find "$tmp/x" -type f -name rondun | head -n 1)
    [ -n "$binary" ] || { say "$archive holds no rondun"; return 0; }
    cp "$binary" "$dir/.rondun.part.$$" && chmod 755 "$dir/.rondun.part.$$" &&
      mv -f "$dir/.rondun.part.$$" "$dir/rondun" || return 1
  fi
  "$dir/rondun" --version >/dev/null 2>&1 || { say "rondun $version doesn't run here"; return 0; }

  # The command's fixed place, then the mark that the install step ran here.
  mkdir -p "$home/bin" || return 1
  ln -s "$dir/rondun" "$home/bin/.rondun.link.$$" &&
    mv -f "$home/bin/.rondun.link.$$" "$home/bin/rondun" || return 1
  printf '%s\n' "$version" > "$home/cloud/.installed.$$" &&
    mv -f "$home/cloud/.installed.$$" "$home/cloud/installed" || return 1
  say "rondun $version is ready"
}

main || say "failed; the tool goes on without rondun"
exit 0
