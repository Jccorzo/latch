#!/bin/sh
# rondun cloud hook. Written by `rondun connect --cloud`; the next connect replaces edits
# and `rondun disconnect --cloud` removes it.
#
# The repository's hook files call it with rondun's own arguments:
#   sh .rondun/cloud/hook.sh hook <event> --agent <tool>
#
# On a laptop it does nothing: the person's own hooks already record the session there, so no
# event is counted twice. In a cloud sandbox (the install step ran here, or the cloud says so
# with CLAUDE_CODE_REMOTE=true or RONDUN_CLOUD) it runs rondun, installing it first when
# no install step ran. On any failure it exits 0 and the tool goes on.
#
# The team server's address, for the project files: RONDUN_SERVER when the sandbox sets it,
# else the one `connect --cloud` was given.
SERVER_URL='https://api.rondun.com'

# Ends with nothing to say, so the tool goes on. Grok Build's desktop app blocks a `preToolUse`
# whose output isn't JSON, so its events (`hook <event> --agent cursor`) get the answers
# `rondun hook` gives when it has nothing to say; every other call prints nothing.
quiet() {
  if [ "${1:-}" = hook ] && [ "${4:-}" = cursor ]; then
    case ${2:-} in
    preToolUse) printf '%s' '{"permission":"allow"}' ;;
    beforeSubmitPrompt) printf '%s' '{"continue":true}' ;;
    sessionStart | sessionEnd | postToolUse | afterShellExecution | afterFileEdit | stop)
      printf '%s' '{}'
      ;;
    esac
  fi
  exit 0
}

home="${RONDUN_HOME:-$HOME/.rondun}"
if [ ! -f "$home/cloud/installed" ] && [ "${CLAUDE_CODE_REMOTE:-}" != true ] &&
  [ -z "${RONDUN_CLOUD:-}" ]; then
  quiet "$@"
fi
case $SERVER_URL in @*) SERVER_URL="" ;; esac
if [ -z "${RONDUN_SERVER:-}" ] && [ -n "$SERVER_URL" ]; then
  RONDUN_SERVER=$SERVER_URL
  export RONDUN_SERVER
fi
bin="$home/bin/rondun"
if [ ! -f "$home/cloud/installed" ] || [ ! -x "$bin" ]; then
  # Not on stdin, which holds the tool's event, and not on stdout, which the tool reads.
  sh "$(dirname "$0")/install.sh" </dev/null >&2 || quiet "$@"
fi
[ -x "$bin" ] || quiet "$@"
exec "$bin" "$@"
