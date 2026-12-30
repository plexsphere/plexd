#!/usr/bin/env bash
# Desktop e2e test orchestration script.
#
# Runs plexd, its session helper and its screen agent the way a Node with a
# screen runs them: in an Ubuntu container with systemd and logind, where real
# sessions on seat0 hold the screen, an Xvfb or a headless GNOME Shell. The mock
# API is the control plane, and a viewer in a container of its own attaches
# through the mock's relay, receives the stream over WebRTC and decodes it.
#
# Usage: test.sh [phase...]
#
# Without arguments every phase runs, in the order of PHASES below:
#   - status: the desktop status report after a plain start, with
#     desktop_sessions_enabled: false and with tunnel.enabled: false
#   - opt-out: one turned_off row for an entry across repeated pulls, and
#     turned_off for an attach
#   - x11-picture: the colours of a window at their place, the pointer drawn in,
#     no frame in 5 s while nothing changes, and no candidate of loopback, the
#     mesh interface or docker0
#   - x11-notice: the notice window from the start of the stream to its end
#   - x11-input: typing with Shift, moving, clicking, scrolling, messages that
#     are dropped, and a held key released when the viewer leaves
#   - x11-clipboard: text both ways, none on attach, none over the size limit
#   - x11-resize: a resolution change without a new negotiation
#   - takeover: a second attach takes the stream over
#   - endings: expiry, idle timeout, revocation, a drained entry and the end of
#     plexd, each with its reason to the viewer and in the last row
#   - viewer-killed: the end of a stream whose viewer is killed, the release of
#     the key it held, and a new attach
#   - privileges: the agent's user, groups, command line and environment, and no
#     process left behind after the stream and after plexd is killed
#   - x11-greeter: the sign-in screen, and the switch to the user who signs in
#   - unreadable: each decline for a screen plexd cannot read
#   - approval: the question on X11 and every answer to it
#   - approval-switch: an approved stream ends when another user takes the seat
#   - gnome-session: GNOME Shell's picture, typing, clicking, text both ways, and
#     the card while the screen is locked
#   - gnome-approval: the question as a notification of GNOME Shell
#   - gnome-idle: the agent's CPU time while nothing changes
#   - relay: a viewer that gathers relay candidates alone streams through the
#     desktop relay of a stand-in bridge, under a default-deny mesh policy;
#     the row names the path relay and the bridge, and the node's mesh chains
#     hold the pinhole while the stream runs and not after
#   - relay-only: a token with direct_path_disabled offers the node's mesh
#     address alone; no bridge relays, and an offer the mock refuses twice,
#     decline no_path
#   - relay-no-path: with the stand-in bridge stopped no candidate pair
#     connects, and the node declines no_path and closes the pinhole it opened
#   - real: the Go tests that need an X server, a D-Bus daemon, GNOME or root
#   - journals: no piece of a session token or of a relay credential and no
#     crash in any journal; it needs a phase before it that attached
#
# The session phases follow the criteria of plexsphere/plexd#289 one by one,
# and the relay phases those of plexsphere/plexd#290.
#
# LOG_DIR is where the journals and logs of every container go before they are
# removed, whatever the result. A temporary directory is made when it is unset.
#
# The node container is privileged. What init.sh takes away from it before
# systemd starts keeps it off the host's screen, consoles and kernel settings.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
LOG_DIR="${LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/plexd-desktop-e2e.XXXXXX")}"
# Pieces of the session tokens the suite minted and of the relay credentials
# the node handed its viewers, which no journal and no process may show. They
# stay out of LOG_DIR, which CI uploads.
TOKENS=""

# Names of their own, and ports Docker picks, so that this suite runs beside the
# others.
NETWORK="plexd-e2e-desktop"
NODE="plexd-e2e-desktop-node"
MOCK="plexd-e2e-desktop-mock"
VIEWER="plexd-e2e-desktop-viewer"
# The viewer that is killed.
VICTIM="plexd-e2e-desktop-victim"
# The stand-in bridge of the relay phases, and their viewer, which gathers relay
# candidates alone.
BRIDGE="plexd-e2e-desktop-bridge"
RELAY_VIEWER="plexd-e2e-desktop-relay-viewer"
NODE_IMAGE="plexd-desktop-node:e2e"
PEERS_IMAGE="plexd-desktop-peers:e2e"
BRIDGE_IMAGE="plexd-desktop-bridge:e2e"

NODE_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3"
BOOTSTRAP_TOKEN="psb_test_e2eproject_node_e2ee2ee2ee2ee2ee2ee2e22"
# The fixture's peer at 10.99.0.2, which the stand-in bridge poses as.
RELAY_PEER="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"

PHASES="status opt-out x11-picture x11-notice x11-input x11-clipboard x11-resize
takeover endings viewer-killed privileges x11-greeter unreadable approval
approval-switch gnome-session gnome-approval gnome-idle new-x11 new-keep new-restart
new-endings new-refusals new-gnome new-privileges relay relay-only relay-no-path
real journals"

# The sentences of the screen agent.
NOTICE="This screen is being shared through plexsphere"
QUESTION="Share this screen?"

# The gated Go tests: the test binary, the user it runs as and the test. The
# tests of each binary in /opt/tests are exactly those that -test.list '_Real$'
# names, and the phase real fails for a list that differs and for a test that
# does not pass. The X11 tests run as root: TestPicture_Real starts an Xvfb as
# nobody with setpriv, a server that may not attach the memory of the user who
# runs the test.
REAL_TESTS="
seat alice TestWatcher_Real
screen alice TestNotifier_Real
pipewire alice TestPipeWire_Real
gnome alice TestGNOME_Real
x11 root TestConnect_Real
x11 root TestConnect_Depth_Real
x11 root TestPicture_Real
x11 root TestMonitors_Real
x11 root TestInput_Real
x11 root TestClipboard_Real
x11 root TestClipboard_SlowOwner_Real
x11 root TestNotice_Real
x11 root TestNotice_FollowsTheMonitor_Real
x11 root TestApprovalDialog_Real
x11 root TestApprovalDialog_Focus_Real
x11 root TestClose_HungServer_Real
tunnel root TestDesktopAgentCommand_Real
tunnel root TestStartDesktopUnit_Real
cmd alice TestDesktopAgentOpener_Notifier_Real
"

# The size of every X screen, and the window on it.
SCREEN_WIDTH=1600
SCREEN_HEIGHT=900

# --- Results and cleanup ---

PHASE="setup"
PASSED=0

# fail prints why and ends the script. Its message goes to stderr, so that it is
# seen when the caller runs in a command substitution.
fail() {
    echo "FAIL: [${PHASE}] $*" >&2
    exit 1
}

pass() { echo "  PASS: $*"; }

# collect_logs writes what each container knows to LOG_DIR. It runs on every way
# out, so none of its failures counts.
collect_logs() {
    mkdir -p "${LOG_DIR}"
    local container name
    for container in "${MOCK}" "${VIEWER}" "${VICTIM}" "${RELAY_VIEWER}" "${BRIDGE}" "${NODE}"; do
        docker logs "${container}" >"${LOG_DIR}/${container}.log" 2>&1 || true
    done
    {
        docker exec "${NODE}" journalctl --no-pager -o short-precise >"${LOG_DIR}/journal.log"
        docker exec "${NODE}" journalctl --no-pager -o short-precise -u plexd \
            -u 'plexd-session-helper@*' >"${LOG_DIR}/journal-plexd.log"
        # A new desktop logs under the identifier of its unit. PAM moved its
        # processes into the session's scope, so the unit's name finds few.
        docker exec "${NODE}" journalctl --no-pager -o short-precise -t plexd-desktop \
            >"${LOG_DIR}/journal-desktop.log"
        docker exec "${NODE}" sh -c \
            'loginctl list-sessions --no-pager; loginctl seat-status seat0 --no-pager; ls -la /run/plexd-desktops
             ps axfo pid,user,group,args' \
            >"${LOG_DIR}/sessions.log"
        docker exec "${NODE}" sh -c 'tail -n +1 /run/e2e/*.log' >"${LOG_DIR}/windows.log"
        for name in a b; do
            # The ready message of a relayed attach holds TURN credentials.
            curl -sf -m 5 "${VIEWER_URL:-}/${name}" | jq 'del(.ready.ice_servers[]?.credential)' >"${LOG_DIR}/viewer-${name}.json"
            curl -sf -m 5 "${VIEWER_URL:-}/${name}/picture" >"${LOG_DIR}/viewer-${name}.png"
        done
        docker exec "${BRIDGE}" wg show wg0 >"${LOG_DIR}/bridge-wg.log"
        # Only an image of this run reads the node's state, none that a pull
        # would bring.
        if docker image inspect "${BRIDGE_IMAGE}" >/dev/null; then
            node_netns wg show plexd0 >"${LOG_DIR}/node-wg.log"
            { mesh_chain input; mesh_chain output; } >"${LOG_DIR}/mesh-chains.log"
        fi
    } 2>/dev/null || true
    find "${LOG_DIR}" -type f -empty -delete 2>/dev/null || true
}

remove_containers() {
    docker rm -f "${NODE}" "${MOCK}" "${VIEWER}" "${VICTIM}" "${RELAY_VIEWER}" "${BRIDGE}" >/dev/null 2>&1 || true
    docker network rm "${NETWORK}" >/dev/null 2>&1 || true
}

cleanup() {
    local rc=$?
    trap - ERR
    set +e
    collect_logs
    if [ "${PASSED}" -ne 1 ]; then
        echo "--- The last lines of plexd and its helper ---"
        tail -n 60 "${LOG_DIR}/journal-plexd.log" 2>/dev/null
        echo "--- The viewer ---"
        tail -n 20 "${LOG_DIR}/${VIEWER}.log" 2>/dev/null
        if [ -s "${LOG_DIR}/${BRIDGE}.log" ]; then
            echo "--- The stand-in bridge ---"
            tail -n 20 "${LOG_DIR}/${BRIDGE}.log"
        fi
        [ "${rc}" -ne 0 ] || rc=1
    fi
    echo "Logs: ${LOG_DIR}"
    remove_containers
    [ -z "${TOKENS}" ] || rm -f "${TOKENS}"
    exit "${rc}"
}

# poll <seconds> <command...> runs the command until it succeeds, and fails when
# it did not in that time.
poll() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@"; do
        [ "${SECONDS}" -lt "${deadline}" ] || return 1
        sleep 0.2
    done
}

# wait_until <seconds> <what> <command...> polls, and ends the script when what
# was to happen did not.
wait_until() {
    local limit=$1 what=$2
    shift 2
    poll "${limit}" "$@" || fail "${what}: not within ${limit}s"
}

# stays <seconds> <what> <command...> fails when the command fails once in that
# time.
stays() {
    local limit=$1 what=$2 deadline
    shift 2
    deadline=$((SECONDS + limit))
    while [ "${SECONDS}" -lt "${deadline}" ]; do
        "$@" || fail "${what}: not any more"
        sleep 0.5
    done
}

# --- The mock API ---

# mock <method> <path> [body] makes one request and prints the answer. It fails
# for a status other than 2xx.
mock() {
    if [ $# -gt 2 ]; then
        curl -sS -f -m 15 -X "$1" -H "Content-Type: application/json" -d "$3" "${MOCK_URL}$2"
    else
        curl -sS -f -m 15 -X "$1" -H "Authorization: Bearer ${MOCK_BEARER:-}" "${MOCK_URL}$2"
    fi
}

counter() { mock GET /test/assertions | jq -er ".$1"; }

counter_above() { [ "$(counter "$1")" -gt "$2" ]; }

# nudge publishes an event that makes plexd pull.
nudge() {
    NUDGES=$((${NUDGES:-0} + 1))
    mock POST /test/inject-event "$(jq -cn --arg id "evt-desktop-nudge-${NUDGES}" --arg node "${NODE_ID}" \
        '{id: $id, type: "node_state_updated", scope: "node", payload: {node_id: $node}}')" >/dev/null \
        || fail "could not publish node_state_updated"
}

# session_entry <id> [filter] prints the entry of a desktop session that lives
# for ten minutes. The jq filter changes it.
session_entry() {
    jq -cn --arg id "$1" '{
        session_id: $id, jti: $id, kind: "desktop",
        target: {desktop: {mode: "current_screen"}},
        expires_at: (now + 600 | floor | todate), idle_timeout_seconds: 900
    } | '"${2:-.}"
}

# configure_sessions <entries> puts the JSON array into the sessions block of the
# pull and has plexd pull.
configure_sessions() {
    local state
    state=$(mock GET "/v1/nodes/${NODE_ID}/state" | jq -c --argjson entries "$1" '.sessions = $entries') \
        || fail "could not read the state of the mock"
    mock POST /test/configure-state "${state}" >/dev/null || fail "the mock refused the state with the sessions $1"
    nudge
}

# open_session <id> [filter] makes that session the only one, and waits until
# plexd serves it.
open_session() {
    local entry
    entry=$(session_entry "$@") || fail "could not render the entry of $1"
    configure_sessions "[${entry}]"
    wait_until 30 "plexd posts session_started for $1" has_rows "$1" "session_started"
}

# rows <session> prints the session's rows but the session_active ones, each as
# its phase with the decline reason or the end reason in parentheses. A row the
# mock refused has its status in front.
rows() {
    mock GET "/test/session-rows/$1" | jq -r '[.[] | select(.body.desktop.phase != "session_active") |
        (if .status == 204 then "" else "\(.status):" end) + (.body.desktop |
        .phase + ((.decline_reason // .terminated_by) as $r | if $r then "(\($r))" else "" end))] | join(" ")'
}

has_rows() { [ "$(rows "$1")" = "$2" ]; }

expect_rows() {
    poll "${3:-15}" has_rows "$1" "$2" || fail "the rows of $1 are '$(rows "$1")', want '$2'"
    pass "the rows of $1: $2"
}

# mint_token <session> [approval] [user] prints a session token, and notes
# pieces of it in TOKENS for the searches: every 24 characters of its claims and
# of its signature, the parts that differ from token to token. Whatever shows 47
# characters of either in a row holds one of them. A token that names a user is
# one of the mode new_desktop, which starts a desktop for that user; any other is
# one of the mode current_screen. With DIRECT_PATH_DISABLED=true the token turns
# the direct path off, so the stream has the relayed path alone. With
# SUPERUSER_DENIED=true it denies the superuser, which the mock signs for a new
# desktop alone.
mint_token() {
    local token part i
    token=$(mock POST /test/session-token "$(jq -cn --arg id "$1" --argjson approval "${2:-false}" --arg user "${3:-}" \
        --argjson relayed "${DIRECT_PATH_DISABLED:-false}" --argjson denied "${SUPERUSER_DENIED:-false}" \
        '{session_id: $id, kind: "desktop", ttl_seconds: 600} +
         if $user == "" then {mode: "current_screen"} else {mode: "new_desktop", user: $user} end +
         if $approval then {approval_required: true} else {} end +
         if $relayed then {direct_path_disabled: true} else {} end +
         if $denied then {superuser_denied: true} else {} end')" | jq -er .token) || return 1
    for part in "$(cut -d. -f2 <<<"${token}")" "${token##*.}"; do
        for ((i = 0; i + 24 <= ${#part}; i += 24)); do
            echo "${part:i:24}"
        done
    done >>"${TOKENS}"
    echo "${token}"
}

# --- The viewer ---

# attach <stream> <session> [approval] [user] attaches the viewer under the name
# of the stream, to a new desktop of the user when it names one. VIEWER_URL says
# which viewer.
attach() {
    local name=$1 session=$2 token port
    token=$(mint_token "${session}" "${3:-false}" "${4:-}") || fail "could not mint a token for ${session}"
    port=$(mock POST /test/session-connect "{\"session_id\": \"${session}\"}" | jq -er .port) \
        || fail "the mock opened no relay for ${session}"
    jq -cn --arg address "mock-api:${port}" --arg token "${token}" '{address: $address, token: $token}' |
        curl -sS -f -m 5 -X POST --data-binary @- "${VIEWER_URL}/${name}" || fail "the viewer refused to attach"
}

# stream <name> <filter> prints a part of the viewer's report.
stream() { curl -sS -f -m 5 "${VIEWER_URL}/$1" | jq -r "$2"; }

# stream_is <name> <filter> succeeds when the filter yields true.
stream_is() { [ "$(stream "$1" "$2")" = "true" ]; }

# wait_stream <name> <state> waits for a state of the attach, and fails at once
# when it ended up in another.
wait_stream() {
    local deadline=$((SECONDS + ${3:-40})) state
    while state=$(stream "$1" .state) && [ "${state}" != "$2" ]; do
        case "${state}" in
            negotiating) ;;
            connected) [ "$2" != "negotiating" ] || break ;;
            *) fail "the attach $1 is ${state}, want $2: $(stream "$1" 'del(.ready, .candidates) | tojson')" ;;
        esac
        if [ "${SECONDS}" -ge "${deadline}" ]; then
            fail "the attach $1 is still ${state}, want $2"
        fi
        sleep 0.2
    done
    [ "${state}" = "$2" ] || fail "the viewer gives no report about $1"
}

# watch <stream> <session> [user] attaches and waits for the first picture, of a
# new desktop of the user when it names one.
watch() {
    attach "$1" "$2" false "${3:-}"
    wait_stream "$1" connected
    wait_until 15 "the viewer decodes a picture" stream_is "$1" ".frames > 0"
}

# leave <stream> closes the viewer's end.
leave() { curl -sS -f -m 10 -X DELETE "${VIEWER_URL}/$1" || fail "the viewer could not close $1"; }

# colour <stream> <x> <y> prints the colour of the picture at a place.
colour() { curl -sS -f -m 5 "${VIEWER_URL}/$1/pixel?x=$2&y=$3"; }

# shows <stream> <x> <y> <rrggbb> succeeds when the picture has that colour at
# that place, up to what the codec changes.
shows() {
    local got want=$4 i difference
    got=$(colour "$1" "$2" "$3") || return 1
    for i in 0 2 4; do
        difference=$((16#${got:i+1:2} - 16#${want:i:2}))
        [ "${difference#-}" -le 40 ] || return 1
    done
}

expect_colour() {
    poll 10 shows "$@" || fail "the picture of $1 is $(colour "$1" "$2" "$3") at $2,$3, want about #$4"
}

# input <stream> sends the lines of stdin on the input channel.
input() { curl -sS -f -m 5 -X POST --data-binary @- "${VIEWER_URL}/$1/input" || fail "the viewer could not send input"; }

# key <stream> <code> <pressed> presses or releases one key.
key() { echo "{\"type\":\"key\",\"code\":\"$2\",\"pressed\":$3}" | input "$1"; }

# keys <stream> <key...> strikes keys one after the other. ShiftLeft+KeyA holds
# the first one while the second is struck.
keys() {
    local stream=$1 chord held
    shift
    for chord in "$@"; do
        held=""
        case "${chord}" in *+*) held=${chord%%+*} ;; esac
        chord=${chord#*+}
        [ -z "${held}" ] || echo "{\"type\":\"key\",\"code\":\"${held}\",\"pressed\":true}"
        echo "{\"type\":\"key\",\"code\":\"${chord}\",\"pressed\":true}"
        echo "{\"type\":\"key\",\"code\":\"${chord}\",\"pressed\":false}"
        [ -z "${held}" ] || echo "{\"type\":\"key\",\"code\":\"${held}\",\"pressed\":false}"
    done | input "${stream}"
}

# The keys of "Hallo Welt" on the US keyboard of the test screens.
HALLO="ShiftLeft+KeyH KeyA KeyL KeyL KeyO Space ShiftLeft+KeyW KeyE KeyL KeyT"

# point <stream> <x> <y> moves the pointer to a place of the picture.
point() {
    local size
    size=$(stream "$1" '"\(.width) \(.height)"')
    jq -cn --argjson x "$2" --argjson y "$3" --argjson w "${size% *}" --argjson h "${size#* }" \
        '{type: "pointer_move", x: (($x + 0.5) / $w), y: (($y + 0.5) / $h)}' | input "$1"
}

# click <stream> <button> presses and releases a button where the pointer is.
click() {
    printf '{"type":"pointer_button","button":%s,"pressed":%s}\n' "$2" true "$2" false | input "$1"
}

# --- The node ---

node() { docker exec "${NODE}" "$@"; }

# node_sh <script> [args...] runs a shell script in the node container.
node_sh() {
    local script=$1
    shift
    docker exec "${NODE}" bash -c "set -euo pipefail; ${script}" bash "$@"
}

# write_config [line...] writes the configuration with the lines as the tunnel
# block.
write_config() {
    local line tunnel=""
    for line in "$@"; do
        tunnel="${tunnel}  ${line}"$'\n'
    done
    docker exec -i "${NODE}" sh -c 'cat >/etc/plexd/config.yaml' <<EOF
# The journals are searched for the session tokens at the lowest level there is.
log_level: debug
api:
  base_url: http://mock-api:8080
registration:
  data_dir: /var/lib/plexd
  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
  resource_handle: e2e-desktop-node
node_api:
  data_dir: /var/lib/plexd
heartbeat:
  node_id: e2e-desktop-node
${tunnel:+tunnel:
${tunnel}}
EOF
}

# restart_plexd restarts plexd and waits for the status it reports. The unit
# allows five starts in a minute, which a fast host reaches.
restart_plexd() {
    local before
    before=$(counter desktop_status_count)
    node systemctl reset-failed plexd.service || fail "could not reset the start limit of plexd"
    node systemctl restart plexd.service || fail "plexd did not restart"
    wait_until 60 "plexd reports its desktop status after a restart" counter_above desktop_status_count "${before}"
}

expect_status() {
    local got
    got=$(mock GET /test/last-request/desktop-status | jq -cS .) || fail "the mock has no desktop status"
    [ "${got}" = "$1" ] || fail "plexd reported the status ${got}, want $1"
    pass "plexd reported ${got}"
}

# processes <name> succeeds when one of plexd's commands runs, such as
# desktop-agent.
processes() { node pgrep -f "^(/proc/self/exe|/usr/local/bin/plexd) $1" >/dev/null; }

nothing_left() { ! processes desktop-agent && ! processes session-helper; }

# --- The sessions on seat0 ---

# start_session <unit> <user> <type> <class> <desktop> <command...> starts a
# session of logind that holds the screen: a unit with a PAM session, as a
# display manager opens one. logind activates it, since the seat has no virtual
# consoles. Options of systemd-run may stand before the command.
start_session() {
    local unit=$1 user=$2 type=$3 class=$4 desktop=$5
    shift 5
    node systemd-run -q --unit="${unit}" --collect --uid="${user}" \
        -p PAMName=login -p RuntimeDirectory="${unit}" \
        -E XDG_SEAT=seat0 -E XDG_SESSION_TYPE="${type}" -E XDG_SESSION_CLASS="${class}" \
        -E XDG_SESSION_DESKTOP="${desktop}" "$@" || fail "could not start the session ${unit}"
    wait_until 20 "the session of ${unit} is the active one" is_active "${unit}"
}

# session_of <unit> prints logind's id of the session a unit holds: its process
# was moved into the session's scope.
session_of() {
    node_sh 'pid=$(systemctl show -P MainPID "$1.service"); [ "${pid}" != 0 ]
        scope=$(basename "$(cut -d: -f3 "/proc/${pid}/cgroup")")
        case "${scope}" in session-*.scope) scope=${scope#session-}; echo "${scope%.scope}" ;; *) exit 1 ;; esac' "$1" 2>/dev/null
}

active_session() {
    node busctl --json=short get-property org.freedesktop.login1 /org/freedesktop/login1/seat/seat0 \
        org.freedesktop.login1.Seat ActiveSession | jq -r '.data[0]'
}

is_active() {
    local id
    id=$(session_of "$1") && [ "$(active_session)" = "${id}" ]
}

activate() {
    local id
    id=$(session_of "$1") || fail "the unit $1 holds no session"
    node loginctl activate "${id}" || fail "could not activate the session of $1"
    wait_until 5 "the session of $1 is the active one" is_active "$1"
}

# stop_sessions ends every session on the seat.
stop_sessions() {
    local unit
    for unit in x11-alice x11-bob x11-greeter gnome-alice gnome-bob stand-in; do
        node systemctl stop "${unit}.service" 2>/dev/null || true
    done
    wait_until 10 "no session is active" no_session
}

no_session() { [ -z "$(active_session)" ]; }

# locked_hint <unit> <true|false> sets what the desktop of a session tells logind
# when its screen locks.
locked_hint() {
    local id path
    id=$(session_of "$1") || fail "the unit $1 holds no session"
    path=$(node busctl --json=short call org.freedesktop.login1 /org/freedesktop/login1 \
        org.freedesktop.login1.Manager GetSession s "${id}" | jq -er '.data[0]') || fail "logind knows no session ${id}"
    node busctl call org.freedesktop.login1 "${path}" org.freedesktop.login1.Session SetLockedHint b "$2" >/dev/null \
        || fail "could not set the LockedHint of $1"
}

# x11_display <unit> prints the display number of an X session.
x11_display() {
    case "$1" in
        x11-alice) echo 10 ;;
        x11-bob) echo 11 ;;
        x11-greeter) echo 12 ;;
    esac
}

# on_x11 <unit> <command...> runs a program on the display of an X session.
on_x11() {
    local unit=$1
    shift
    docker exec -e DISPLAY=":$(x11_display "${unit}")" -e XAUTHORITY="/run/${unit}/auth" "${NODE}" "$@"
}

x11_answers() { on_x11 "$1" xset q >/dev/null 2>&1; }

# start_x11 <unit> <user> <class> <geometry> starts an X session with a window in
# it, unless it runs already, and makes it the active one.
start_x11() {
    local unit=$1
    if is_active "${unit}"; then
        return
    elif session_of "${unit}" >/dev/null; then
        activate "${unit}"
        return
    fi
    # -noreset keeps the server's state when its last client leaves, as display
    # managers start it.
    start_session "${unit}" "$2" x11 "$3" e2e sh -c \
        'xauth -q -f "$RUNTIME_DIRECTORY/auth" add ":$0" . "$(mcookie)" 2>/dev/null &&
         exec Xvfb ":$0" -screen 0 "$1x24" -auth "$RUNTIME_DIRECTORY/auth" -nolisten tcp -noreset' \
        "$(x11_display "${unit}")" "${SCREEN_WIDTH}x${SCREEN_HEIGHT}"
    wait_until 20 "the X server of ${unit} answers" x11_answers "${unit}"
    node rm -f "/run/e2e/${unit}.log"
    docker exec -d -e DISPLAY=":$(x11_display "${unit}")" -e XAUTHORITY="/run/${unit}/auth" "${NODE}" \
        sh -c 'exec xwindow -geometry "$1" >"/run/e2e/$0.log" 2>&1' "${unit}" "$4"
    wait_until 10 "the window of ${unit} is there" window_got "${unit}" ready
}

# The screens of the X phases. The windows differ in their place, so a picture
# tells whose screen it shows: alice's red field is at 360,300 and bob's and the
# greeter's are not.
screen_alice() { start_x11 x11-alice alice user "640x400+200+200"; }
screen_bob() { start_x11 x11-bob bob user "640x400+800+400"; }
screen_greeter() { start_x11 x11-greeter greeter greeter "640x400+800+100"; }

# window_got <unit> <line> succeeds when the window of a session printed a line.
window_got() { node grep -qxF "$2" "/run/e2e/$1.log" 2>/dev/null; }

# window_count <unit> <line> prints how often a window printed a line that
# begins this way.
window_count() { node_sh 'grep -c "^$2" "/run/e2e/$1.log" || true' "$@"; }

expect_window() {
    wait_until 10 "the window of $1 prints: $2" window_got "$1" "$2"
    pass "the window got: $2"
}

# clicked <unit> <button> <down|up> <x> <y> succeeds when the window of a session
# printed that button at that place, give or take a pixel for the rounding of
# the place the viewer sends. X windows print the place on the screen, the GNOME
# window the place in the window.
clicked() {
    node awk -v button="$2" -v how="$3" -v x="$4" -v y="$5" \
        '$1 == "button" && $2 == button && $3 == how && ($4 - x) ^ 2 <= 1 && ($5 - y) ^ 2 <= 1 {hit = 1} END {exit !hit}' \
        "/run/e2e/$1.log"
}

expect_click() {
    poll 5 clicked "$@" || fail "the window of $1 printed no button $2 $3 at $4,$5: $(node grep '^button' "/run/e2e/$1.log" || true)"
    pass "the window got button $2 $3 at $4,$5"
}

# no_key_held <unit> succeeds when the X server holds no key down.
no_key_held() { [ -z "$(on_x11 "$1" xwindow -pressed 2>/dev/null)" ]; }

# as_alice <command...> runs a program in the GNOME session.
as_alice() {
    docker exec -u alice -e HOME=/home/alice -e XDG_RUNTIME_DIR=/run/user/1000 \
        -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus -e WAYLAND_DISPLAY=wayland-0 "${NODE}" "$@"
}

mutter_answers() {
    as_alice gdbus call --session -d org.gnome.Mutter.ScreenCast -o /org/gnome/Mutter/ScreenCast \
        -m org.freedesktop.DBus.Properties.Get org.gnome.Mutter.ScreenCast Version >/dev/null 2>&1
}

# overview_is <true|false> succeeds when GNOME Shell's overview is open or not.
overview_is() {
    [ "$(as_alice gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell \
        -m org.freedesktop.DBus.Properties.Get org.gnome.Shell OverviewActive 2>/dev/null)" = "(<$1>,)" ]
}

# gnome_started succeeds when the GNOME Shell of gnome-alice has finished
# starting, which it logs once its start-up animation is over.
gnome_started() {
    node_sh 'pid=$(systemctl show -P MainPID gnome-alice.service)
        journalctl --no-pager -o cat "_PID=${pid}" | grep "^GNOME Shell started at " >/dev/null'
}

# screen_gnome starts a GNOME session with a window in it, unless it runs.
screen_gnome() {
    if is_active gnome-alice; then
        return
    fi
    stop_sessions
    start_session gnome-alice alice wayland user ubuntu \
        -E XDG_CURRENT_DESKTOP=ubuntu:GNOME -E DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
        gnome-shell --headless --wayland --virtual-monitor 1280x720
    wait_until 60 "GNOME Shell answers" mutter_answers
    # GNOME Shell opens its overview when it starts, and a window that comes
    # before it ends up in there. This is the set-up of the screen, not input of
    # a viewer, so it is closed over the bus. An overview closed during the
    # start-up animation leaves the shell in it, under an actor that covers the
    # screen and takes every click, so the start has to be over first.
    wait_until 30 "GNOME Shell has finished starting" gnome_started
    wait_until 30 "GNOME Shell opens its overview when it has started" overview_is true
    as_alice gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell \
        -m org.freedesktop.DBus.Properties.Set org.gnome.Shell OverviewActive "<false>" >/dev/null \
        || fail "could not close the overview"
    wait_until 5 "the overview is closed" overview_is false
    node_sh 'install -o alice /dev/null /run/e2e/gnome-alice.log'
    # GTK has no GPU here.
    docker exec -d -u alice -e HOME=/home/alice -e XDG_RUNTIME_DIR=/run/user/1000 \
        -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus -e WAYLAND_DISPLAY=wayland-0 \
        -e GSK_RENDERER=cairo -e GTK_A11Y=none "${NODE}" \
        sh -c 'exec gjs -m /opt/gnome-window.js >/run/e2e/gnome-alice.log 2>&1'
}

# --- Phases ---

phase_status() {
    expect_status '{"modes":["current_screen","new_desktop"],"state":"enabled"}'
    write_config "desktop_sessions_enabled: false"
    restart_plexd
    expect_status '{"state":"opted_out"}'
    write_config "enabled: false"
    restart_plexd
    expect_status '{"state":"opted_out"}'
    write_config
    restart_plexd
    expect_status '{"modes":["current_screen","new_desktop"],"state":"enabled"}'
}

phase_opt_out() {
    local session="desktop-opt-out" pulls
    write_config "desktop_sessions_enabled: false"
    restart_plexd
    configure_sessions "[$(session_entry "${session}")]"
    expect_rows "${session}" "session_declined(turned_off)"
    for _ in 1 2 3; do
        pulls=$(counter state_count)
        nudge
        wait_until 20 "plexd pulls again" counter_above state_count "${pulls}"
    done
    # The row of the last pull would be posted behind it.
    stays 3 "one row for an entry across repeated pulls" has_rows "${session}" "session_declined(turned_off)"
    pass "three more pulls brought no second row"

    attach a "${session}"
    wait_stream a declined
    [ "$(stream a .decline_reason)" = "turned_off" ] || fail "the attach was declined with $(stream a .decline_reason), want turned_off"
    pass "an attach is declined with turned_off"
    expect_rows "${session}" "session_declined(turned_off) session_declined(turned_off)"
    write_config
    restart_plexd
}

phase_x11_picture() {
    local frames
    screen_alice
    # The pointer rests outside the window.
    on_x11 x11-alice xdotool mousemove 1200 100
    open_session desktop-x11-picture
    watch a desktop-x11-picture
    stream_is a ".width == ${SCREEN_WIDTH} and .height == ${SCREEN_HEIGHT}" \
        || fail "the picture is $(stream a '"\(.width)x\(.height)"'), want ${SCREEN_WIDTH}x${SCREEN_HEIGHT}"
    stream_is a '.messages == ["ready", "offer", "connected"]' || fail "the node sent $(stream a '.messages | tojson')"
    stream_is a '.ready | .protocol == 1 and .paths == ["direct"] and (.ice_servers | type) == "array"' \
        || fail "the ready message is $(stream a '.ready | tojson')"
    expect_colour a 360 300 ff0000
    expect_colour a 680 300 00ff00
    expect_colour a 360 500 0000ff
    expect_colour a 750 550 ffffff
    pass "the window's four colours are at their places"

    on_x11 x11-alice xdotool mousemove 300 260
    expect_colour a 312 272 ff00ff
    on_x11 x11-alice xdotool mousemove 600 260
    expect_colour a 612 272 ff00ff
    expect_colour a 312 272 ff0000
    pass "the pointer is drawn in and moves"

    sleep 2
    frames=$(stream a .frames)
    sleep 5
    [ "$(stream a .frames)" = "${frames}" ] || fail "$(($(stream a .frames) - frames)) frames came in 5 s without a change"
    pass "no frame came in 5 s without a change"

    stream_is a '.candidates | length > 0' || fail "the node offered no candidate"
    stream_is a '.candidates | any(startswith("127.") or . == "::1" or . == "172.31.99.1" or . == "10.99.0.1") | not' \
        || fail "a candidate is of loopback, the mesh or docker0: $(stream a '.candidates | tojson')"
    pass "the candidates $(stream a '.candidates | tojson') leave out loopback, the mesh and docker0"
    stream_is a '.lost == 0' || fail "the viewer had to start over $(stream a .lost) times"
    leave a
    expect_rows desktop-x11-picture "session_started stream_started stream_ended"
}

notice_shown() { on_x11 x11-alice xwininfo -name "${NOTICE}" 2>/dev/null | grep -c "Map State: IsViewable" >/dev/null; }
notice_gone() { ! notice_shown; }

phase_x11_notice() {
    local place x y
    screen_alice
    open_session desktop-x11-notice
    notice_gone || fail "the notice is shown before a viewer attached"
    watch a desktop-x11-notice
    wait_until 5 "the notice is shown" notice_shown
    place=$(on_x11 x11-alice xwininfo -name "${NOTICE}")
    x=$(awk '/Absolute upper-left X:/ {print $NF}' <<<"${place}")
    y=$(awk '/Absolute upper-left Y:/ {print $NF}' <<<"${place}")
    [ "${y}" -eq 0 ] || fail "the notice is at ${x},${y}, want it at the top of the screen"
    # The root window is black, the notice is not.
    poll 5 not shows a $((x + 4)) $((y + 4)) 000000 || fail "the picture does not show the notice at ${x},${y}"
    pass "the notice is at ${x},${y} while a viewer is attached, and in the picture"
    [ "$(on_x11 x11-alice xdotool getwindowfocus)" != "$(on_x11 x11-alice xdotool search --name "${NOTICE}")" ] \
        || fail "the notice has the focus"
    leave a
    wait_until 15 "the notice is gone after the stream" notice_gone
    pass "the notice is gone after the stream"
}

not() { ! "$@"; }

phase_x11_input() {
    local count
    screen_alice
    start_window_anew
    open_session desktop-x11-input
    watch a desktop-x11-input
    # shellcheck disable=SC2086 # one argument per key
    keys a ${HALLO}
    expect_window x11-alice "text Hallo Welt"

    point a 420 310
    click a 0
    expect_click x11-alice 1 down 420 310
    expect_click x11-alice 1 up 420 310
    click a 2
    expect_click x11-alice 3 down 420 310

    # One step of the wheel per 60 pixels.
    echo '{"type":"pointer_scroll","dx":0,"dy":120}' | input a
    wait_until 5 "two steps of the wheel arrive" counted x11-alice "button 5 down" 2
    echo '{"type":"pointer_scroll","dx":0,"dy":-60}' | input a
    wait_until 5 "a step back arrives" counted x11-alice "button 4 down" 1
    pass "120 pixels are two steps of the wheel down, and 60 back are one up"

    count=$(node_sh 'wc -l <"/run/e2e/x11-alice.log"')
    input a <<'EOF'
{"type":"key","code":"Nonsense","pressed":true}
{"type":"pointer_button","button":5,"pressed":true}
{"type":"pointer_move","x":1.5,"y":0}
{}
not json
EOF
    sleep 1
    [ "$(node_sh 'wc -l <"/run/e2e/x11-alice.log"')" = "${count}" ] || fail "a message that is not valid reached the window"
    keys a Digit1
    expect_window x11-alice "text Hallo Welt1"
    pass "messages that are not valid are dropped, and the stream goes on"

    key a KeyA true
    wait_until 5 "the key is down" not no_key_held x11-alice
    leave a
    wait_until 15 "the held key is released when the viewer leaves" no_key_held x11-alice
    pass "the held key is released when the viewer leaves"
}

# start_window_anew replaces alice's window by one without a text.
start_window_anew() {
    node pkill -x xwindow || true
    node rm -f /run/e2e/x11-alice.log
    docker exec -d -e DISPLAY=:10 -e XAUTHORITY=/run/x11-alice/auth "${NODE}" \
        sh -c 'exec xwindow -geometry 640x400+200+200 >/run/e2e/x11-alice.log 2>&1'
    wait_until 10 "the window is there" window_got x11-alice ready
}

counted() { [ "$(window_count "$1" "$2")" = "$3" ]; }

# copy puts stdin on the clipboard of alice's screen. xclip stays behind to serve
# it, so it must not hold the output of docker exec.
copy() {
    docker exec -i -e DISPLAY=:10 -e XAUTHORITY=/run/x11-alice/auth "${NODE}" \
        sh -c 'xclip -selection clipboard -i >/dev/null 2>&1'
}

clipboard_holds() { [ "$(on_x11 x11-alice timeout 5 xclip -selection clipboard -o 2>/dev/null)" = "$1" ]; }

paste_to() { printf %s "$2" | curl -sS -f -m 5 -X POST --data-binary @- "${VIEWER_URL}/$1/clipboard" || fail "the viewer could not send its clipboard"; }

phase_x11_clipboard() {
    local long
    long=$(printf 'x%.0s' {1..17000})
    screen_alice
    printf 'copied before' | copy
    open_session desktop-x11-clipboard
    watch a desktop-x11-clipboard
    stays 2 "no clipboard is sent on attach" stream_is a '.clipboard == []'
    pass "the clipboard is not sent on attach"

    printf 'Grüße, 世界 <&>' | copy
    poll 5 stream_is a '.clipboard == ["Grüße, 世界 <&>"]' || fail "the viewer's clipboard got $(stream a '.clipboard | tojson')"
    pass "a text copied on the screen reaches the viewer"
    paste_to a $'zurück\nin zwei Zeilen ✓'
    wait_until 5 "the viewer's text is on the screen's clipboard" clipboard_holds $'zurück\nin zwei Zeilen ✓'
    pass "a text of the viewer reaches the screen"
    stays 2 "the viewer's text does not come back" stream_is a '.clipboard | length == 1'

    # A message of more than 16,384 bytes goes neither way.
    paste_to a "${long}"
    sleep 1
    clipboard_holds $'zurück\nin zwei Zeilen ✓' || fail "a text over the size limit reached the screen"
    printf %s "${long}" | copy
    stays 2 "a text over the size limit does not reach the viewer" stream_is a '.clipboard | length == 1'
    printf 'kurz' | copy
    poll 5 stream_is a '.clipboard[1:] == ["kurz"]' || fail "after the long text the viewer got $(stream a '.clipboard | map(length) | tojson')"
    pass "a text over the size limit goes neither way, and the next one does"
    leave a
}

phase_x11_resize() {
    screen_alice
    start_window_anew
    open_session desktop-x11-resize
    watch a desktop-x11-resize
    on_x11 x11-alice sh -c 'xrandr --newmode small 74.5 1280 1344 1472 1664 720 723 728 748 2>/dev/null || true
        xrandr --addmode screen small && xrandr --output screen --mode small' || fail "the X server refused the new resolution"
    poll 10 stream_is a '.width == 1280 and .height == 720' \
        || fail "the picture is $(stream a '"\(.width)x\(.height)"') after the change to 1280x720"
    expect_colour a 360 300 ff0000
    expect_colour a 750 550 ffffff
    point a 700 300
    click a 0
    expect_click x11-alice 1 down 700 300
    on_x11 x11-alice xrandr --output screen --mode "${SCREEN_WIDTH}x${SCREEN_HEIGHT}" || fail "the X server refused the old resolution"
    poll 10 stream_is a ".width == ${SCREEN_WIDTH} and .height == ${SCREEN_HEIGHT}" || fail "the picture does not grow back"
    expect_colour a 360 300 ff0000
    stream_is a '.state == "connected" and .messages == ["ready", "offer", "connected"] and .lost == 0' \
        || fail "the stream did not go on: $(stream a 'del(.ready) | tojson')"
    pass "the picture followed 1280x720 and back on the same connection"
    leave a
}

phase_takeover() {
    screen_alice
    open_session desktop-takeover
    watch a desktop-takeover
    watch b desktop-takeover
    poll 5 stream_is a '.ended_reasons == ["taken_over"]' || fail "the first viewer was told $(stream a '.ended_reasons | tojson')"
    wait_stream a ended 15
    stream_is b '.state == "connected"' || fail "the second viewer is $(stream b .state)"
    pass "the first viewer was told taken_over, and the second one watches"
    expect_rows desktop-takeover "session_started stream_started stream_started"
    leave b
    expect_rows desktop-takeover "session_started stream_started stream_started stream_ended"
}

# expect_ending <session> <reason> <seconds> checks how the stream a of a session
# ended.
expect_ending() {
    poll "$3" stream_is a ".ended_reasons == [\"$2\"]" \
        || fail "the viewer of $1 was told $(stream a '.ended_reasons | tojson'), want $2"
    expect_rows "$1" "session_started stream_started session_ended($2)"
}

phase_endings() {
    local i
    screen_alice
    open_session desktop-expiry '.expires_at = (now + 20 | floor | todate)'
    watch a desktop-expiry
    expect_ending desktop-expiry ttl_expired 30

    # The picture changes all the time, which is no activity of the viewer.
    open_session desktop-idle '.idle_timeout_seconds = 12'
    watch a desktop-idle
    point a 300 300
    for i in $(seq 1 40); do
        ! stream_is a '.ended_reasons | length > 0' || break
        on_x11 x11-alice xdotool mousemove $((250 + i * 5)) 700
        sleep 0.5
    done
    expect_ending desktop-idle idle_timeout 10
    mock GET /test/session-rows/desktop-idle | jq -e '[.[] | select(.body.desktop.phase == "session_active")] | length == 1' >/dev/null \
        || fail "the one input of the viewer brought not one session_active row"
    pass "the viewer's input brought one session_active row, and the changing picture none"

    open_session desktop-revoked
    watch a desktop-revoked
    mock POST /test/inject-event "$(jq -cn '{id: "evt-desktop-revoke", type: "session_revoked", scope: "node", payload: {
        session_id: "desktop-revoked", jti: "desktop-revoked", revoked_at: (now | floor | todate), revoke_reason: "operator_request"}}')" \
        >/dev/null || fail "could not publish session_revoked"
    expect_ending desktop-revoked operator_revoke 10

    open_session desktop-drained
    watch a desktop-drained
    configure_sessions "[]"
    expect_ending desktop-drained plexd_close 20

    open_session desktop-shutdown
    watch a desktop-shutdown
    node systemctl stop plexd.service || fail "plexd did not stop"
    expect_ending desktop-shutdown plexd_close 5
    wait_until 10 "no process is left of the stopped plexd" nothing_left
    configure_sessions "[]"
    restart_plexd
}

phase_viewer_killed() {
    local victim
    screen_alice
    victim=$(start_viewer "${VICTIM}")
    open_session desktop-viewer-killed
    VIEWER_URL=${victim} watch a desktop-viewer-killed
    VIEWER_URL=${victim} key a KeyA true
    wait_until 5 "the key is down" not no_key_held x11-alice
    docker kill "${VICTIM}" >/dev/null
    expect_rows desktop-viewer-killed "session_started stream_started stream_ended" 40
    wait_until 5 "the key the viewer held is released" no_key_held x11-alice
    pass "the key the killed viewer held is released"
    watch a desktop-viewer-killed
    expect_rows desktop-viewer-killed "session_started stream_started stream_ended stream_started"
    leave a
}

phase_privileges() {
    local cookie found
    screen_alice
    open_session desktop-privileges
    watch a desktop-privileges
    cookie=$(on_x11 x11-alice xauth -q -f /run/x11-alice/auth list | awk '{print $NF}')
    [ "${#cookie}" -eq 32 ] || fail "could not read the cookie of alice's display"

    # The secrets go in over stdin: on a command line the search would find
    # itself.
    found=$({ cat "${TOKENS}"; echo "${cookie}"; } | docker exec -i "${NODE}" bash -c '
        set -uo pipefail
        agents=$(pgrep -f "^(/proc/self/exe|/usr/local/bin/plexd) desktop-agent")
        [ "$(wc -w <<<"${agents}")" = 1 ] || { echo "want one agent, found: ${agents}"; exit; }
        status=$(grep -E "^(Uid|Gid|Groups|CapEff):" "/proc/${agents}/status" | tr -s "\t " " " | sort)
        want=$(printf "CapEff: 0000000000000000\nGid: 1000 1000 1000 1000\nGroups: \nUid: 1000 1000 1000 1000")
        [ "${status}" = "${want}" ] || echo "the agent runs with: ${status}"
        names=$(tr "\0" "\n" <"/proc/${agents}/environ" | cut -d= -f1 | sort | xargs)
        [ "${names}" = "DBUS_SESSION_BUS_ADDRESS GOMAXPROCS PATH XDG_RUNTIME_DIR" ] || echo "the environment of the agent has: ${names}"
        cat >/run/e2e/secrets
        hits=$(grep -l -a -F -f /run/e2e/secrets /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null)
        rm /run/e2e/secrets
        [ -z "${hits}" ] || echo "a secret is in ${hits}"') || fail "could not look at the agent"
    [ -z "${found}" ] || fail "${found}"
    pass "the agent runs as alice without groups and capabilities, and neither it nor another process shows a secret"

    leave a
    wait_until 15 "the helper and the agent are gone after the stream" nothing_left
    pass "no process is left after the stream"

    watch a desktop-privileges
    processes desktop-agent || fail "no agent runs although a viewer is attached"
    node systemctl kill -s KILL --kill-whom=main plexd.service || fail "could not kill plexd"
    wait_until 10 "the helper and the agent are gone after plexd was killed" nothing_left
    pass "no process is left after plexd was killed"
    restart_plexd
}

phase_x11_greeter() {
    local keys
    stop_sessions
    screen_greeter
    open_session desktop-x11-greeter
    watch a desktop-x11-greeter
    expect_colour a 960 200 ff0000
    expect_colour a 360 300 000000
    pass "the viewer sees the sign-in screen"
    keys=$(stream a .key_frames)

    # Somebody signs in: their session starts, and the sign-in screen goes.
    screen_alice
    node systemctl stop x11-greeter.service
    poll 20 shows a 360 300 ff0000 || fail "the stream does not follow to the user who signed in"
    stream_is a ".key_frames > ${keys}" || fail "no key frame came with the new screen"
    keys a KeyB
    wait_until 5 "the user's window gets a key" window_got x11-alice "key down 56 b"
    stream_is a '.state == "connected" and .messages == ["ready", "offer", "connected"]' || fail "the stream was negotiated anew"
    expect_rows desktop-x11-greeter "session_started stream_started"
    pass "the same stream went on with the user's screen"
    leave a
}

# expect_decline <session> <reason> <detail> [approval] [user] attaches and
# expects a refusal.
expect_decline() {
    attach a "$1" "${4:-false}" "${5:-}"
    wait_stream a declined
    [ "$(stream a '"\(.decline_reason): \(.decline_detail)"')" = "$2: $3" ] \
        || fail "the attach was declined with $(stream a '"\(.decline_reason): \(.decline_detail)"'), want $2: $3"
    poll 5 declined_row "$1" "$2" "$3" || fail "the last row does not repeat the refusal: $(mock GET "/test/session-rows/$1" | jq -c '.[-1]')"
    pass "declined: $3"
}

declined_row() {
    mock GET "/test/session-rows/$1" | jq -e --arg reason "$2" --arg detail "$3" \
        '.[-1].body.desktop == {phase: "session_declined", decline_reason: $reason, decline_detail: $detail}' >/dev/null
}

# stand_in <user> <type> <class> <desktop> makes a session active that only logind
# knows as a screen.
stand_in() {
    node systemctl stop stand-in.service 2>/dev/null || true
    start_session stand-in "$@" sleep infinity
}

logind_answers() {
    node busctl --timeout=2 get-property org.freedesktop.login1 /org/freedesktop/login1 \
        org.freedesktop.login1.Manager NAutoVTs >/dev/null 2>&1
}

phase_unreadable() {
    local session="desktop-unreadable"
    stop_sessions
    open_session "${session}"
    expect_decline "${session}" screen_unavailable "no session is active on seat0"
    stand_in bob tty user e2e
    expect_decline "${session}" screen_unavailable "the active session on seat0 is a text console"
    stand_in bob wayland user KDE
    expect_decline "${session}" screen_unavailable "the Wayland compositor of this session (KDE) is not supported"
    stand_in greeter wayland greeter gnome
    expect_decline "${session}" screen_unavailable \
        "nobody is signed in, and this Node's sign-in screen does not let another program read it"
    stand_in bob wayland user ubuntu
    locked_hint stand-in true
    expect_decline "${session}" screen_unavailable "the screen is locked, and GNOME lets no other program read a locked screen"
    node systemctl stop stand-in.service

    # The authority file belongs to a third user, so its cookie is not used, and
    # the server asks for it.
    screen_alice
    node chown mallory /run/x11-alice/auth
    expect_decline "${session}" screen_unavailable "the X server of display :10 refused the connection"
    node chown alice /run/x11-alice/auth

    # A stopped logind would be started again by the first call on the bus, so
    # it is held instead.
    node systemctl kill -s STOP systemd-logind.service || fail "could not hold logind"
    ! logind_answers || fail "logind answers although it is held"
    expect_decline "${session}" screen_unavailable "logind does not answer on this Node"
    node systemctl kill -s CONT systemd-logind.service || fail "could not let logind go on"
    wait_until 10 "logind answers again" logind_answers

    node systemctl stop plexd-session-helper.socket 2>/dev/null
    node rm -f /run/plexd-session-helper.sock
    expect_decline "${session}" screen_unavailable "the session helper is not installed; run plexd install and restart plexd"
    node systemctl start plexd-session-helper.socket || fail "the helper's socket did not start again"
    # The screen is there again, so nothing of the above is left behind.
    wait_until 10 "alice's session is the active one" is_active x11-alice
    watch a "${session}"
    leave a
}

question_shown() { on_x11 x11-alice xdotool search --onlyvisible --name "${QUESTION}" >/dev/null 2>&1; }
question_gone() { ! question_shown; }

# ask <session> attaches to a session that needs approval, and waits until the
# question is on the screen.
ask() {
    attach a "$1" true
    wait_until 20 "the question is on the screen" question_shown
    poll 5 stream_is a '.messages == ["awaiting_approval"]' || fail "the node sent $(stream a '.messages | tojson'), want awaiting_approval"
}

expect_refused() {
    wait_stream a declined 10
    stream_is a '.decline_reason == "approval_refused" and .messages == ["awaiting_approval", "declined"]' \
        || fail "after $1 the node sent $(stream a 'del(.ready) | tojson')"
    poll 5 last_row_declined "${APPROVAL_SESSION}" approval_refused \
        || fail "the last row after $1 is $(mock GET "/test/session-rows/${APPROVAL_SESSION}" | jq -c '.[-1]')"
    wait_until 5 "the question is gone" question_gone
    pass "$1 is approval_refused, to the viewer and in the last row"
}

last_row_declined() {
    mock GET "/test/session-rows/$1" | jq -e --arg reason "$2" \
        '.[-1].body.desktop | .phase == "session_declined" and .decline_reason == $reason' >/dev/null
}

# The session of the phase approval.
APPROVAL_SESSION="desktop-approval"

phase_approval() {
    local session="${APPROVAL_SESSION}"
    screen_alice
    open_session "${session}" '.target.desktop.approval_required = true'

    ask "${session}"
    stays 2 "nothing but the question goes out" stream_is a '.messages == ["awaiting_approval"] and .frames == 0'
    notice_gone || fail "the notice is shown before the approval"
    on_x11 x11-alice xdotool key Tab Return
    wait_stream a connected
    wait_until 15 "the viewer decodes a picture" stream_is a ".frames > 0"
    stream_is a '.messages == ["awaiting_approval", "ready", "offer", "connected"]' || fail "the node sent $(stream a '.messages | tojson')"
    question_gone || fail "the question is still on the screen"
    pass "Tab and Enter reach Allow, and the stream starts after it"
    leave a
    expect_rows "${session}" "session_started stream_started stream_ended"

    ask "${session}"
    on_x11 x11-alice xdotool key Return
    expect_refused "Enter, with the focus on Refuse at first,"
    ask "${session}"
    on_x11 x11-alice xdotool key Escape
    expect_refused "Escape"
    ask "${session}"
    on_x11 x11-alice xwindow -close "${QUESTION}"
    expect_refused "closing the question as a window manager does"
    ask "${session}"
    on_x11 x11-alice xdotool search --onlyvisible --name "${QUESTION}" windowclose
    expect_refused "destroying the question"

    ask "${session}"
    sleep 50
    question_shown || fail "the question is gone before 60 s"
    wait_stream a declined 20
    stream_is a '.decline_reason == "approval_timed_out"' || fail "no answer is $(stream a .decline_reason)"
    poll 5 last_row_declined "${session}" approval_timed_out \
        || fail "the last row after no answer is $(mock GET "/test/session-rows/${session}" | jq -c '.[-1]')"
    wait_until 5 "the question is gone" question_gone
    pass "no answer in 60 s is approval_timed_out"

    screen_greeter
    expect_decline "${session}" approval_timed_out "nobody is signed in to approve the session" true
    node systemctl stop x11-greeter.service
}

phase_approval_switch() {
    local session="desktop-approval-switch"
    stop_sessions
    screen_alice
    open_session "${session}" '.target.desktop.approval_required = true'
    ask "${session}"
    on_x11 x11-alice xdotool key Tab Return
    wait_stream a connected
    screen_bob
    poll 10 stream_is a '.ended_reasons == ["plexd_close"]' || fail "the viewer was told $(stream a '.ended_reasons | tojson')"
    expect_rows "${session}" "session_started stream_started stream_ended"
    ! shows a 960 500 ff0000 || fail "the viewer saw bob's screen"
    pass "the approved stream ended when another user took the seat, and showed nothing of it"
    stop_sessions
}

# gnome_window_shown succeeds when the GNOME window fills the screen under the
# panel. In the overview it is smaller, and its corners show the background.
gnome_window_shown() { shows "$1" 20 60 ff0000 && shows "$1" 1260 60 00ff00; }

# gnome_window_ready waits until the GNOME window fills the picture of a
# stream.
gnome_window_ready() {
    wait_until 20 "the GNOME window is on the screen" window_got gnome-alice shown
    poll 10 gnome_window_shown "$1" \
        || fail "the window does not fill the screen: $(colour "$1" 20 60) and $(colour "$1" 1260 60), want red and green"
    overview_is false || fail "the overview of GNOME Shell is open"
}

phase_gnome_session() {
    local keys
    screen_gnome
    open_session desktop-gnome
    watch a desktop-gnome
    stream_is a '.width == 1280 and .height == 720' || fail "the picture is $(stream a '"\(.width)x\(.height)"'), want 1280x720"
    gnome_window_ready a
    expect_colour a 200 16 000000
    pass "the picture shows GNOME's panel and the window under it, and nobody was asked"

    # The click gives the window the keyboard as well.
    point a 320 130
    click a 0
    expect_click gnome-alice 1 down 320 98
    wait_until 5 "the click gives the GNOME window the keyboard" window_got gnome-alice active
    echo '{"type":"pointer_scroll","dx":0,"dy":120}' | input a
    wait_until 5 "two steps of the wheel arrive" counted gnome-alice "scroll 0 1" 2
    pass "120 pixels are two steps of the wheel"
    point a 400 500
    click a 0
    # shellcheck disable=SC2086 # one argument per key
    keys a ${HALLO}
    expect_window gnome-alice 'text "Hallo Welt"'

    keys a ControlLeft+KeyA ControlLeft+KeyC
    poll 10 stream_is a '.clipboard == ["Hallo Welt"]' || fail "the viewer's clipboard got $(stream a '.clipboard | tojson')"
    pass "a text copied in GNOME reaches the viewer"
    paste_to a 'Grüße, 世界'
    sleep 1
    keys a ControlLeft+KeyA ControlLeft+KeyV
    expect_window gnome-alice 'text "Grüße, 世界"'

    keys=$(stream a .key_frames)
    locked_hint gnome-alice true
    poll 15 shows a 20 700 202226 || fail "the picture is $(colour a 20 700) while the screen is locked, want the card"
    stream_is a ".key_frames > ${keys}" || fail "no key frame came with the card"
    locked_hint gnome-alice false
    poll 20 gnome_window_shown a || fail "the picture does not come back when the screen is unlocked"
    stream_is a '.state == "connected" and .messages == ["ready", "offer", "connected"]' || fail "the stream was negotiated anew"
    pass "the card stands in while the screen is locked, on the same stream"
    leave a
    expect_rows desktop-gnome "session_started stream_started stream_ended"
}


phase_gnome_approval() {
    screen_gnome
    configure_sessions "[$(session_entry desktop-gnome-watching),
        $(session_entry desktop-gnome-approval '.target.desktop.approval_required = true')]"
    wait_until 30 "both sessions are served" both_served
    # The first viewer stands in for the person at the screen.
    watch a desktop-gnome-watching
    gnome_window_ready a
    attach b desktop-gnome-approval true
    wait_until 20 "the viewer is told to wait" stream_is b '.messages == ["awaiting_approval"]'
    stays 2 "nothing but the question goes out" stream_is b '.messages == ["awaiting_approval"]'
    press_allow a
    wait_stream b connected
    wait_until 15 "the viewer decodes a picture" stream_is b ".frames > 0"
    pass "Allow on GNOME's notification starts the stream"
    # The list stays open after the click, and a click of a later phase would
    # only close it. It covers the red field at 400,100.
    keys a Escape
    poll 10 shows a 400 100 ff0000 || fail "the list of notifications is still open: $(colour a 400 100) at 400,100, want red"
    pass "Escape closes the list of notifications"
    leave b
    leave a
}

both_served() { has_rows desktop-gnome-watching session_started && has_rows desktop-gnome-approval session_started; }

# press_allow <screen> presses the button Allow of the question, which GNOME
# Shell shows as a notification. While nobody touches the screen, GNOME keeps
# the banner of an older notification up and the question waits behind it, so
# it is pressed in the list of notifications, where the newest is on top: Super+V
# opens the list, the button beside the close button unfolds the question, and
# then its buttons show. The list stays open.
press_allow() {
    keys "$1" MetaLeft+KeyV
    sleep 1
    point "$1" 625 73
    click "$1" 0
    sleep 1
    point "$1" 377 178
    click "$1" 0
}

phase_gnome_idle() {
    local before after
    screen_gnome
    open_session desktop-gnome-idle
    watch a desktop-gnome-idle
    gnome_window_ready a
    sleep 3
    before=$(agent_ticks)
    sleep 10
    after=$(agent_ticks)
    # 100 ticks are a second, so 0.05 core over 10 s are 50.
    [ $((after - before)) -lt 50 ] || fail "the agent used $((after - before)) ticks of CPU in 10 s without a change, want fewer than 50"
    pass "the agent used $((after - before)) ticks of 1/100 s in 10 s without a change"
    leave a
}

agent_ticks() {
    node_sh 'pid=$(pgrep -f "^(/proc/self/exe|/usr/local/bin/plexd) desktop-agent"); [ "$(getconf CLK_TCK)" = 100 ]
        sed "s/.*) //" "/proc/${pid}/stat" | awk "{print \$12 + \$13}"' || fail "could not read the agent's CPU time"
}

# --- New desktops ---

# The size of a new desktop, and the place of the window on it: low on the
# right, away from XFCE's panels and the icons of its desktop.
NEW_WIDTH=1920
NEW_HEIGHT=1080
NEW_X=1200
NEW_Y=600

# new_entry <user> prints the jq filter of a session whose viewers get a new
# desktop of the user. plexd takes the mode and the user from the token, as the
# control plane signs them alike.
new_entry() { echo ".target.desktop = {mode: \"new_desktop\", user: \"$1\"}"; }

# desktop_units prints the desktop units systemd knows, one per new desktop.
desktop_units() { node systemctl list-units --plain --no-legend 'plexd-desktop-*.service' | awk '{print $1}'; }

# new_unit prints the one desktop unit, without .service.
new_unit() {
    local units
    units=$(desktop_units) && [ "$(wc -w <<<"${units}")" = 1 ] || return 1
    echo "${units%.service}"
}

# new_pid <user> <name> prints the oldest process of that name the user runs.
new_pid() { node pgrep -u "$1" -o -x "$2"; }

same_pid() { [ "$(new_pid "$1" "$2")" = "$3" ]; }

# in_session <pid> <logind session> succeeds when the process belongs to the
# scope of that session.
in_session() { node grep -q "/session-$2\.scope\$" "/proc/$1/cgroup"; }

# desktop_left <user> succeeds while a process of a new desktop of the user
# runs: the agent, the X server or GNOME Shell, or a program of XFCE.
desktop_left() {
    processes 'desktop-agent --new-desktop' ||
        node pgrep -u "$1" -x 'Xvfb|xfce4-session|xfwm4|xfce4-panel|xfdesktop|gnome-shell' >/dev/null
}

no_new_desktop() { [ -z "$(desktop_units)" ] && ! processes 'desktop-agent --new-desktop'; }

# new_desktops_drained waits until the desktops of earlier sessions are gone:
# open_session served the new session alone, and plexd ended the others.
new_desktops_drained() { wait_until 15 "no new desktop is left of an earlier session" no_new_desktop; }

# keeper_socket <session> prints the path of the socket a keeper of the
# session's desktop listens on.
keeper_socket() { echo "/run/plexd-desktops/$(printf %s "$1" | sha256sum | cut -c1-32).sock"; }

# new_gone <user> <logind session> <session> succeeds once nothing is left of
# a new desktop: no process, no unit, no logind session and no keeper socket.
new_gone() {
    ! desktop_left "$1" && no_new_desktop && ! node loginctl show-session "$2" >/dev/null 2>&1 &&
        ! node test -e "$(keeper_socket "$3")"
}

expect_new_gone() {
    wait_until "${4:-10}" "nothing is left of the new desktop of $3" new_gone "$@"
    pass "no process, no logind session and no keeper socket is left of the desktop of $3"
}

# xfce_settled <user> succeeds once the window manager, the panel and the
# desktop of XFCE run.
xfce_settled() {
    local name
    for name in xfwm4 xfce4-panel xfdesktop; do
        new_pid "$1" "${name}" >/dev/null || return 1
    done
}

# new_x11 <user> sets NEW_DISPLAY and NEW_AUTH to the display and the authority
# file of the user's new X desktop, from the environment of its session
# manager.
new_x11() {
    local pid environment
    pid=$(new_pid "$1" xfce4-session) || fail "no xfce4-session of $1 runs"
    environment=$(node_sh 'tr "\0" "\n" <"/proc/$1/environ"' "${pid}") || fail "could not read the environment of ${pid}"
    NEW_DISPLAY=$(sed -n 's/^DISPLAY=//p' <<<"${environment}")
    NEW_AUTH=$(sed -n 's/^XAUTHORITY=//p' <<<"${environment}")
    [[ "${NEW_DISPLAY}" =~ ^:[0-9]+$ ]] || fail "the session of $1 has the display '${NEW_DISPLAY}'"
    [[ "${NEW_AUTH}" =~ ^/run/user/[0-9]+/plexd-desktop-.*\.xauth$ ]] || fail "the session of $1 has the authority file '${NEW_AUTH}'"
}

# on_new <command...> runs a program as root on the new desktop of new_x11.
on_new() { docker exec -e DISPLAY="${NEW_DISPLAY}" -e XAUTHORITY="${NEW_AUTH}" "${NODE}" "$@"; }

# new_window starts the suite's window on the new desktop of new_x11. It is a
# window no window manager places, and it takes the keyboard when it shows.
new_window() {
    node rm -f /run/e2e/new-alice.log
    docker exec -d -e DISPLAY="${NEW_DISPLAY}" -e XAUTHORITY="${NEW_AUTH}" "${NODE}" \
        sh -c 'exec xwindow -geometry "$0" >/run/e2e/new-alice.log 2>&1' "640x400+${NEW_X}+${NEW_Y}"
    wait_until 10 "the window on the new desktop is there" window_got new-alice ready
}

new_window_shown() {
    shows "$1" $((NEW_X + 160)) $((NEW_Y + 100)) ff0000 && shows "$1" $((NEW_X + 480)) $((NEW_Y + 100)) 00ff00 &&
        shows "$1" $((NEW_X + 160)) $((NEW_Y + 300)) 0000ff && shows "$1" $((NEW_X + 550)) $((NEW_Y + 350)) ffffff
}

expect_new_window() {
    poll 10 new_window_shown "$1" || fail "the picture of $1 does not show the window: $(colour "$1" $((NEW_X + 160)) \
        $((NEW_Y + 100))) where its red field is, $(colour "$1" $((NEW_X + 550)) $((NEW_Y + 350))) where its white one is"
}

# new_desktop <session> [filter] serves a session of new desktops of alice,
# watches one with the viewer a, and puts the window on it once XFCE started.
new_desktop() {
    open_session "$1" "$(new_entry alice)${2:+ | $2}"
    new_desktops_drained
    watch a "$1" alice
    wait_until 20 "XFCE has started" xfce_settled alice
    new_x11 alice
    new_window
    expect_new_window a
}

phase_new_x11() {
    local session="desktop-new-x11" unit logind name pid
    stop_sessions
    open_session "${session}" "$(new_entry alice) | .target.desktop.approval_required = true"
    new_desktops_drained
    # The token asks for an approval, which a new desktop does not: nobody sits
    # at it.
    attach a "${session}" true alice
    wait_stream a connected
    wait_until 15 "the viewer decodes a picture" stream_is a ".frames > 0"
    stream_is a ".width == ${NEW_WIDTH} and .height == ${NEW_HEIGHT}" \
        || fail "the picture is $(stream a '"\(.width)x\(.height)"'), want ${NEW_WIDTH}x${NEW_HEIGHT}"
    stream_is a '.messages == ["ready", "offer", "connected"]' || fail "the node sent $(stream a '.messages | tojson')"
    no_session || fail "the session $(active_session) became the active one on seat0"
    pass "with nobody signed in, an attach for alice shows a ${NEW_WIDTH}x${NEW_HEIGHT} picture, and nobody was asked"

    unit=$(new_unit) || fail "want one desktop unit, systemd lists: $(desktop_units | xargs)"
    logind=$(session_of "${unit}") || fail "the desktop unit ${unit} holds no logind session"
    [ "$(node loginctl show-session "${logind}" -P Name)" = alice ] || fail "the session ${logind} is not alice's"
    [ -z "$(node loginctl show-session "${logind}" -P Seat)" ] || fail "the session ${logind} has a seat"
    [ "$(node loginctl show-session "${logind}" -P Class)" = user ] || fail "the session ${logind} is not of the class user"
    pass "logind lists the session ${logind} of alice, without a seat"
    wait_until 20 "XFCE has started" xfce_settled alice
    for name in Xvfb xfce4-session; do
        pid=$(new_pid alice "${name}") || fail "no ${name} of alice runs"
        in_session "${pid}" "${logind}" || fail "the ${name} of alice is not in the session ${logind}"
    done
    pass "Xvfb and xfce4-session run as alice, in that session"

    new_x11 alice
    new_window
    expect_new_window a
    pass "the window started on ${NEW_DISPLAY} is in the picture"
    point a $((NEW_X + 220)) $((NEW_Y + 110))
    click a 0
    expect_click new-alice 1 down $((NEW_X + 220)) $((NEW_Y + 110))
    expect_click new-alice 1 up $((NEW_X + 220)) $((NEW_Y + 110))
    # shellcheck disable=SC2086 # one argument per key
    keys a ${HALLO}
    expect_window new-alice "text Hallo Welt"
    expect_rows "${session}" "session_started stream_started"
    leave a
}

phase_new_keep() {
    local session="desktop-new-keep" server
    new_desktop "${session}"
    server=$(new_pid alice Xvfb) || fail "no Xvfb of alice runs"
    leave a
    expect_rows "${session}" "session_started stream_started stream_ended"
    stays 5 "the X server ${server} runs after the viewer left" same_pid alice Xvfb "${server}"
    watch a "${session}" alice
    same_pid alice Xvfb "${server}" || fail "the X server is $(new_pid alice Xvfb) at the second attach, want ${server}"
    expect_new_window a
    pass "after the viewer left the X server ${server} ran on, and a second attach shows the same window"

    watch b "${session}" alice
    poll 5 stream_is a '.ended_reasons == ["taken_over"]' || fail "the first viewer was told $(stream a '.ended_reasons | tojson')"
    wait_stream a ended 15
    expect_new_window b
    same_pid alice Xvfb "${server}" || fail "the X server is $(new_pid alice Xvfb) after the takeover, want ${server}"
    pass "an attach took over the running stream, the first viewer was told taken_over, and the second one sees the window"
    expect_rows "${session}" "session_started stream_started stream_ended stream_started stream_started"
    leave b
    expect_rows "${session}" "session_started stream_started stream_ended stream_started stream_started stream_ended"
}

# served_again <session> succeeds once plexd serves a session again after it
# ended it on its way out.
served_again() { [[ "$(rows "$1")" == *"session_ended(plexd_close) session_started" ]]; }

phase_new_restart() {
    local session="desktop-new-restart" server
    new_desktop "${session}"
    server=$(new_pid alice Xvfb) || fail "no Xvfb of alice runs"
    leave a
    restart_plexd
    wait_until 30 "plexd serves ${session} again" served_again "${session}"
    same_pid alice Xvfb "${server}" || fail "the X server is $(new_pid alice Xvfb) after the restart of plexd, want ${server}"
    watch a "${session}" alice
    same_pid alice Xvfb "${server}" || fail "the X server is $(new_pid alice Xvfb) at the attach, want ${server}"
    expect_new_window a
    pass "after the restart of plexd the X server ${server} runs, and the next attach shows the same window"
    leave a
}

# sd_pam_of <unit> prints the process id of the unit's (sd-pam): systemd forks
# it from the unit's main process, the shell that runs the agent, and it closes
# the unit's PAM session once the shell ended.
sd_pam_of() {
    local agent
    agent=$(node systemctl show -P MainPID "$1.service") && [ "${agent}" != 0 ] || return 1
    node pgrep -P "${agent}" -x '\(sd-pam\)'
}

# pam_closed <pid> <user> succeeds once the (sd-pam) <pid> logged the close of
# the user's PAM session.
pam_closed() {
    [[ "$(node journalctl --no-pager -o cat "_PID=$1")" == *"pam_unix(login:session): session closed for user $2"* ]]
}

# expect_pam_closed <pid> <user> <session> waits until the (sd-pam) <pid> of
# the session's desktop closed the user's PAM session.
expect_pam_closed() {
    wait_until 10 "PAM closed the session of the desktop of $3" pam_closed "$1" "$2"
    pass "the (sd-pam) $1 of the desktop of $3 closed the PAM session of $2"
}

# new_watch <session> [filter] serves a session of new desktops of alice,
# watches one with the viewer a, and sets NEW_LOGIND to its logind session and
# NEW_SD_PAM to the (sd-pam) of its unit.
new_watch() {
    local unit
    open_session "$1" "$(new_entry alice)${2:+ | $2}"
    new_desktops_drained
    watch a "$1" alice
    unit=$(new_unit) || fail "want one desktop unit, systemd lists: $(desktop_units | xargs)"
    NEW_LOGIND=$(session_of "${unit}") || fail "the desktop unit ${unit} holds no logind session"
    NEW_SD_PAM=$(sd_pam_of "${unit}") || fail "the desktop unit ${unit} has no (sd-pam)"
}

# busy_node pins the Node to its first CPU and keeps that CPU busy; idle_node
# undoes it.
busy_node() {
    docker update --cpuset-cpus 0 "${NODE}" >/dev/null || fail "could not pin the Node to one CPU"
    docker exec -d "${NODE}" sh -c ': plexd-e2e-busy; while :; do :; done' || fail "could not start a busy loop on the Node"
}

idle_node() {
    node pkill -f 'plexd-e2e-busy' || fail "no busy loop runs on the Node"
    docker update --cpuset-cpus "$(cat /sys/devices/system/cpu/online)" "${NODE}" >/dev/null ||
        fail "could not give the Node its CPUs back"
}

phase_new_endings() {
    local server started before pid
    new_watch desktop-new-expiry '.expires_at = (now + 30 | floor | todate)'
    expect_ending desktop-new-expiry ttl_expired 40
    expect_new_gone alice "${NEW_LOGIND}" desktop-new-expiry
    expect_pam_closed "${NEW_SD_PAM}" alice desktop-new-expiry

    new_watch desktop-new-idle '.idle_timeout_seconds = 12'
    expect_ending desktop-new-idle idle_timeout 30
    expect_new_gone alice "${NEW_LOGIND}" desktop-new-idle

    new_watch desktop-new-revoked
    mock POST /test/inject-event "$(jq -cn '{id: "evt-desktop-new-revoke", type: "session_revoked", scope: "node", payload: {
        session_id: "desktop-new-revoked", jti: "desktop-new-revoked", revoked_at: (now | floor | todate),
        revoke_reason: "operator_request"}}')" >/dev/null || fail "could not publish session_revoked"
    expect_ending desktop-new-revoked operator_revoke 10
    expect_new_gone alice "${NEW_LOGIND}" desktop-new-revoked

    # plexd keeps a desktop when it stops. The control plane leaves a session it
    # revoked out of the pull, which plexd reads when it is back.
    new_watch desktop-new-offline
    server=$(new_pid alice Xvfb) || fail "no Xvfb of alice runs"
    leave a
    node systemctl stop plexd.service || fail "plexd did not stop"
    stays 3 "the desktop is kept while plexd is stopped" same_pid alice Xvfb "${server}"
    configure_sessions "[]"
    node systemctl reset-failed plexd.service || fail "could not reset the start limit of plexd"
    before=$(counter desktop_status_count)
    started=${SECONDS}
    node systemctl start plexd.service || fail "plexd did not start"
    expect_new_gone alice "${NEW_LOGIND}" desktop-new-offline 30
    pass "the desktop of the session revoked while plexd was stopped ended $((SECONDS - started))s after plexd's start"
    wait_until 60 "plexd reports its desktop status after its start" counter_above desktop_status_count "${before}"

    new_watch desktop-new-keeper-killed
    node pkill -KILL -f '^/usr/local/bin/plexd session-helper' || fail "no keeper runs"
    wait_until 10 "no process of the desktop is left after its keeper was killed" not desktop_left alice
    pass "no process of the desktop is left after a SIGKILL of its keeper"
    # The agent ends without a failure, so systemd forgets its unit with nobody
    # left to reset it.
    wait_until 10 "no desktop unit is left after its keeper was killed" no_new_desktop
    pass "no desktop unit is left after a SIGKILL of its keeper"
    expect_pam_closed "${NEW_SD_PAM}" alice desktop-new-keeper-killed

    new_watch desktop-new-session-killed
    wait_until 20 "XFCE has started" xfce_settled alice
    server=$(new_pid alice Xvfb) || fail "no Xvfb of alice runs"
    node pkill -KILL -u alice -x xfce4-session || fail "no xfce4-session of alice runs"
    wait_stream a ended 15
    expect_rows desktop-new-session-killed "session_started stream_started stream_ended"
    wait_until 10 "no process of the ended desktop is left" not desktop_left alice
    watch a desktop-new-session-killed alice
    pid=$(new_pid alice Xvfb) || fail "no Xvfb of alice runs after the next attach"
    [ "${pid}" != "${server}" ] || fail "the next attach got the old X server ${server}"
    pass "a kill of xfce4-session ended the stream, and the next attach got the new X server ${pid}"
    leave a
    configure_sessions "[]"
    new_endings_on_a_busy_node
}

# new_endings_on_a_busy_node ends two desktops on one busy CPU: one whose
# session left the pull, and one whose unit was stopped. When a process of many
# threads forked (sd-pam), the kernel may hand (sd-pam) to another of its
# threads, and (sd-pam) then skips the close. On one busy CPU every end did,
# while the agent was the unit's main process.
new_endings_on_a_busy_node() {
    local unit
    busy_node
    new_watch desktop-new-busy
    leave a
    configure_sessions "[]"
    expect_new_gone alice "${NEW_LOGIND}" desktop-new-busy 30
    expect_pam_closed "${NEW_SD_PAM}" alice desktop-new-busy

    # A stop of the unit reaches the shell alone, and the agent ends with it.
    new_watch desktop-new-unit-stopped
    unit=$(new_unit) || fail "want one desktop unit, systemd lists: $(desktop_units | xargs)"
    node systemctl stop "${unit}.service" || fail "the desktop unit ${unit} did not stop"
    wait_stream a ended 30
    expect_new_gone alice "${NEW_LOGIND}" desktop-new-unit-stopped 30
    expect_pam_closed "${NEW_SD_PAM}" alice desktop-new-unit-stopped
    idle_node
    leave a
    configure_sessions "[]"
}

phase_new_refusals() {
    local session="desktop-new-refusals" units
    open_session "${session}" "$(new_entry alice)"
    new_desktops_drained
    expect_decline "${session}" user_unknown 'user "nosuch" does not exist on this node' false nosuch
    # The keeper declines the superuser before it starts a unit. The attach for
    # locked below starts one, so this is the place to look.
    SUPERUSER_DENIED=true expect_decline "${session}" new_desktop_unavailable \
        'the session may not run as the superuser: user "root" has user id 0' false root
    units=$(desktop_units) || fail "could not list the desktop units"
    [ -z "${units}" ] || fail "a desktop unit exists after the decline for root: ${units}"
    pass "no desktop unit exists for root"
    expect_decline "${session}" new_desktop_unavailable "PAM's login service refused a session for user \"locked\"" false locked
    # Each connection of the helper reads the configuration anew.
    write_config "new_desktop_session: kde"
    expect_decline "${session}" new_desktop_unavailable 'the X session "kde" is not installed' false alice
    write_config
    # The unit's shell runs plexd's binary after the unit started.
    node chmod 0750 /usr/local/bin/plexd || fail "could not take the execute permission of others"
    expect_decline "${session}" new_desktop_unavailable 'the session helper could not start the desktop' false alice
    node chmod 0755 /usr/local/bin/plexd || fail "could not give the execute permission back"
    [[ "$(node journalctl --no-pager -o cat -t plexd-desktop)" == *"/usr/local/bin/plexd: 1: /usr/local/bin/plexd: Permission denied"* ]] ||
        fail "the desktop's journal does not say that alice cannot run plexd"
    pass "the desktop's journal says that alice cannot run plexd"
    node systemctl stop plexd-session-helper.socket 2>/dev/null
    node rm -f /run/plexd-session-helper.sock
    expect_decline "${session}" new_desktop_unavailable \
        "the session helper is not installed; run plexd install and restart plexd" false alice
    node systemctl start plexd-session-helper.socket || fail "the helper's socket did not start again"
    SUPERUSER_DENIED=true watch a "${session}" alice
    pass "with the socket back, the attach gets a new desktop, though its token denies the superuser"
    leave a
    configure_sessions "[]"
}

# bob_mutter_answers succeeds when a GNOME Shell answers on bob's session bus.
bob_mutter_answers() {
    docker exec -u bob -e HOME=/home/bob -e XDG_RUNTIME_DIR=/run/user/1001 \
        -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus "${NODE}" \
        gdbus call --session -d org.gnome.Mutter.ScreenCast -o /org/gnome/Mutter/ScreenCast \
        -m org.freedesktop.DBus.Properties.Get org.gnome.Mutter.ScreenCast Version >/dev/null 2>&1
}

phase_new_gnome() {
    local session="desktop-new-gnome" unit logind pid
    stop_sessions
    write_config "new_desktop_session: gnome"
    open_session "${session}" "$(new_entry bob)"
    new_desktops_drained
    attach a "${session}" false bob
    # GNOME Shell may take up to 30 s to offer its screen.
    wait_stream a connected 70
    wait_until 15 "the viewer decodes a picture" stream_is a ".frames > 0"
    stream_is a ".width == ${NEW_WIDTH} and .height == ${NEW_HEIGHT}" \
        || fail "the picture is $(stream a '"\(.width)x\(.height)"'), want ${NEW_WIDTH}x${NEW_HEIGHT}"
    unit=$(new_unit) || fail "want one desktop unit, systemd lists: $(desktop_units | xargs)"
    logind=$(session_of "${unit}") || fail "the desktop unit ${unit} holds no logind session"
    pid=$(new_pid bob gnome-shell) || fail "no GNOME Shell of bob runs"
    in_session "${pid}" "${logind}" || fail "the GNOME Shell of bob is not in the session ${logind}"
    node_sh 'tr "\0" " " <"/proc/$1/cmdline" | grep -q -- "--headless --wayland --virtual-monitor 1920x1080"' "${pid}" \
        || fail "GNOME Shell runs as: $(node_sh 'tr "\0" " " <"/proc/$1/cmdline"' "${pid}")"
    [ -z "$(node loginctl show-session "${logind}" -P Seat)" ] || fail "the session ${logind} has a seat"
    pass "an attach for bob shows a ${NEW_WIDTH}x${NEW_HEIGHT} picture of a headless GNOME Shell of bob, without a seat"
    leave a
    configure_sessions "[]"
    expect_new_gone bob "${logind}" "${session}" 15

    # bob signs in on seat0 instead, and his GNOME Shell holds his bus.
    start_session gnome-bob bob wayland user ubuntu \
        -E XDG_CURRENT_DESKTOP=ubuntu:GNOME -E DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus \
        gnome-shell --headless --wayland --virtual-monitor 1280x720
    wait_until 60 "bob's GNOME Shell answers" bob_mutter_answers
    open_session desktop-new-gnome-busy "$(new_entry bob)"
    expect_decline desktop-new-gnome-busy new_desktop_unavailable \
        'user "bob" already runs GNOME Shell, which runs once per user' false bob
    stream_is a '.frames == 0' || fail "$(stream a .frames) frames reached the viewer"
    pass "no frame of bob's screen on seat0 reached the viewer"
    configure_sessions "[]"
    stop_sessions
    write_config
}

phase_new_privileges() {
    local session="desktop-new-privileges" cookie found logind
    new_desktop "${session}"
    logind=$(session_of "$(new_unit)") || fail "the desktop unit holds no logind session"
    cookie=$(on_new xauth -q -f "${NEW_AUTH}" list | awk '{print $NF}')
    [ "${#cookie}" -eq 32 ] || fail "could not read the cookie of the new desktop"
    [ "$(node stat -c '%a %U' "${NEW_AUTH}")" = "600 alice" ] || fail "the authority file is $(node stat -c '%a %U' "${NEW_AUTH}")"
    [ "$(node stat -c '%a %U' /run/plexd-desktops)" = "700 root" ] || fail "the keeper directory is $(node stat -c '%a %U' /run/plexd-desktops)"
    pass "the authority file has mode 0600 and belongs to alice, the keeper directory has mode 0700 and belongs to root"

    on_new xdpyinfo >/dev/null 2>&1 || fail "xdpyinfo with the authority file is refused, so the refusals below would prove nothing"
    ! docker exec -u bob -e DISPLAY="${NEW_DISPLAY}" -e XAUTHORITY="${NEW_AUTH}" "${NODE}" xdpyinfo >/dev/null 2>&1 \
        || fail "bob reaches the new desktop of alice"
    ! docker exec -e DISPLAY="${NEW_DISPLAY}" -e XAUTHORITY=/dev/null "${NODE}" xdpyinfo >/dev/null 2>&1 \
        || fail "root reaches the new desktop without the authority file"
    pass "xdpyinfo reaches ${NEW_DISPLAY} with the authority file, and neither as bob nor without the file"

    # The secrets go in over stdin: on a command line the search would find
    # itself.
    found=$({ cat "${TOKENS}"; echo "${cookie}"; } | docker exec -i "${NODE}" bash -c '
        set -uo pipefail
        agents=$(pgrep -f "^(/proc/self/exe|/usr/local/bin/plexd) desktop-agent --new-desktop")
        [ "$(wc -w <<<"${agents}")" = 1 ] || { echo "want one agent of a new desktop, found: ${agents}"; exit; }
        status=$(grep -E "^(Uid|Gid|CapEff):" "/proc/${agents}/status" | tr -s "\t " " " | sort)
        want=$(printf "CapEff: 0000000000000000\nGid: 1000 1000 1000 1000\nUid: 1000 1000 1000 1000")
        [ "${status}" = "${want}" ] || echo "the agent runs with: ${status}"
        cgroup=$(cut -d: -f3 "/proc/${agents}/cgroup")
        [ "${cgroup}" = "/user.slice/user-1000.slice/session-$1.scope" ] || echo "the agent is in ${cgroup}"
        for pid in $(cat "/sys/fs/cgroup${cgroup}/cgroup.procs"); do
            uids=$(awk "/^Uid:/ {print \$2, \$3, \$4, \$5}" "/proc/${pid}/status" 2>/dev/null) || continue
            [ "${uids}" = "1000 1000 1000 1000" ] || echo "$(cat "/proc/${pid}/comm") (${pid}) runs with the uids ${uids}"
        done
        cat >/run/e2e/secrets
        hits=$(grep -l -a -F -f /run/e2e/secrets /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null)
        [ -z "${hits}" ] || echo "a secret is in ${hits}"
        journalctl --sync
        lines=$(journalctl --no-pager -a -o verbose | grep -c -a -F -f /run/e2e/secrets)
        [ "${lines}" = 0 ] || echo "${lines} lines of the journal hold a secret"
        rm /run/e2e/secrets' bash "${logind}") || fail "could not look at the desktop"
    [ -z "${found}" ] || fail "${found}"
    pass "the agent and every process of the desktop run as alice, and no command line and no journal line holds a secret"
    leave a
    configure_sessions "[]"
}

# --- The relayed path ---

# The relay phases stand a bridge beside the node: a container that poses as the
# fixture's peer ...a0b1 at 10.99.0.2, with a WireGuard link to the node's
# plexd0 and plexd's desktop relay in relaybridge. The mock offers it as the
# relay of the attaches, and the node enforces the default deny alone, so the
# relayed leg passes the node's mesh firewall only through the pinhole of the
# stream. relay_setup and relay_teardown make that state and undo it, so that
# each phase runs alone.

# The sessions of the relay phases. A relay credential's username names its
# session by a UUID, and the relay refuses any other.
RELAY_SESSION="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0f290"
RELAY_ONLY_SESSION="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0f291"
RELAY_NO_PATH_SESSION="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0f292"

# The wg0 of the stand-in bridge, the recipe of the systemd suite's mesh setup: a
# key of its own, the edge PSK the mock derives for the peer it poses as, and
# the node as its one peer. Its arguments are the node's public key, the peer's
# node id, the node's and the bridge's mesh address and the node's endpoint. It
# prints the bridge's public key last.
# shellcheck disable=SC2016 # the sh in the bridge expands them
MESH_SETUP='
set -o pipefail
umask 077
wg genkey > /tmp/wg0.key
printf "%s" "mock-edge-psk|$2" | openssl dgst -sha256 -binary | base64 > /tmp/wg0.psk
ip link add wg0 type wireguard
wg set wg0 listen-port 51820 private-key /tmp/wg0.key \
    peer "$1" preshared-key /tmp/wg0.psk endpoint "$5" \
    allowed-ips "$3/32" persistent-keepalive 5
ip address add "$4/24" dev wg0
ip link set wg0 up
wg pubkey < /tmp/wg0.key
'

# container_ip <container> prints the container's address on the suite's
# network.
container_ip() {
    docker inspect -f "{{(index .NetworkSettings.Networks \"${NETWORK}\").IPAddress}}" "$1"
}

# node_netns <command...> runs a program of the bridge image in the network
# namespace of the node, whose image has neither wg nor nft.
node_netns() {
    docker run --rm --pull never --network "container:${NODE}" --cap-add NET_ADMIN "${BRIDGE_IMAGE}" "$@"
}

# mesh_chain <input|output> prints the node's mesh chain of that hook as nft
# lists it.
mesh_chain() { node_netns nft list chain inet plexd "plexd-mesh-$1"; }

# has_line <needle...> succeeds when a line of stdin holds every needle.
has_line() {
    local line needle
    while IFS= read -r line; do
        for needle in "$@"; do
            [[ "${line}" == *"${needle}"* ]] || continue 2
        done
        return 0
    done
    return 1
}

# mesh_rule <input|output> <needle...> succeeds when a rule of the node's mesh
# chain of that hook holds every needle.
mesh_rule() {
    local chain
    chain=$(mesh_chain "$1") || return 1
    shift
    has_line "$@" <<<"${chain}"
}

# mesh_names <text> succeeds when a rule of either mesh chain of the node holds
# the text. mesh_free succeeds when nft lists both chains and no rule does.
mesh_names() { mesh_rule input "$1" || mesh_rule output "$1"; }

mesh_free() {
    local chains
    chains=$(mesh_chain input && mesh_chain output) || return 1
    [[ "${chains}" != *"$1"* ]]
}

# pinhole_open [port] succeeds when both mesh chains of the node hold the
# pinhole of its mesh socket at that port, or at any port, toward the stand-in
# bridge. Each chain lists both allows of a pinhole. The one from 10.99.0.2 to
# the socket joins the chain's set of allows, as the policy's allows do. The
# one from the socket to 10.99.0.2 matches its source port, which no set key
# holds, so it stays a rule of its own: udp sport <port>.
pinhole_open() {
    local sport="sport ${1:+$1 }"
    mesh_rule input 10.99.0.2 "${sport}" && mesh_rule output 10.99.0.2 "${sport}"
}

# bridge_logged <needle...> succeeds when a line the stand-in bridge logged
# holds every needle.
bridge_logged() {
    local logs
    logs=$(docker logs "${BRIDGE}" 2>&1) || return 1
    has_line "$@" <<<"${logs}"
}

# bridge_shook_hands succeeds once the stand-in bridge's wg0 completed a
# handshake with the node's plexd0.
bridge_shook_hands() {
    local handshakes
    handshakes=$(docker exec "${BRIDGE}" wg show wg0 latest-handshakes) || return 1
    [ "${handshakes##*[[:space:]]}" -gt 0 ] 2>/dev/null
}

# relay_setup starts the stand-in bridge and makes it peer ...a0b1 of the node
# under a default-deny mesh policy. It builds the bridge's wg0 toward the node's
# plexd0, and serves the bridge as that peer, without the fixture's fallback
# endpoint and endpoint candidates, and the state without a policy. It keeps the
# peers and the policy it replaced for relay_teardown, and waits for the
# handshake, for the default deny alone in the node's mesh chains, a drop and
# no rule that names a mesh address, and for the relay. RELAY_URL is then the
# relay's TURN URL over UDP.
relay_setup() {
    local node_ip node_key node_port bridge_ip bridge_key out state
    RELAY_SAVED=$(mock GET "/v1/nodes/${NODE_ID}/state" | jq -c '{peers, policy}') || fail "could not read the state of the mock"
    docker rm -f "${BRIDGE}" >/dev/null 2>&1 || true
    docker run -d --name "${BRIDGE}" --network "${NETWORK}" --cap-add NET_ADMIN --pull never "${BRIDGE_IMAGE}" \
        relaybridge -bearer "${MOCK_BEARER}" -node-id "${RELAY_PEER}" -mesh-iface wg0 -mesh-addr 10.99.0.2 \
        -peer "${NODE_ID}=10.99.0.1" >/dev/null || fail "the stand-in bridge did not start"
    bridge_ip=$(container_ip "${BRIDGE}") && node_ip=$(container_ip "${NODE}") && [ -n "${bridge_ip}" ] && [ -n "${node_ip}" ] \
        || fail "could not read the addresses of the stand-in bridge and the node"
    node_key=$(node_netns wg show plexd0 public-key) && [ "${#node_key}" -eq 44 ] \
        || fail "wg show plexd0 public-key printed '${node_key}', want 44 characters of base64"
    node_port=$(node_netns wg show plexd0 listen-port) || fail "could not read the listen port of the node's plexd0"
    out=$(docker exec "${BRIDGE}" sh -euc "${MESH_SETUP}" sh "${node_key}" "${RELAY_PEER}" 10.99.0.1 10.99.0.2 \
        "${node_ip}:${node_port}" 2>&1) \
        || fail "setting up wg0 in the stand-in bridge failed: ${out}; its UDP sockets: $(docker exec "${BRIDGE}" ss -uanp 2>&1)"
    bridge_key=${out##*$'\n'}
    [ "${#bridge_key}" -eq 44 ] || fail "the stand-in bridge's wg0 setup printed '${out}', want its public key last"
    state=$(mock GET "/v1/nodes/${NODE_ID}/state" | jq -c --arg id "${RELAY_PEER}" --arg key "${bridge_key}" \
        --arg endpoint "${bridge_ip}:51820" '.policy = null | .peers |= map(if .node_id == $id then
            .public_key = $key | .endpoint = $endpoint | del(.endpoint_candidates, .fallback_endpoint) else . end)') \
        || fail "could not read the state of the mock"
    mock POST /test/configure-state "${state}" >/dev/null || fail "the mock refused the state with the stand-in bridge"
    nudge
    wait_until 60 "the stand-in bridge completes a handshake with the node's plexd0" bridge_shook_hands
    wait_until 30 "the node's mesh chains hold the default deny alone" mesh_free 10.99.0.
    # Without the fixture's allows the default deny is the one rule of either
    # chain that drops.
    mesh_rule input ' drop' || fail "the node's mesh input chain holds no default deny: $(mesh_chain input)"
    mesh_rule output ' drop' || fail "the node's mesh output chain holds no default deny: $(mesh_chain output)"
    wait_until 15 "the stand-in bridge's relay serves" bridge_logged 'msg="relaybridge serving"'
    RELAY_URL="turn:${bridge_ip}:3478?transport=udp"
    pass "the stand-in bridge is peer ...a0b1 at 10.99.0.2 with its relay at ${RELAY_URL}, and the node denies the mesh"
}

# relay_offer [body] sets what the mock answers the node's fetches of the relay
# offer, a body of POST /test/configure-desktop-relays. Without one the mock
# offers the stand-in bridge at RELAY_URL.
relay_offer() {
    local body=${1:-}
    [ -n "${body}" ] || body=$(jq -cn --arg id "${RELAY_PEER}" --arg url "${RELAY_URL}" '{relays: [{node_id: $id, urls: [$url]}]}')
    mock POST /test/configure-desktop-relays "${body}" >/dev/null || fail "the mock refused the relay offer ${body}"
}

# relay_viewer starts the viewer that gathers relay candidates alone, and has the
# helpers drive it until relay_teardown.
relay_viewer() {
    RELAY_SAVED_VIEWER_URL=${VIEWER_URL}
    VIEWER_URL=$(start_viewer "${RELAY_VIEWER}" -relay-only) || fail "the relay viewer did not start"
}

# relay_teardown undoes relay_setup and relay_viewer: the mock offers no relay,
# the node gets the saved peers and policy back, and the stand-in bridge and the
# relay viewer go, their logs kept under the name of the phase.
relay_teardown() {
    local state container
    relay_offer '{}'
    state=$(mock GET "/v1/nodes/${NODE_ID}/state" | jq -c --argjson saved "${RELAY_SAVED}" \
        '.peers = $saved.peers | .policy = $saved.policy') || fail "could not read the state of the mock"
    mock POST /test/configure-state "${state}" >/dev/null || fail "the mock refused the state with the fixture's peers and policy"
    nudge
    wait_until 30 "the node's mesh chains hold the fixture's policy again" mesh_names 10.99.0.0
    for container in "${BRIDGE}" "${RELAY_VIEWER}"; do
        docker logs "${container}" >"${LOG_DIR}/${container}-${PHASE}.log" 2>&1 || rm -f "${LOG_DIR}/${container}-${PHASE}.log"
    done
    docker rm -f "${BRIDGE}" "${RELAY_VIEWER}" >/dev/null 2>&1 || true
    VIEWER_URL=${RELAY_SAVED_VIEWER_URL:-${VIEWER_URL}}
    RELAY_SAVED_VIEWER_URL=""
}

# relay_ready <stream> <paths> succeeds when the node's ready message offers the
# paths, a JSON array, and lists the node's STUN servers and then the stand-in
# bridge at RELAY_URL, with a username and a credential.
relay_ready() {
    curl -sS -f -m 5 "${VIEWER_URL}/$1" | jq -e --argjson paths "$2" --arg url "${RELAY_URL}" '.ready |
        .protocol == 1 and .paths == $paths and
        (.ice_servers[-1] | .urls == [$url] and (.username | length) > 0 and (.credential | length) > 0) and
        (.ice_servers[:-1] | all(keys == ["urls"] and (.urls | length == 1 and (.[0] | startswith("stun:")))))' >/dev/null
}

# ready_of <stream> prints the node's ready message without its credentials.
ready_of() { stream "$1" '.ready | del(.ice_servers[]?.credential) | tojson'; }

# note_credential <stream> notes pieces of the TURN credential the node's ready
# message gives for the stand-in bridge in TOKENS, as mint_token notes pieces of
# a token: here its first and its last 24 characters, so the searches for a
# token find the credential as well. Nothing of it is printed.
note_credential() {
    local credential
    credential=$(stream "$1" '.ready.ice_servers[-1].credential // ""') && [ "${#credential}" -ge 24 ] \
        || fail "the ready message of $1 holds no relay credential of 24 characters or more"
    printf '%s\n' "${credential:0:24}" "${credential: -24}" >>"${TOKENS}"
}

# relayed_row <session> succeeds when the mock took the one stream_started row
# of the session, and it names the path relay and the stand-in bridge.
relayed_row() {
    mock GET "/test/session-rows/$1" | jq -e --arg bridge "${RELAY_PEER}" '[.[] | select(.body.desktop.phase == "stream_started")] |
        length == 1 and .[0].status == 204 and
        .[0].body.desktop == {phase: "stream_started", path: "relay", relay_node_id: $bridge}' >/dev/null
}

started_rows() { mock GET "/test/session-rows/$1" | jq -c '[.[] | select(.body.desktop.phase == "stream_started")]'; }

# expect_fetches <before> <count> fails unless plexd fetched the relay offer
# count times since the counter read before.
expect_fetches() {
    local now
    now=$(counter desktop_relays_fetch_count) || fail "the mock gives no desktop_relays_fetch_count"
    [ "$((now - $1))" -eq "$2" ] || fail "plexd fetched the relay offer $((now - $1)) times for one attach, want $2"
}

# heartbeat_declares <feature> succeeds when plexd's last heartbeat names the
# feature.
heartbeat_declares() {
    mock GET /test/last-request/heartbeat | jq -e --arg feature "$1" 'any(.features[]?; . == $feature)' >/dev/null
}

# wait_declined <stream> <seconds> waits until the node declined an attach. The
# viewer's own ICE may give up before the node does and mark the attach failed,
# which the declined message overwrites, so failed is waited out as well.
wait_declined() {
    local deadline=$((SECONDS + $2)) state
    while state=$(stream "$1" .state) && [ "${state}" != declined ]; do
        case "${state}" in
            negotiating | failed) ;;
            *) fail "the attach $1 is ${state}, want declined: $(stream "$1" 'del(.ready, .candidates) | tojson')" ;;
        esac
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the attach $1 is still ${state} after $2s, want declined"
        sleep 0.5
    done
    [ "${state}" = declined ] || fail "the viewer gives no report about $1"
}

phase_relay() {
    local session="${RELAY_SESSION}" fetches port
    relay_setup
    relay_viewer
    relay_offer
    wait_until 35 "plexd declares desktop_relay in its heartbeat" heartbeat_declares desktop_relay
    pass "plexd declares desktop_relay in its heartbeat"
    screen_alice
    open_session "${session}"
    fetches=$(counter desktop_relays_fetch_count) || fail "the mock gives no desktop_relays_fetch_count"
    watch a "${session}"
    expect_fetches "${fetches}" 1
    relay_ready a '["direct", "relay"]' \
        || fail "the ready message is $(ready_of a), want the paths direct and relay, and the stand-in bridge after the STUN servers"
    note_credential a
    stream_is a '.selected.local.type == "relay" and .selected.local.address == "10.99.0.2" and .selected.remote.address == "10.99.0.1"' \
        || fail "the selected pair is $(stream a '.selected | tojson'), want the viewer's relay candidate at 10.99.0.2 and the node's mesh address"
    stream_is a 'any(.node_candidates[]; . == {type: "host", address: "10.99.0.1"})' \
        || fail "the node offered $(stream a '.node_candidates | tojson'), want a host candidate on its mesh address among them"
    bridge_logged 'msg="desktop relay: allocation created"' "session_id=${session}" "target_node_id=${NODE_ID}" transport=udp \
        || fail "the stand-in bridge logged no allocation for ${session}"
    pass "the picture comes through the stand-in bridge's relay, from the node's mesh address to a relayed address on 10.99.0.2"

    port=$(stream a .selected.remote.port)
    pinhole_open "${port}" \
        || fail "the node's mesh chains hold no pinhole of 10.99.0.1:${port} toward 10.99.0.2: $(mesh_chain input; mesh_chain output)"
    pass "the node's mesh chains hold the pinhole of 10.99.0.1:${port} toward 10.99.0.2 while the stream runs"
    leave a
    expect_rows "${session}" "session_started stream_started stream_ended"
    relayed_row "${session}" \
        || fail "the stream_started row of ${session} is $(started_rows "${session}"), want the path relay and relay_node_id ${RELAY_PEER}"
    pass "the stream_started row names the path relay and the stand-in bridge"
    wait_until 15 "the node closes the pinhole when the stream ends" mesh_free 10.99.0.2
    pass "no rule of the node's mesh chains names 10.99.0.2 after the stream"
    relay_teardown
}

phase_relay_only() {
    local session="${RELAY_ONLY_SESSION}" fetches
    relay_setup
    relay_offer
    screen_alice
    open_session "${session}"
    # The viewer gathers every candidate it can, so the restriction is the
    # node's alone.
    fetches=$(counter desktop_relays_fetch_count) || fail "the mock gives no desktop_relays_fetch_count"
    DIRECT_PATH_DISABLED=true watch a "${session}"
    expect_fetches "${fetches}" 1
    stream_is a '.node_candidates == [{type: "host", address: "10.99.0.1"}]' \
        || fail "the node offered $(stream a '.node_candidates | tojson'), want a host candidate on its mesh address alone"
    pass "the node offered one candidate, a host candidate on its mesh address, and no reflexive one"
    relay_ready a '["relay"]' \
        || fail "the ready message is $(ready_of a), want the path relay alone, and the stand-in bridge after the STUN servers"
    note_credential a
    stream_is a '.selected.local.type == "relay" and .selected.remote.address == "10.99.0.1"' \
        || fail "the selected pair is $(stream a '.selected | tojson'), want the viewer's relay candidate and the node's mesh address"
    pass "with direct_path_disabled the stream runs on the relayed path, the one ready offers"
    leave a
    expect_rows "${session}" "session_started stream_started stream_ended"
    relayed_row "${session}" \
        || fail "the stream_started row of ${session} is $(started_rows "${session}"), want the path relay and relay_node_id ${RELAY_PEER}"

    relay_offer '{"relays": []}'
    fetches=$(counter desktop_relays_fetch_count) || fail "the mock gives no desktop_relays_fetch_count"
    DIRECT_PATH_DISABLED=true expect_decline "${session}" no_path "no bridge relays"
    stream_is a '.messages == ["declined"]' || fail "the node sent $(stream a '.messages | tojson'), want declined in place of ready"
    expect_fetches "${fetches}" 1

    # The node asks again once after a 500, and the armed answer covers both.
    relay_offer '{"status": 500, "code": "internal", "times": 2}'
    fetches=$(counter desktop_relays_fetch_count) || fail "the mock gives no desktop_relays_fetch_count"
    DIRECT_PATH_DISABLED=true expect_decline "${session}" no_path "relay offer unavailable"
    stream_is a '.messages == ["declined"]' || fail "the node sent $(stream a '.messages | tojson'), want declined in place of ready"
    expect_fetches "${fetches}" 2
    pass "an offer refused with 500 twice, the request and its one retry, leaves the attach without a path"
    expect_rows "${session}" "session_started stream_started stream_ended session_declined(no_path) session_declined(no_path)"
    relay_teardown
}

phase_relay_no_path() {
    local session="${RELAY_NO_PATH_SESSION}" attached
    relay_setup
    relay_viewer
    relay_offer
    docker stop "${BRIDGE}" >/dev/null || fail "could not stop the stand-in bridge"
    screen_alice
    open_session "${session}"
    attached=${SECONDS}
    attach a "${session}"
    # The pinhole opens before ready and holds while ICE checks toward the
    # stopped bridge, about 15 s.
    wait_until 20 "the node opens a pinhole toward the stand-in bridge" pinhole_open
    pass "the node's mesh chains hold a pinhole toward 10.99.0.2 while ICE checks"
    # ICE gives up 15 s after the answer, the attach's limit is 30 s.
    wait_declined a 50
    [ "$((SECONDS - attached))" -le 50 ] || fail "the node declined $((SECONDS - attached))s after the attach, want within 50s"
    [ "$(stream a '"\(.decline_reason): \(.decline_detail)"')" = "no_path: no candidate pair connected" ] \
        || fail "the attach was declined with $(stream a '"\(.decline_reason): \(.decline_detail)"'), want no_path: no candidate pair connected"
    stream_is a '.messages == ["ready", "offer", "declined"]' || fail "the node sent $(stream a '.messages | tojson'), want ready, offer and declined"
    note_credential a
    poll 5 declined_row "${session}" no_path "no candidate pair connected" \
        || fail "the last row does not repeat the refusal: $(mock GET "/test/session-rows/${session}" | jq -c '.[-1]')"
    pass "with the stand-in bridge stopped the node declined after $((SECONDS - attached))s: no candidate pair connected"
    wait_until 15 "the node closes the pinhole when it declines" mesh_free 10.99.0.2
    pass "no rule of the node's mesh chains names 10.99.0.2 after the decline"
    relay_teardown
}

phase_real() {
    local binary user test listed wanted output rc
    screen_gnome
    node_sh 'command -v setpriv >/dev/null' || fail "setpriv is missing, which TestPicture_Real needs"
    for binary in $(node ls /opt/tests); do
        binary=${binary%.test}
        listed=$(node "/opt/tests/${binary}.test" -test.list '_Real$' | sort | xargs) || fail "could not list the tests of ${binary}"
        wanted=$(awk -v binary="${binary}" '$1 == binary {print $3}' <<<"${REAL_TESTS}" | sort | xargs)
        [ "${listed}" = "${wanted}" ] || fail "${binary} has the gated tests '${listed}', and REAL_TESTS lists '${wanted}'"
    done
    while read -r binary user test; do
        [ -n "${test}" ] || continue
        rc=0
        output=$(docker exec -u "${user}" -w /tmp -e PLEXD_TEST_REAL_DESKTOP=1 -e XDG_RUNTIME_DIR=/run/user/1000 \
            -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "${NODE}" \
            "/opt/tests/${binary}.test" -test.v -test.timeout 120s -test.run "^${test}\$" </dev/null 2>&1) || rc=$?
        echo "${output}" >>"${LOG_DIR}/real-tests.log"
        if [ "${rc}" -ne 0 ] || ! grep -q "^--- PASS: ${test} " <<<"${output}"; then
            tail -n 40 <<<"${output}" >&2
            fail "${test} of ${binary} did not pass as ${user}, exit ${rc}"
        fi
        pass "${test} of ${binary} as ${user}"
    done <<<"${REAL_TESTS}"
}

phase_journals() {
    local journal="${LOG_DIR}/journal-fields.log" rc canary="desktop-e2e-canary"
    [ -s "${TOKENS}" ] || fail "no session token was minted, so there is nothing to search for"
    node systemd-cat echo "${canary}"
    node journalctl --sync
    # With every field, the command lines among them.
    node journalctl --no-pager -a -o verbose >"${journal}"
    # The search finds what is there, and then nothing of a token.
    grep -q -F "${canary}" "${journal}" || fail "the journal lacks the line the suite wrote into it"
    grep -q -F "plexd desktop-agent" "${journal}" || grep -q -F "screen agent started" "${journal}" \
        || fail "the journal holds no line of a screen agent"
    rc=0
    grep -n -a -F -f "${TOKENS}" "${journal}" >"${LOG_DIR}/token-hits.log" || rc=$?
    [ "${rc}" -eq 1 ] || fail "a session token or a relay credential is in the journal, see ${LOG_DIR}/token-hits.log (grep exited ${rc})"
    pass "no piece of a session token or a relay credential is in the journal"
    rc=0
    grep -n -a -E 'panic:|fatal error:|SIGSEGV|goroutine [0-9]+ \[' "${journal}" >"${LOG_DIR}/crashes.log" || rc=$?
    [ "${rc}" -eq 1 ] || fail "something crashed, see ${LOG_DIR}/crashes.log (grep exited ${rc})"
    pass "nothing crashed"
}

# --- Setup ---

# start_viewer <container> [flag...] starts a viewer with the flags and prints
# the URL of its control API.
start_viewer() {
    local name=$1 port
    shift
    docker rm -f "${name}" >/dev/null 2>&1 || true
    docker run -d --name "${name}" --network "${NETWORK}" -p 127.0.0.1::9000 "${PEERS_IMAGE}" \
        /usr/local/bin/viewer -listen :9000 "$@" >/dev/null || return 1
    port=$(docker port "${name}" 9000/tcp) || return 1
    poll 15 curl -sf -m 2 -o /dev/null "http://${port}/" || return 1
    echo "http://${port}"
}

node_booted() { node systemctl is-system-running --wait >/dev/null 2>&1; }

setup() {
    local tool go_version
    for tool in docker curl jq; do
        command -v "${tool}" >/dev/null || fail "the command ${tool} is missing"
    done
    mkdir -p "${LOG_DIR}"
    TOKENS=$(mktemp "${TMPDIR:-/tmp}/plexd-desktop-e2e-tokens.XXXXXX")
    remove_containers

    go_version=$(sed -n 's/^go \(.*\)/\1/p' "${REPO_ROOT}/go.mod")
    echo "=== Building the images ==="
    docker build --build-arg GO_VERSION="${go_version}" -f "${SCRIPT_DIR}/Dockerfile" \
        --target peers -t "${PEERS_IMAGE}" "${REPO_ROOT}"
    docker build --build-arg GO_VERSION="${go_version}" -f "${SCRIPT_DIR}/Dockerfile" \
        --target bridge -t "${BRIDGE_IMAGE}" "${REPO_ROOT}"
    docker build --build-arg GO_VERSION="${go_version}" -f "${SCRIPT_DIR}/Dockerfile" \
        --target node -t "${NODE_IMAGE}" "${REPO_ROOT}"
    echo "=== The images took ${SECONDS}s ==="

    docker network create "${NETWORK}" >/dev/null
    docker run -d --name "${MOCK}" --network "${NETWORK}" --network-alias mock-api -p 127.0.0.1::8080 \
        "${PEERS_IMAGE}" /usr/local/bin/mockapi -addr :8080 >/dev/null
    MOCK_URL="http://$(docker port "${MOCK}" 8080/tcp)"
    wait_until 30 "the mock API answers" curl -sf -m 2 -o /dev/null "${MOCK_URL}/v1/health"
    MOCK_BEARER=$(mock GET /test/bearer | jq -er .bearer) || fail "the mock gives no bearer"
    VIEWER_URL=$(start_viewer "${VIEWER}") || fail "the viewer did not start"

    docker run -d --name "${NODE}" --network "${NETWORK}" --privileged --cgroupns=private \
        --tmpfs /run --tmpfs /tmp "${NODE_IMAGE}" >/dev/null
    wait_until 60 "systemd has booted in the node" node_booted
    # An address no viewer may be offered.
    node_sh 'install -d -m 1777 /run/e2e
        ip link add docker0 type bridge && ip address add 172.31.99.1/24 dev docker0 && ip link set docker0 up'
    write_config
    node_sh 'printf %s "$1" >/etc/plexd/bootstrap-token && chmod 600 /etc/plexd/bootstrap-token' "${BOOTSTRAP_TOKEN}"
    node systemctl enable --now plexd.service 2>/dev/null || fail "plexd did not start"
    wait_until 60 "plexd reports its desktop status" counter_above desktop_status_count 0
    node systemctl is-active plexd-session-helper.socket >/dev/null || fail "the helper's socket is not active"
}

main() {
    local phases="$*" phase started summary=""
    [ -n "${phases}" ] || phases=${PHASES}
    for phase in ${phases}; do
        declare -F "phase_${phase//-/_}" >/dev/null || fail "there is no phase ${phase}"
    done
    trap cleanup EXIT
    trap 'echo "FAIL: [${PHASE}] line ${LINENO}: ${BASH_COMMAND}" >&2' ERR
    setup
    summary="setup ${SECONDS}s"
    for phase in ${phases}; do
        PHASE=${phase}
        started=${SECONDS}
        echo "=== ${phase} ==="
        "phase_${phase//-/_}"
        echo "=== ${phase} PASSED in $((SECONDS - started))s ==="
        summary="${summary}, ${phase} $((SECONDS - started))s"
    done
    PASSED=1
    echo "=== ALL PASSED in ${SECONDS}s: ${summary} ==="
}

main "$@"
