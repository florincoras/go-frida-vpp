#!/bin/bash
#
# Start VPP without DPDK on NUMA 1 for Go-Frida-VPP testing
#
# Creates an isolated VPP instance with:
#   - No DPDK (plugins disabled)
#   - CPU pinned to NUMA node 1 (cores 16+)
#   - Session layer enabled for VCL/VLS
#   - TAP interface: VPP 192.168.20.1/24, Linux tap0 192.168.20.2/24
#
# Usage:
#   ./start-vpp.sh          # start VPP
#   ./start-vpp.sh stop     # stop VPP
#   ./start-vpp.sh status   # check if running
#   ./start-vpp.sh env      # print environment variables for VCL

set -e

VPP_ROOT="${VPP_ROOT:-/scratch/fcoras/vpp}"
VPP_BUILD="${VPP_ROOT}/build-root/install-vpp-native"
VPP_BIN="${VPP_BUILD}/vpp/bin"
VPP_LIB="${VPP_BUILD}/vpp/lib/x86_64-linux-gnu"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Runtime directory — persistent across runs, cleaned on stop
RUN_DIR="/tmp/go-vpp"
VPP_LOG="${RUN_DIR}/vpp.log"
VPP_CLI="${RUN_DIR}/cli.sock"
VPP_API="${RUN_DIR}/app-api"
VPP_PID="${RUN_DIR}/vpp.pid"
VCL_CONF="${RUN_DIR}/vcl.conf"
VPP_CONF="${RUN_DIR}/startup.conf"

# NUMA 1 cores (from lscpu: NUMA node1 CPU(s): 16-31,48-63)
MAIN_CORE=16
WORKER_CORES="17-18"

die() { echo "ERROR: $*" >&2; exit 1; }

check_vpp_build() {
    [ -x "${VPP_BIN}/vpp" ]    || die "VPP binary not found at ${VPP_BIN}/vpp"
    ls "${VPP_LIB}"/libvppcom.so* &>/dev/null || die "libvppcom not found at ${VPP_LIB}"
}

write_configs() {
    mkdir -p "${RUN_DIR}" "${VPP_API}"

    cat > "${VPP_CONF}" <<EOF
unix {
  nodaemon
  log ${VPP_LOG}
  cli-listen ${VPP_CLI}
  runtime-dir ${RUN_DIR}
  pidfile ${VPP_PID}
  exec ${RUN_DIR}/setup.cmd
}

api-segment {
  prefix go-vpp
}

socksvr {
  default
}

session {
  enable
  use-app-socket-api
  evt_qs_memfd_seg
  event-queue-length 100000
  preallocated-sessions 128
  v4-session-table-buckets 20000
  v4-session-table-memory 64M
  v4-halfopen-table-buckets 20000
  v4-halfopen-table-memory 64M
  v6-session-table-buckets 20000
  v6-session-table-memory 64M
  v6-halfopen-table-buckets 20000
  v6-halfopen-table-memory 64M
}

cpu {
  main-core ${MAIN_CORE}
  corelist-workers ${WORKER_CORES}
}

buffers {
  buffers-per-numa 16384
}

plugins {
  plugin default { disable }
  plugin tap_plugin.so { enable }
}
EOF

    # Post-startup commands: create tap interface reachable from Linux
    # VPP side: 192.168.20.1/24  Linux side: tap0 at 192.168.20.2/24
    cat > "${RUN_DIR}/setup.cmd" <<EOF
create tap id 0 host-if-name tap0 host-ip4-addr 192.168.20.2/24
set interface state tap0 up
set interface ip address tap0 192.168.20.1/24
app ns add id default secret 0 if tap0
EOF

    cat > "${VCL_CONF}" <<EOF
vcl {
  heapsize 67108864
  segment-size 268435456
  add-segment-size 268435456
  rx-fifo-size 4000000
  tx-fifo-size 4000000
  app-scope-local
  app-scope-global
  app-socket-api ${RUN_DIR}/app_ns_sockets/default
}
EOF

    # Find versioned libvppcom (.so symlink crashes Go processes)
    local vppcom_lib=""
    for f in "${VPP_LIB}"/libvppcom.so.[0-9]*; do
        [ -f "$f" ] && vppcom_lib="$f" && break
    done
    vppcom_lib="${vppcom_lib:-${VPP_LIB}/libvppcom.so}"

    cat > "${RUN_DIR}/env.sh" <<EOF
export VCL_CONFIG=${VCL_CONF}
export VPPCOM_LIB=${vppcom_lib}
EOF
    chmod 644 "${RUN_DIR}/env.sh"
}

do_start() {
    check_vpp_build

    # Stop existing instance if any
    if [ -f "${VPP_PID}" ] && kill -0 "$(cat "${VPP_PID}")" 2>/dev/null; then
        echo "VPP already running (PID $(cat "${VPP_PID}")). Stopping first..."
        do_stop
        sleep 1
    fi

    write_configs

    echo "Starting VPP (no DPDK, NUMA 1: main=${MAIN_CORE} workers=${WORKER_CORES})..."

    export LD_LIBRARY_PATH="${VPP_LIB}:${LD_LIBRARY_PATH}"
    "${VPP_BIN}/vpp" -c "${VPP_CONF}" &>/dev/null &
    local pid=$!

    # Wait for CLI socket
    local n=0
    while [ $n -lt 15 ]; do
        if [ -S "${VPP_CLI}" ]; then
            sleep 1
            if kill -0 $pid 2>/dev/null; then
                # Fix socket permissions so non-root processes can connect
                chmod 777 "${RUN_DIR}"/*.sock "${RUN_DIR}"/app_ns_sockets/default 2>/dev/null || true
                echo "VPP started (PID $pid)"
                echo ""
                # Show interface state
                "${VPP_BIN}/vppctl" -s "${VPP_CLI}" show interface addr 2>/dev/null || true
                echo ""
                echo "VPP session layer:"
                "${VPP_BIN}/vppctl" -s "${VPP_CLI}" show session 2>/dev/null || true
                echo ""
                echo "Environment (${RUN_DIR}/env.sh):"
                cat "${RUN_DIR}/env.sh" | sed 's/^/  /'
                echo ""
                echo "Test TCP echo:"
                echo ""
                echo "  # Terminal 1: server"
                echo "  ./go-vpp-frida.sh run ./examples/tcp-server 8888"
                echo ""
                echo "  # Terminal 2: client via VPP (should print PASS)"
                echo "  ./go-vpp-frida.sh run ./examples/tcp-client 192.168.20.1:8888"
                echo ""
                echo "Test HTTP (curl from Linux):"
                echo ""
                echo "  # Terminal 1: server"
                echo "  ./go-vpp-frida.sh run ./examples/http-server 8888"
                echo ""
                echo "  # Terminal 2: curl via tap interface"
                echo "  curl --noproxy '*' http://192.168.20.1:8888/"
                echo ""
                echo "Or source ${RUN_DIR}/env.sh and call frida directly."
                echo ""
                return 0
            fi
        fi
        sleep 1
        n=$((n + 1))
    done

    echo "VPP failed to start. Log:"
    tail -20 "${VPP_LOG}" 2>/dev/null || true
    return 1
}

# Verify a PID belongs to our VPP instance (not some other process)
is_our_vpp() {
    local pid=$1
    # Process must be alive
    kill -0 "$pid" 2>/dev/null || return 1
    # Its cmdline must reference our config
    local cmdline
    cmdline=$(cat "/proc/$pid/cmdline" 2>/dev/null | tr '\0' ' ')
    [[ "$cmdline" == *"${VPP_CONF}"* ]]
}

do_stop() {
    if [ ! -f "${VPP_PID}" ]; then
        echo "No pidfile at ${VPP_PID} — nothing to stop"
        return 0
    fi

    local pid
    pid=$(cat "${VPP_PID}")

    if ! kill -0 "$pid" 2>/dev/null; then
        echo "PID $pid not running (stale pidfile)"
        rm -f "${VPP_PID}"
        return 0
    fi

    if ! is_our_vpp "$pid"; then
        echo "PID $pid is not our VPP instance — refusing to kill (stale pidfile?)"
        rm -f "${VPP_PID}"
        return 1
    fi

    echo "Stopping VPP (PID $pid)..."
    kill "$pid" 2>/dev/null || true

    # Wait up to 5s for graceful exit
    local n=0
    while [ $n -lt 5 ] && kill -0 "$pid" 2>/dev/null; do
        sleep 1
        n=$((n + 1))
    done

    # Force kill only if still alive
    if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
    fi

    rm -f "${VPP_PID}"
    echo "VPP stopped"
}

do_status() {
    if [ -f "${VPP_PID}" ] && kill -0 "$(cat "${VPP_PID}")" 2>/dev/null; then
        local pid
        pid=$(cat "${VPP_PID}")
        echo "VPP running (PID $pid)"

        if [ -S "${VPP_CLI}" ]; then
            echo ""
            "${VPP_BIN}/vppctl" -s "${VPP_CLI}" show version 2>/dev/null || true
            echo ""
            "${VPP_BIN}/vppctl" -s "${VPP_CLI}" show interface addr 2>/dev/null || true
            echo ""
            "${VPP_BIN}/vppctl" -s "${VPP_CLI}" show session 2>/dev/null || true
        fi

        echo ""
        echo "CPU affinity (NUMA 1):"
        taskset -cp "$pid" 2>/dev/null || true
    else
        echo "VPP not running"
        return 1
    fi
}

do_env() {
    echo "export VCL_CONFIG=${VCL_CONF}"
}

case "${1:-start}" in
    start)  do_start ;;
    stop)   do_stop ;;
    status) do_status ;;
    env)    do_env ;;
    *)      echo "Usage: $0 {start|stop|status|env}"; exit 1 ;;
esac
