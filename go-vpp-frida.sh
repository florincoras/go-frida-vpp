#!/bin/bash
#
# go-vpp-frida.sh - Run Go applications with VPP networking via Frida
#
# Usage:
#   ./go-vpp-frida.sh run ./myapp [args...]
#   ./go-vpp-frida.sh attach <PID>
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRIDA_SCRIPT="${SCRIPT_DIR}/scripts/go-vpp-hook.js"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log() {
    echo -e "${GREEN}[go-vpp-frida]${NC} $*"
}

error() {
    echo -e "${RED}[ERROR]${NC} $*" >&2
}

warn() {
    echo -e "${YELLOW}[WARNING]${NC} $*"
}

# Check prerequisites
check_prereqs() {
    local missing=0

    if ! command -v frida &> /dev/null; then
        error "frida not found. Install with: pip install frida-tools"
        missing=1
    fi

    if ! ldconfig -p | grep -q libvppcom; then
        # Not fatal — the Frida script loads libvppcom directly by path
        :
    fi

    if [ $missing -eq 1 ]; then
        exit 1
    fi

    return 0
}

# Check if VPP is running
check_vpp() {
    if ! pgrep -f 'bin/vpp ' > /dev/null; then
        warn "VPP does not appear to be running"
        warn "Start VPP with: sudo ./start-vpp.sh"
        read -p "Continue anyway? [y/N] " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            exit 1
        fi
    else
        log "VPP is running (PID: $(pgrep -f 'bin/vpp '))"
    fi
}

# Run a Go application with Frida
cmd_run() {
    local app="$1"
    shift

    if [ ! -f "${app}" ]; then
        error "Application not found: ${app}"
        exit 1
    fi

    if [ ! -x "${app}" ]; then
        error "Application is not executable: ${app}"
        exit 1
    fi

    check_prereqs
    check_vpp

    # Source env from start-vpp.sh (sets VCL_CONFIG and VPPCOM_LIB)
    if [ -f "/tmp/go-vpp/env.sh" ]; then
        . /tmp/go-vpp/env.sh
    fi

    if [ -z "${VCL_CONFIG}" ]; then
        warn "VCL_CONFIG not set — run start-vpp.sh first"
    else
        log "VCL_CONFIG=${VCL_CONFIG}"
    fi
    if [ -z "${VPPCOM_LIB}" ]; then
        warn "VPPCOM_LIB not set — VPP redirect will not work"
    else
        log "VPPCOM_LIB=${VPPCOM_LIB}"
    fi

    log "Running: ${app} $*"
    exec frida -f "${app}" -l "${FRIDA_SCRIPT}" ${FRIDA_ARGS} -- "$@"
}

# Attach to running Go process
cmd_attach() {
    local pid="$1"

    if [ -z "${pid}" ]; then
        error "Usage: $0 attach <PID>"
        exit 1
    fi

    if ! kill -0 "${pid}" 2>/dev/null; then
        error "Process ${pid} not found or not accessible"
        exit 1
    fi

    check_prereqs

    log "Attaching to process ${pid}"
    exec frida -p "${pid}" -l "${FRIDA_SCRIPT}" ${FRIDA_ARGS}
}

# Show help
cmd_help() {
    cat <<EOF
go-vpp-frida.sh - Run Go applications with VPP networking via Frida

USAGE:
    $0 <command> [options]

COMMANDS:
    run <app> [args...]    Run Go application with Frida interception
    attach <PID>           Attach to running Go process
    help                   Show this help message

ENVIRONMENT:
    VCL_CONFIG             Path to VPP VCL configuration file
    FRIDA_ARGS             Additional arguments to pass to frida

EXAMPLES:
    # Start VPP:
    sudo ./start-vpp.sh

    # TCP echo test (two terminals):
    $0 run ./examples/tcp-server 8888
    $0 run ./examples/tcp-client 192.168.20.1:8888

    # HTTP test via curl from Linux:
    $0 run ./examples/http-server 8888
    curl --noproxy '*' http://192.168.20.1:8888/
EOF
}

# Main
main() {
    if [ $# -eq 0 ]; then
        cmd_help
        exit 0
    fi

    local cmd="$1"
    shift

    case "${cmd}" in
        run)
            cmd_run "$@"
            ;;
        attach)
            cmd_attach "$@"
            ;;
        help|--help|-h)
            cmd_help
            ;;
        *)
            error "Unknown command: ${cmd}"
            echo
            cmd_help
            exit 1
            ;;
    esac
}

main "$@"
