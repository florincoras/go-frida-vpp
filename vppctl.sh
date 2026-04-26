#!/bin/bash
VPP_ROOT="${VPP_ROOT:-/scratch/fcoras/vpp}"
exec sudo "${VPP_ROOT}/build-root/install-vpp-native/vpp/bin/vppctl" -s /tmp/go-vpp/cli.sock "$@"
