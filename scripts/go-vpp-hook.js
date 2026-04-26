'use strict';

/*
 * go-vpp-hook.js - Frida Go syscall interceptor for VPP
 *
 * Hooks internal/runtime/syscall.Syscall6 — the single entry point for ALL
 * Go syscalls on linux/amd64 (Go 1.17+).
 *
 * Phase 1 (logging): Logs networking syscalls with decoded arguments.
 * Phase 2 (redirect): Redirects networking syscalls to VPP via VLS.
 *
 * Redirect mechanism:
 *   onEnter: Save args, replace RAX with SYS_GETPID to neutralize kernel syscall
 *   onLeave: Call VLS function, write result to RAX (r1) and RCX (err)
 *
 * Go 1.17+ register ABI (amd64):
 *   Input:  num=RAX  a1=RBX  a2=RCX  a3=RDI  a4=RSI  a5=R8  a6=R9
 *   Output: r1=RAX   r2=RBX  err=RCX
 */

// ===== Linux x86_64 syscall numbers =====
const SYS_READ       = 0;
const SYS_WRITE      = 1;
const SYS_CLOSE      = 3;
const SYS_GETPID     = 39;
const SYS_SOCKET     = 41;
const SYS_CONNECT    = 42;
const SYS_ACCEPT     = 43;
const SYS_SENDTO     = 44;
const SYS_RECVFROM   = 45;
const SYS_BIND       = 49;
const SYS_LISTEN     = 50;
const SYS_SETSOCKOPT = 54;
const SYS_GETSOCKOPT = 55;
const SYS_GETSOCKNAME = 51;
const SYS_GETPEERNAME = 52;
const SYS_FCNTL      = 72;
const SYS_EPOLL_CTL  = 233;
const SYS_EPOLL_PWAIT = 281;
const SYS_ACCEPT4    = 288;
const SYS_EPOLL_CREATE1 = 291;
const SYS_EXIT_GROUP = 231;

const SYS_NAME = {
    [SYS_READ]: 'read', [SYS_WRITE]: 'write', [SYS_CLOSE]: 'close',
    [SYS_SOCKET]: 'socket', [SYS_CONNECT]: 'connect', [SYS_ACCEPT]: 'accept',
    [SYS_SENDTO]: 'sendto', [SYS_RECVFROM]: 'recvfrom',
    [SYS_BIND]: 'bind', [SYS_LISTEN]: 'listen',
    [SYS_GETSOCKNAME]: 'getsockname', [SYS_GETPEERNAME]: 'getpeername',
    [SYS_SETSOCKOPT]: 'setsockopt', [SYS_GETSOCKOPT]: 'getsockopt',
    [SYS_FCNTL]: 'fcntl', [SYS_ACCEPT4]: 'accept4',
    [SYS_EPOLL_CTL]: 'epoll_ctl', [SYS_EPOLL_PWAIT]: 'epoll_pwait',
    [SYS_EPOLL_CREATE1]: 'epoll_create1',
};

// Networking syscalls that trigger lazy VPP init
const NET_SYSCALLS = new Set([
    SYS_SOCKET, SYS_CONNECT, SYS_ACCEPT, SYS_ACCEPT4,
    SYS_BIND, SYS_LISTEN, SYS_SETSOCKOPT, SYS_GETSOCKOPT,
    SYS_SENDTO, SYS_RECVFROM,
]);

// ===== VPP FD Tracking =====
const VPP_FD_OFFSET = 10000;
const fdToVlsh = new Map();     // vpp fake fd → vlsh
const socketFds = new Set();    // kernel socket fds (for Phase 1 logging)

function isVppFd(fd) { return fdToVlsh.has(fd); }
function getVlsh(fd) { return fdToVlsh.get(fd); }
function allocVppFd(vlsh) {
    const fd = vlsh + VPP_FD_OFFSET;
    fdToVlsh.set(fd, vlsh);
    return fd;
}
function freeVppFd(fd) { fdToVlsh.delete(fd); }

// ===== Socket constants =====
const AF_INET       = 2;
const AF_INET6      = 10;
const SOCK_STREAM   = 1;
const SOCK_NONBLOCK = 0x800;
const SOCK_CLOEXEC  = 0x80000;
const SOCK_TYPE_MASK = 0xf;

// Socket levels
const SOL_SOCKET = 1;
const SOL_TCP    = 6;
const SOL_IPV6   = 41;

// SOL_SOCKET options
const SO_REUSEADDR = 2;
const SO_ERROR     = 4;
const SO_BROADCAST = 6;
const SO_SNDBUF    = 7;
const SO_RCVBUF    = 8;
const SO_KEEPALIVE = 9;
const SO_REUSEPORT = 15;
const SO_PROTOCOL  = 38;
const SO_DOMAIN    = 39;

// SOL_TCP options
const TCP_NODELAY   = 1;
const TCP_KEEPIDLE  = 4;
const TCP_KEEPINTVL = 5;
const TCP_MAXSEG    = 18;

// SOL_IPV6 options
const IPV6_V6ONLY = 26;

// fcntl commands
const F_GETFD = 1;
const F_SETFD = 2;
const F_GETFL = 3;
const F_SETFL = 4;

// O_flags
const O_RDWR     = 0x2;
const O_NONBLOCK = 0x800;

// Epoll
const EPOLL_CTL_ADD = 1;
const EPOLL_CTL_DEL = 2;
const EPOLL_CTL_MOD = 3;
const EPOLLOUT = 0x4;
const EPOLLERR = 0x8;
const EPOLLHUP = 0x10;

// Errno
const EAGAIN         = 11;
const EINVAL         = 22;
const EIO            = 5;
const ECONNREFUSED   = 111;
const ETIMEDOUT      = 110;
const EINPROGRESS    = 115;

// VPPCOM_ATTR constants
const VPPCOM_ATTR_GET_FLAGS       = 2;
const VPPCOM_ATTR_SET_FLAGS       = 3;
const VPPCOM_ATTR_GET_LCL_ADDR   = 4;
const VPPCOM_ATTR_GET_PEER_ADDR  = 6;
const VPPCOM_ATTR_GET_PROTOCOL   = 9;
const VPPCOM_ATTR_GET_ERROR      = 11;
const VPPCOM_ATTR_GET_TX_FIFO_LEN = 12;
const VPPCOM_ATTR_GET_RX_FIFO_LEN = 14;
const VPPCOM_ATTR_GET_REUSEADDR  = 16;
const VPPCOM_ATTR_SET_REUSEADDR  = 17;
const VPPCOM_ATTR_SET_REUSEPORT  = 19;
const VPPCOM_ATTR_SET_BROADCAST  = 21;
const VPPCOM_ATTR_GET_V6ONLY     = 22;
const VPPCOM_ATTR_SET_V6ONLY     = 23;
const VPPCOM_ATTR_GET_KEEPALIVE  = 24;
const VPPCOM_ATTR_SET_KEEPALIVE  = 25;
const VPPCOM_ATTR_GET_TCP_NODELAY = 26;
const VPPCOM_ATTR_SET_TCP_NODELAY = 27;
const VPPCOM_ATTR_SET_TCP_KEEPIDLE  = 29;
const VPPCOM_ATTR_SET_TCP_KEEPINTVL = 31;
const VPPCOM_ATTR_SET_TCP_USER_MSS  = 33;
const VPPCOM_ATTR_GET_DOMAIN     = 38;

// Sockopt → VPPCOM_ATTR mapping for setsockopt
const SOCKOPT_SET_MAP = {
    [`${SOL_SOCKET}:${SO_REUSEADDR}`]:  VPPCOM_ATTR_SET_REUSEADDR,
    [`${SOL_SOCKET}:${SO_REUSEPORT}`]:  VPPCOM_ATTR_SET_REUSEPORT,
    [`${SOL_SOCKET}:${SO_KEEPALIVE}`]:  VPPCOM_ATTR_SET_KEEPALIVE,
    [`${SOL_SOCKET}:${SO_BROADCAST}`]:  VPPCOM_ATTR_SET_BROADCAST,
    [`${SOL_TCP}:${TCP_NODELAY}`]:      VPPCOM_ATTR_SET_TCP_NODELAY,
    [`${SOL_TCP}:${TCP_KEEPIDLE}`]:     VPPCOM_ATTR_SET_TCP_KEEPIDLE,
    [`${SOL_TCP}:${TCP_KEEPINTVL}`]:    VPPCOM_ATTR_SET_TCP_KEEPINTVL,
    [`${SOL_TCP}:${TCP_MAXSEG}`]:       VPPCOM_ATTR_SET_TCP_USER_MSS,
    [`${SOL_IPV6}:${IPV6_V6ONLY}`]:     VPPCOM_ATTR_SET_V6ONLY,
};

// Sockopt → VPPCOM_ATTR mapping for getsockopt
const SOCKOPT_GET_MAP = {
    [`${SOL_SOCKET}:${SO_ERROR}`]:      VPPCOM_ATTR_GET_ERROR,
    [`${SOL_SOCKET}:${SO_REUSEADDR}`]:  VPPCOM_ATTR_GET_REUSEADDR,
    [`${SOL_SOCKET}:${SO_KEEPALIVE}`]:  VPPCOM_ATTR_GET_KEEPALIVE,
    [`${SOL_SOCKET}:${SO_SNDBUF}`]:     VPPCOM_ATTR_GET_TX_FIFO_LEN,
    [`${SOL_SOCKET}:${SO_RCVBUF}`]:     VPPCOM_ATTR_GET_RX_FIFO_LEN,
    [`${SOL_SOCKET}:${SO_PROTOCOL}`]:   VPPCOM_ATTR_GET_PROTOCOL,
    [`${SOL_SOCKET}:${SO_DOMAIN}`]:     VPPCOM_ATTR_GET_DOMAIN,
    [`${SOL_TCP}:${TCP_NODELAY}`]:      VPPCOM_ATTR_GET_TCP_NODELAY,
    [`${SOL_IPV6}:${IPV6_V6ONLY}`]:     VPPCOM_ATTR_GET_V6ONLY,
};

// ===== VPP Epoll State =====
let vep_vlsh = -1;
let hasVppEpoll = false;

// ===== Decoding helpers =====
const AF_NAME = { 1: 'UNIX', 2: 'INET', 10: 'INET6' };

function decodeSockaddr(p, len) {
    try {
        if (p.isNull() || len < 4) return '?';
        const af = p.readU16();
        if (af === 2 && len >= 8) {
            const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
            return `${p.add(4).readU8()}.${p.add(5).readU8()}.${p.add(6).readU8()}.${p.add(7).readU8()}:${port}`;
        }
        if (af === 10 && len >= 8) {
            const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
            return `[ipv6]:${port}`;
        }
        return `af=${af}`;
    } catch (_) { return '?'; }
}

function decodeType(t) {
    const base = t & 0xf;
    const parts = [base === 1 ? 'STREAM' : base === 2 ? 'DGRAM' : String(base)];
    if (t & 0x800)   parts.push('NONBLOCK');
    if (t & 0x80000) parts.push('CLOEXEC');
    return parts.join('|');
}

function fmtSyscall(num, a1, a2, a3) {
    const name = SYS_NAME[num] || `sys_${num}`;
    switch (num) {
        case SYS_SOCKET:
            return `${name}(${AF_NAME[a1.toInt32()] || a1.toInt32()}, ${decodeType(a2.toInt32())}, ${a3.toInt32()})`;
        case SYS_BIND:
        case SYS_CONNECT:
            return `${name}(fd=${a1.toInt32()}, ${decodeSockaddr(a2, a3.toInt32())})`;
        case SYS_LISTEN:
            return `${name}(fd=${a1.toInt32()}, backlog=${a2.toInt32()})`;
        case SYS_ACCEPT:
        case SYS_ACCEPT4:
            return `${name}(fd=${a1.toInt32()})`;
        case SYS_SETSOCKOPT:
        case SYS_GETSOCKOPT:
            return `${name}(fd=${a1.toInt32()}, level=${a2.toInt32()}, opt=${a3.toInt32()})`;
        case SYS_READ:
            return `${name}(fd=${a1.toInt32()}, n=${a3.toInt32()})`;
        case SYS_WRITE:
            return `${name}(fd=${a1.toInt32()}, n=${a3.toInt32()})`;
        case SYS_CLOSE:
            return `${name}(fd=${a1.toInt32()})`;
        case SYS_FCNTL:
            return `${name}(fd=${a1.toInt32()}, cmd=${a2.toInt32()})`;
        case SYS_EPOLL_CREATE1:
            return `${name}(flags=${a1.toInt32()})`;
        case SYS_EPOLL_CTL:
            return `${name}(epfd=${a1.toInt32()}, op=${a2.toInt32()}, fd=${a3.toInt32()})`;
        default:
            return `${name}(${a1}, ${a2}, ${a3})`;
    }
}

// ===== sockaddr → vppcom_endpt_t conversion =====
//
// vppcom_endpt_t layout on x86_64 (48 bytes, with padding):
//   offset 0:  uint8_t unused
//   offset 1:  uint8_t is_ip4     (1=IPv4, 0=IPv6)
//   offset 8:  uint8_t *ip        (pointer to IP bytes)
//   offset 16: uint16_t port      (network byte order)
//   offset 24: uint64_t unused2
//   offset 32: uint32_t app_tlv_len
//   offset 40: pointer app_tlvs

function isIpv6Any(saPtr) {
    // Check if sin6_addr (offset 8, 16 bytes) is all zeros (::)
    try {
        for (let i = 0; i < 16; i++) {
            if (saPtr.add(8 + i).readU8() !== 0) return false;
        }
        return true;
    } catch (e) { return false; }
}

// Allocate endpoint+IP buffer together to prevent GC of IP data.
// Layout: [48 bytes ep][16 bytes IP data]  (64 total)
// ep.ip pointer (at ep+8) points to ep+48.
function sockaddrToEndpt(saPtr, saLen) {
    try {
        const family = saPtr.readU16();
        const port = saPtr.add(2).readU16();  // network byte order
        const buf = Memory.alloc(64);         // ep(48) + ip(16)
        for (let i = 0; i < 64; i += 8) buf.add(i).writeU64(0);  // zero all
        const ep = buf;
        const ipBuf = buf.add(48);

        ep.add(8).writePointer(ipBuf);        // ip pointer always → ipBuf

        if (family === 2 && saLen >= 8) {           // AF_INET
            Memory.copy(ipBuf, saPtr.add(4), 4);
            ep.add(1).writeU8(1);                   // is_ip4 = 1
            ep.add(16).writeU16(port);
            return ep;
        }
        if (family === 10 && saLen >= 28) {         // AF_INET6
            // Convert IPv6 any (::) to IPv4 any (0.0.0.0)
            if (isIpv6Any(saPtr)) {
                // ipBuf already zeroed = 0.0.0.0
                ep.add(1).writeU8(1);               // is_ip4 = 1
                ep.add(16).writeU16(port);
                return ep;
            }
            Memory.copy(ipBuf, saPtr.add(8), 16);
            ep.add(1).writeU8(0);                   // is_ip4 = 0
            ep.add(16).writeU16(port);
            return ep;
        }
    } catch (e) {}
    return null;
}

// ===== VPP Integration =====
let vppAvailable = false;
const vpp = {};

function tryLoadVPP() {
    // Check if already loaded
    for (const mod of Process.enumerateModules()) {
        if (mod.name.startsWith('libvppcom.so')) {
            console.log('[VPP] Library already loaded: ' + mod.name);
            return resolveVPPFunctions(mod);
        }
    }

    // Go links statically (no libc), so we read /proc/self/environ directly
    // to find VPPCOM_LIB. Falls back to 'libvppcom.so' for system installs.
    const paths = ['libvppcom.so'];
    try {
        const f = new File('/proc/self/environ', 'rb');
        const buf = f.readBytes(65536);
        f.close();
        const bytes = new Uint8Array(buf);
        let str = '';
        for (let i = 0; i < bytes.length; i++)
            str += String.fromCharCode(bytes[i]);
        for (const entry of str.split('\0')) {
            if (entry.startsWith('VPPCOM_LIB=')) {
                const p = entry.substring(11);
                console.log('[VPP] VPPCOM_LIB=' + p);
                paths.unshift(p);
                break;
            }
        }
    } catch (e) {}

    for (const p of paths) {
        try {
            const mod = Module.load(p);
            console.log('[VPP] Loaded: ' + p);
            return resolveVPPFunctions(mod);
        } catch (e) {
            console.log('[VPP] Failed to load ' + p + ': ' + e.message);
        }
    }
    return false;
}

function resolveVPPFunctions(mod) {
    const defs = {
        vls_app_create:   ['int', ['pointer']],
        vls_create:       ['int', ['uint8', 'uint8']],
        vls_close:        ['int', ['int']],
        vls_bind:         ['int', ['int', 'pointer']],
        vls_listen:       ['int', ['int', 'int']],
        vls_accept:       ['int', ['int', 'pointer', 'int']],
        vls_connect:      ['int', ['int', 'pointer']],
        vls_read:         ['int', ['int', 'pointer', 'int']],
        vls_write:        ['int', ['int', 'pointer', 'int']],
        vls_attr:         ['int', ['int', 'uint32', 'pointer', 'pointer']],
        vls_epoll_create: ['int', []],
        vls_epoll_ctl:    ['int', ['int', 'int', 'int', 'pointer']],
        vls_epoll_wait:   ['int', ['int', 'pointer', 'int', 'double']],
        vls_app_exit:     ['void', []],
    };

    let count = 0;
    for (const [name, sig] of Object.entries(defs)) {
        try {
            const addr = mod.findExportByName(name);
            if (addr) {
                vpp[name] = new NativeFunction(addr, sig[0], sig[1]);
                count++;
            }
        } catch (e) {}
    }

    console.log(`[VPP] Resolved ${count}/${Object.keys(defs).length} VLS functions`);

    if (count > 0 && vpp.vls_app_create) {
        console.log('[VPP] Functions ready (will connect on first syscall)');
        return true;
    }
    return false;
}

let vppInitAttempted = false;
function ensureVPPInit() {
    if (vppInitAttempted) return vppAvailable;
    vppInitAttempted = true;

    if (!vpp.vls_app_create) return false;

    try {
        const appName = Memory.allocUtf8String(`go-frida-${Process.id}`);
        console.log('[VPP] Connecting to VPP (vls_app_create)...');
        const rv = vpp.vls_app_create(appName);
        if (rv >= 0) {
            console.log('[VPP] Connected! Phase 2 redirect active.');
            vppAvailable = true;
            return true;
        }
        console.log('[VPP] vls_app_create returned ' + rv +
                     ' — falling back to logging mode');
    } catch (e) {
        console.log('[VPP] Init error: ' + e.message);
    }
    return false;
}

// ===== VPP Cleanup =====
// Called before process exit to properly detach from VPP.
// Without this, VPP doesn't know the app is gone and keeps
// stale listeners/sessions until the socket FD closure is processed.

let cleanupDone = false;
function vppCleanup() {
    if (cleanupDone || !vppAvailable) return;
    cleanupDone = true;

    // Close all VPP sessions
    for (const [fd, vlsh] of fdToVlsh) {
        try { vpp.vls_close(vlsh); } catch (e) {}
    }
    fdToVlsh.clear();

    // Close VPP epoll
    if (vep_vlsh >= 0) {
        try { vpp.vls_close(vep_vlsh); } catch (e) {}
        vep_vlsh = -1;
    }

    // Detach from VPP
    if (vpp.vls_app_exit) {
        try { vpp.vls_app_exit(); } catch (e) {}
    }
}

// ===== Phase 2: VPP Redirect Handlers =====

function redirectSocket(domain, type, proto) {
    const baseType = type & SOCK_TYPE_MASK;
    if (baseType !== SOCK_STREAM) return null;
    if (domain !== AF_INET && domain !== AF_INET6) return null;

    const isNb = (type & SOCK_NONBLOCK) ? 1 : 0;
    const vlsh = vpp.vls_create(0, isNb);         // VPPCOM_PROTO_TCP = 0
    if (vlsh < 0) {
        console.log(`  [VPP] vls_create failed: ${vlsh}`);
        return { r1: -1, errno: -vlsh };
    }

    const fd = allocVppFd(vlsh);
    console.log(`  [VPP] socket(${AF_NAME[domain]}, ${decodeType(type)}) → vlsh=${vlsh} fd=${fd}`);
    return { r1: fd, errno: 0 };
}

function redirectBind(fd, addrPtr, addrLen) {
    const vlsh = getVlsh(fd);
    const ep = sockaddrToEndpt(addrPtr, addrLen);
    if (!ep) return { r1: -1, errno: EINVAL };

    const addr = decodeSockaddr(addrPtr, addrLen);
    const rv = vpp.vls_bind(vlsh, ep);
    console.log(`  [VPP] bind(vlsh=${vlsh}, ${addr}) = ${rv}`);
    if (rv < 0) return { r1: -1, errno: -rv };
    return { r1: 0, errno: 0 };
}

function redirectListen(fd, backlog) {
    const vlsh = getVlsh(fd);
    const rv = vpp.vls_listen(vlsh, backlog);
    console.log(`  [VPP] listen(vlsh=${vlsh}, backlog=${backlog}) = ${rv}`);
    if (rv < 0) return { r1: -1, errno: -rv };
    return { r1: 0, errno: 0 };
}

function redirectAccept(fd, addrPtr, addrLenPtr, flags) {
    const vlsh = getVlsh(fd);
    const buf = Memory.alloc(64);  // ep(48) + ip(16)
    for (let i = 0; i < 64; i += 8) buf.add(i).writeU64(0);
    const peerEp = buf;
    const peerIp = buf.add(48);
    peerEp.add(8).writePointer(peerIp);

    const newVlsh = vpp.vls_accept(vlsh, peerEp, flags);
    if (newVlsh < 0) {
        return { r1: -1, errno: -newVlsh };
    }

    const newFd = allocVppFd(newVlsh);
    console.log(`  [VPP] accept(vlsh=${vlsh}) → new vlsh=${newVlsh} fd=${newFd}`);

    // Write peer address back to caller's buffer
    if (addrPtr && !addrPtr.isNull()) {
        try {
            const isIp4 = peerEp.add(1).readU8();
            const pip = peerEp.add(8).readPointer();
            const pport = peerEp.add(16).readU16();
            if (isIp4) {
                addrPtr.writeU16(AF_INET);
                addrPtr.add(2).writeU16(pport);
                Memory.copy(addrPtr.add(4), pip, 4);
                if (addrLenPtr && !addrLenPtr.isNull()) addrLenPtr.writeU32(16);
            } else {
                addrPtr.writeU16(AF_INET6);
                addrPtr.add(2).writeU16(pport);
                addrPtr.add(4).writeU32(0);                     // flowinfo
                Memory.copy(addrPtr.add(8), pip, 16);
                addrPtr.add(24).writeU32(0);                    // scope_id
                if (addrLenPtr && !addrLenPtr.isNull()) addrLenPtr.writeU32(28);
            }
        } catch (e) {}
    }

    return { r1: newFd, errno: 0 };
}

function redirectConnect(fd, addrPtr, addrLen) {
    const vlsh = getVlsh(fd);
    const ep = sockaddrToEndpt(addrPtr, addrLen);
    if (!ep) return { r1: -1, errno: EINVAL };

    const addr = decodeSockaddr(addrPtr, addrLen);

    // Non-blocking connect: vls_connect sends the connect message to VPP
    // and returns EINPROGRESS. We then poll for completion using a temporary
    // VPP epoll on this same OS thread, avoiding Go's goroutine thread
    // migration which breaks VCL's thread-local event delivery.
    const rv = vpp.vls_connect(vlsh, ep);

    if (rv === 0) {
        console.log(`  [VPP] connect(vlsh=${vlsh}, ${addr}) = 0 (immediate)`);
        return { r1: 0, errno: 0 };
    }

    if (rv !== -EINPROGRESS) {
        console.log(`  [VPP] connect(vlsh=${vlsh}, ${addr}) = ${rv}`);
        return { r1: -1, errno: -rv };
    }

    // EINPROGRESS: VPP is processing the connection. Poll for completion.
    console.log(`  [VPP] connect(vlsh=${vlsh}, ${addr}) EINPROGRESS, polling...`);

    const tmpEp = vpp.vls_epoll_create();
    if (tmpEp < 0) {
        console.log(`  [VPP] connect poll: vls_epoll_create failed: ${tmpEp}`);
        return { r1: -1, errno: EIO };
    }

    const evBuf = Memory.alloc(12);
    evBuf.writeU32(EPOLLOUT | EPOLLERR | EPOLLHUP);
    evBuf.add(4).writeU64(vlsh);
    const ctlRv = vpp.vls_epoll_ctl(tmpEp, EPOLL_CTL_ADD, vlsh, evBuf);
    if (ctlRv < 0) {
        console.log(`  [VPP] connect poll: vls_epoll_ctl failed: ${ctlRv}`);
        vpp.vls_close(tmpEp);
        return { r1: -1, errno: EIO };
    }

    // Poll with 10ms timeout, up to 500 iterations (5 seconds)
    const resBuf = Memory.alloc(12);
    for (let i = 0; i < 500; i++) {
        const n = vpp.vls_epoll_wait(tmpEp, resBuf, 1, 0.01);
        if (n > 0) {
            const events = resBuf.readU32();
            if (events & EPOLLOUT) {
                vpp.vls_close(tmpEp);
                console.log(`  [VPP] connect(vlsh=${vlsh}, ${addr}) = 0 (polled ${i + 1}x)`);
                return { r1: 0, errno: 0 };
            }
            if (events & (EPOLLERR | EPOLLHUP)) {
                vpp.vls_close(tmpEp);
                console.log(`  [VPP] connect(vlsh=${vlsh}, ${addr}) failed: events=0x${events.toString(16)}`);
                return { r1: -1, errno: ECONNREFUSED };
            }
        }
    }

    // Timeout after 5 seconds
    vpp.vls_close(tmpEp);
    console.log(`  [VPP] connect(vlsh=${vlsh}, ${addr}) timed out after 5s`);
    return { r1: -1, errno: ETIMEDOUT };
}

function redirectRead(fd, bufPtr, count) {
    const vlsh = getVlsh(fd);
    let rv = vpp.vls_read(vlsh, bufPtr, count);

    // On EAGAIN, poll briefly for data arrival. Go's epoll-based wait
    // has thread-migration issues with VCL's thread-local event delivery.
    // Use vls_epoll_wait to process VPP events while waiting.
    if (rv === -EAGAIN && vep_vlsh >= 0) {
        const pollBuf = Memory.alloc(12);
        for (let i = 0; i < 50; i++) {  // up to ~500ms
            vpp.vls_epoll_wait(vep_vlsh, pollBuf, 1, 0.01);
            rv = vpp.vls_read(vlsh, bufPtr, count);
            if (rv !== -EAGAIN) break;
        }
    }

    if (rv > 0) {
        console.log(`  [VPP] read(vlsh=${vlsh}, ${count}) = ${rv}`);
    } else if (rv !== -EAGAIN) {
        console.log(`  [VPP] read(vlsh=${vlsh}, ${count}) = ${rv}`);
    }
    if (rv < 0) return { r1: -1, errno: -rv };
    return { r1: rv, errno: 0 };
}

function redirectWrite(fd, bufPtr, count) {
    const vlsh = getVlsh(fd);
    let written = 0;
    while (written < count) {
        const rv = vpp.vls_write(vlsh, bufPtr.add(written), count - written);
        if (rv < 0) {
            if (written > 0) break;   // partial write already done
            console.log(`  [VPP] write(vlsh=${vlsh}, ${count}) = ${rv}`);
            return { r1: -1, errno: -rv };
        }
        written += rv;
    }
    console.log(`  [VPP] write(vlsh=${vlsh}, ${count}) = ${written}`);
    return { r1: written, errno: 0 };
}

function redirectClose(fd) {
    const vlsh = getVlsh(fd);
    freeVppFd(fd);
    const rv = vpp.vls_close(vlsh);
    console.log(`  [VPP] close(vlsh=${vlsh}) = ${rv >= 0 ? 0 : rv}`);
    if (rv < 0) return { r1: -1, errno: -rv };
    return { r1: 0, errno: 0 };
}

function redirectSetsockopt(fd, level, opt, optvalPtr, optlen) {
    const vlsh = getVlsh(fd);
    const attr = SOCKOPT_SET_MAP[`${level}:${opt}`];
    if (attr === undefined) {
        // Unrecognized option — return success like LDP does for no-ops
        return { r1: 0, errno: 0 };
    }

    const valBuf = Memory.alloc(4);
    const lenBuf = Memory.alloc(4);
    valBuf.writeU32(optvalPtr.readU32());
    lenBuf.writeU32(4);
    const rv = vpp.vls_attr(vlsh, attr, valBuf, lenBuf);
    console.log(`  [VPP] setsockopt(vlsh=${vlsh}, level=${level}, opt=${opt}) = ${rv}`);
    if (rv < 0) return { r1: -1, errno: -rv };
    return { r1: 0, errno: 0 };
}

function redirectGetsockopt(fd, level, opt, optvalPtr, optlenPtr) {
    const vlsh = getVlsh(fd);
    const attr = SOCKOPT_GET_MAP[`${level}:${opt}`];
    if (attr === undefined) {
        // Unrecognized option — return success with zeroed value
        try { optvalPtr.writeS32(0); optlenPtr.writeU32(4); } catch (e) {}
        return { r1: 0, errno: 0 };
    }

    const valBuf = Memory.alloc(4);
    const lenBuf = Memory.alloc(4);
    lenBuf.writeU32(4);
    const rv = vpp.vls_attr(vlsh, attr, valBuf, lenBuf);
    if (rv < 0) return { r1: -1, errno: -rv };

    try {
        optvalPtr.writeS32(valBuf.readS32());
        optlenPtr.writeU32(lenBuf.readU32());
    } catch (e) {}
    return { r1: 0, errno: 0 };
}

function redirectFcntl(fd, cmd, arg) {
    const vlsh = getVlsh(fd);
    if (cmd === F_GETFL) {
        const valBuf = Memory.alloc(4);
        const lenBuf = Memory.alloc(4);
        lenBuf.writeU32(4);
        const rv = vpp.vls_attr(vlsh, VPPCOM_ATTR_GET_FLAGS, valBuf, lenBuf);
        if (rv < 0) return { r1: -1, errno: -rv };
        // VPP returns O_NONBLOCK in flags; add O_RDWR for compatibility
        return { r1: valBuf.readU32() | O_RDWR, errno: 0 };
    }
    if (cmd === F_SETFL) {
        const valBuf = Memory.alloc(4);
        const lenBuf = Memory.alloc(4);
        valBuf.writeU32(arg & O_NONBLOCK);
        lenBuf.writeU32(4);
        const rv = vpp.vls_attr(vlsh, VPPCOM_ATTR_SET_FLAGS, valBuf, lenBuf);
        if (rv < 0) return { r1: -1, errno: -rv };
        return { r1: 0, errno: 0 };
    }
    if (cmd === F_GETFD) return { r1: 1, errno: 0 };   // FD_CLOEXEC
    if (cmd === F_SETFD) return { r1: 0, errno: 0 };   // no-op for VPP sessions
    return { r1: 0, errno: 0 };
}

function endptToSockaddr(ep, saPtr, saLenPtr) {
    // Convert vppcom_endpt_t back to sockaddr_in/sockaddr_in6
    const isIp4 = ep.add(1).readU8();
    const ipPtr = ep.add(8).readPointer();
    const port = ep.add(16).readU16();   // network byte order

    if (isIp4) {
        saPtr.writeU16(AF_INET);
        saPtr.add(2).writeU16(port);
        Memory.copy(saPtr.add(4), ipPtr, 4);
        for (let i = 8; i < 16; i++) saPtr.add(i).writeU8(0);
        if (saLenPtr && !saLenPtr.isNull()) saLenPtr.writeU32(16);
    } else {
        saPtr.writeU16(AF_INET6);
        saPtr.add(2).writeU16(port);
        saPtr.add(4).writeU32(0);        // flowinfo
        Memory.copy(saPtr.add(8), ipPtr, 16);
        saPtr.add(24).writeU32(0);       // scope_id
        if (saLenPtr && !saLenPtr.isNull()) saLenPtr.writeU32(28);
    }
}

function redirectGetsockname(fd, saPtr, saLenPtr) {
    const vlsh = getVlsh(fd);
    const buf = Memory.alloc(64);        // ep(48) + ip(16)
    for (let i = 0; i < 64; i += 8) buf.add(i).writeU64(0);
    const ep = buf;
    const ipBuf = buf.add(48);
    ep.add(8).writePointer(ipBuf);
    const lenBuf = Memory.alloc(4);
    lenBuf.writeU32(48);

    const rv = vpp.vls_attr(vlsh, VPPCOM_ATTR_GET_LCL_ADDR, ep, lenBuf);
    if (rv < 0) {
        console.log(`  [VPP] getsockname(vlsh=${vlsh}) failed: ${rv}`);
        return { r1: -1, errno: -rv };
    }

    try { endptToSockaddr(ep, saPtr, saLenPtr); } catch (e) {}

    const isIp4 = ep.add(1).readU8();
    const port = ep.add(16).readU16();
    const portHost = ((port & 0xff) << 8) | ((port >> 8) & 0xff);
    console.log(`  [VPP] getsockname(vlsh=${vlsh}) → is_ip4=${isIp4} port=${portHost}`);
    return { r1: 0, errno: 0 };
}

function redirectGetpeername(fd, saPtr, saLenPtr) {
    const vlsh = getVlsh(fd);
    const buf = Memory.alloc(64);
    for (let i = 0; i < 64; i += 8) buf.add(i).writeU64(0);
    const ep = buf;
    const ipBuf = buf.add(48);
    ep.add(8).writePointer(ipBuf);
    const lenBuf = Memory.alloc(4);
    lenBuf.writeU32(48);

    const rv = vpp.vls_attr(vlsh, VPPCOM_ATTR_GET_PEER_ADDR, ep, lenBuf);
    if (rv < 0) return { r1: -1, errno: -rv };

    try { endptToSockaddr(ep, saPtr, saLenPtr); } catch (e) {}
    return { r1: 0, errno: 0 };
}

function redirectEpollCtl(epfd, op, fd, eventPtr) {
    const vlsh = getVlsh(fd);
    if (vlsh === undefined) return null;

    if (vep_vlsh < 0) {
        vep_vlsh = vpp.vls_epoll_create();
        if (vep_vlsh < 0) {
            console.log(`  [VPP] vls_epoll_create failed: ${vep_vlsh}`);
            return { r1: -1, errno: EINVAL };
        }
        hasVppEpoll = true;
        console.log(`  [VPP] vls_epoll_create → vep_vlsh=${vep_vlsh}`);
    }

    const rv = vpp.vls_epoll_ctl(vep_vlsh, op, vlsh, eventPtr);
    const opName = op === EPOLL_CTL_ADD ? 'ADD' : op === EPOLL_CTL_MOD ? 'MOD' : op === EPOLL_CTL_DEL ? 'DEL' : op;
    let evStr = '';
    try {
        const ev = eventPtr.readU32();
        evStr = ` events=0x${ev.toString(16)}`;
    } catch (e) {}
    console.log(`  [VPP] epoll_ctl(vep=${vep_vlsh}, ${opName}, vlsh=${vlsh}${evStr}) = ${rv}`);
    if (rv < 0) return { r1: -1, errno: -rv };
    return { r1: 0, errno: 0 };
}

// ===== Hook =====

function installHook(addr, name) {
    console.log(`[HOOK] ${name} @ ${addr}`);

    let abiChecked = false;
    let regABI = true;

    Interceptor.attach(addr, {
        onEnter(args) {
            let num, a1, a2, a3, a4, a5, a6;

            if (regABI) {
                num = this.context.rax.toInt32();
                a1 = this.context.rbx;
                a2 = this.context.rcx;
                a3 = this.context.rdi;
                a4 = this.context.rsi;
                a5 = this.context.r8;
                a6 = this.context.r9;
            }

            if (!abiChecked) {
                abiChecked = true;
                if (num >= 0 && num < 500) {
                    console.log(`[ABI] Register ABI confirmed (Go 1.17+). First: ${SYS_NAME[num] || num}`);
                } else {
                    regABI = false;
                    try {
                        const sp = this.context.rsp;
                        num = sp.add(8).readPointer().toInt32();
                        a1 = sp.add(16).readPointer();
                        a2 = sp.add(24).readPointer();
                        a3 = sp.add(32).readPointer();
                        a4 = sp.add(40).readPointer();
                        a5 = sp.add(48).readPointer();
                        a6 = sp.add(56).readPointer();
                        console.log(`[ABI] Stack ABI detected. First: ${SYS_NAME[num] || num}`);
                    } catch (e) {
                        console.log(`[ABI] ERROR reading stack: ${e.message}`);
                        return;
                    }
                }
            } else if (!regABI) {
                const sp = this.context.rsp;
                num = sp.add(8).readPointer().toInt32();
                a1 = sp.add(16).readPointer();
                a2 = sp.add(24).readPointer();
                a3 = sp.add(32).readPointer();
                a4 = sp.add(40).readPointer();
                a5 = sp.add(48).readPointer();
                a6 = sp.add(56).readPointer();
            }

            this._num = num;
            this._redirect = null;
            this._epollPoll = false;
            this._log = false;

            // Lazy VPP init on first networking syscall
            if (NET_SYSCALLS.has(num) && !vppInitAttempted) {
                ensureVPPInit();
            }

            // Clean up VPP sessions before process exit
            if (num === SYS_EXIT_GROUP) {
                vppCleanup();
            }

            // ===== Phase 2: Redirect to VPP =====
            if (vppAvailable) {
                switch (num) {
                    case SYS_SOCKET: {
                        const d = a1.toInt32(), t = a2.toInt32(), p = a3.toInt32();
                        if ((d === AF_INET || d === AF_INET6) && (t & SOCK_TYPE_MASK) === SOCK_STREAM) {
                            this._redirect = () => redirectSocket(d, t, p);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_BIND: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const ap = a2, al = a3.toInt32();
                            this._redirect = () => redirectBind(fd, ap, al);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_LISTEN: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const bl = a2.toInt32();
                            this._redirect = () => redirectListen(fd, bl);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_ACCEPT:
                    case SYS_ACCEPT4: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const ap = a2, alp = a3;
                            const fl = num === SYS_ACCEPT4 ? a4.toInt32() : 0;
                            this._redirect = () => redirectAccept(fd, ap, alp, fl);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_CONNECT: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const ap = a2, al = a3.toInt32();
                            this._redirect = () => redirectConnect(fd, ap, al);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_READ: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const bp = a2, n = a3.toInt32();
                            this._redirect = () => redirectRead(fd, bp, n);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_WRITE: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const bp = a2, n = a3.toInt32();
                            this._redirect = () => redirectWrite(fd, bp, n);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_CLOSE: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            this._redirect = () => redirectClose(fd);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_SETSOCKOPT: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const lv = a2.toInt32(), op = a3.toInt32();
                            const vp = a4, vl = a5.toInt32();
                            this._redirect = () => redirectSetsockopt(fd, lv, op, vp, vl);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_GETSOCKOPT: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const lv = a2.toInt32(), op = a3.toInt32();
                            const vp = a4, lp = a5;
                            this._redirect = () => redirectGetsockopt(fd, lv, op, vp, lp);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_GETSOCKNAME: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const ap = a2, alp = a3;
                            this._redirect = () => redirectGetsockname(fd, ap, alp);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_GETPEERNAME: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const ap = a2, alp = a3;
                            this._redirect = () => redirectGetpeername(fd, ap, alp);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_FCNTL: {
                        const fd = a1.toInt32();
                        if (isVppFd(fd)) {
                            const cmd = a2.toInt32(), arg = a3.toInt32();
                            this._redirect = () => redirectFcntl(fd, cmd, arg);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_EPOLL_CTL: {
                        const fd = a3.toInt32();    // 3rd arg = target fd
                        if (isVppFd(fd)) {
                            const epfd = a1.toInt32(), op = a2.toInt32(), evp = a4;
                            this._redirect = () => redirectEpollCtl(epfd, op, fd, evp);
                            this.context.rax = ptr(SYS_GETPID);
                        }
                        break;
                    }
                    case SYS_EPOLL_PWAIT: {
                        if (hasVppEpoll) {
                            const timeout = a4.toInt32();
                            // Reduce long/infinite timeouts so we poll VPP events
                            // periodically, but don't clamp to 1ms (causes busy-spin).
                            if (timeout < 0 || timeout > 50) {
                                this.context.rsi = ptr(50);
                            }
                            this._epollPoll = true;
                            this._epollEventsPtr = a2;
                            this._epollMaxEvents = a3.toInt32();
                        }
                        break;
                    }
                }
            }

            // Phase 1: Logging for non-redirected syscalls
            if (!this._redirect && !this._epollPoll) {
                if (NET_SYSCALLS.has(num)) {
                    this._log = true;
                } else if ((num === SYS_READ || num === SYS_WRITE || num === SYS_CLOSE) &&
                           socketFds.has(a1.toInt32())) {
                    this._log = true;
                } else if (num === SYS_EPOLL_CTL || num === SYS_EPOLL_CREATE1 || num === SYS_FCNTL) {
                    if (num === SYS_EPOLL_CREATE1 ||
                        (num === SYS_EPOLL_CTL) ||
                        (num === SYS_FCNTL && socketFds.has(a1.toInt32()))) {
                        this._log = true;
                    }
                }

                if (this._log) {
                    this._a1 = a1;
                    this._fmt = fmtSyscall(num, a1, a2, a3);
                }
            }
        },

        onLeave(retval) {
            // Phase 2: Return VPP result
            if (this._redirect) {
                const result = this._redirect();
                if (result) {
                    this.context.rax = ptr(result.r1);
                    this.context.rcx = ptr(result.errno);
                }
                return;
            }

            // Epoll: append VPP events after kernel events
            if (this._epollPoll) {
                let total = this.context.rax.toInt32();
                const err = this.context.rcx.toInt32();

                if (vep_vlsh >= 0) {
                    const maxEv = this._epollMaxEvents;
                    const remaining = maxEv - Math.max(total, 0);
                    if (remaining > 0) {
                        const buf = Memory.alloc(12 * remaining);
                        // Non-blocking poll to avoid holding mq lock (which
                        // causes VPP worker threads to set mq_congested,
                        // blocking session allocation for incoming connections)
                        const n = vpp.vls_epoll_wait(vep_vlsh, buf, remaining, 0);
                        if (n > 0) {
                            const startOff = Math.max(total, 0);
                            Memory.copy(
                                this._epollEventsPtr.add(startOff * 12),
                                buf, n * 12
                            );
                            // Dump event details
                            for (let i = 0; i < n; i++) {
                                const evts = buf.add(i * 12).readU32();
                                const data = buf.add(i * 12 + 4).readU64();
                                console.log(`  [VPP] epoll event[${i}]: events=0x${evts.toString(16)} data=${data}`);
                            }
                            total = startOff + n;
                            this.context.rax = ptr(total);
                            this.context.rcx = ptr(0);
                        } else if (n < 0) {
                            console.log(`  [VPP] vls_epoll_wait(vep=${vep_vlsh}) error: ${n}`);
                        }
                    }
                }
                return;
            }

            // Phase 1: Log kernel syscall results
            if (!this._log) return;

            const r1 = this.context.rax.toInt32();
            const err = this.context.rcx.toInt32();

            if (this._num === SYS_SOCKET && r1 >= 0 && err === 0) {
                socketFds.add(r1);
            }
            if ((this._num === SYS_ACCEPT || this._num === SYS_ACCEPT4) && r1 >= 0 && err === 0) {
                socketFds.add(r1);
            }
            if (this._num === SYS_CLOSE) {
                socketFds.delete(this._a1.toInt32());
            }

            const errStr = err !== 0 ? ` errno=${err}` : '';
            console.log(`  ${this._fmt} = ${r1}${errStr}`);
        }
    });
}

// ===== Find Go syscall entry points =====

function findTargets() {
    const results = [];
    const seen = new Set();

    const patterns = [
        'internal/runtime/syscall.Syscall6',
        '*runtime*syscall*Syscall6',
        '*runtime*syscall.Syscall6',
    ];

    for (const pat of patterns) {
        try {
            for (const addr of DebugSymbol.findFunctionsMatching(pat)) {
                const key = addr.toString();
                if (seen.has(key)) continue;
                seen.add(key);
                const sym = DebugSymbol.fromAddress(addr);
                results.push({ addr, name: sym.name || key });
            }
        } catch (_) {}
    }

    if (results.length === 0) {
        const fallback = [
            'syscall.Syscall', 'syscall.Syscall6',
            '*syscall.Syscall', '*syscall.Syscall6',
        ];
        for (const pat of fallback) {
            try {
                for (const addr of DebugSymbol.findFunctionsMatching(pat)) {
                    const key = addr.toString();
                    if (seen.has(key)) continue;
                    seen.add(key);
                    const sym = DebugSymbol.fromAddress(addr);
                    const n = sym.name || key;
                    if (!n.includes('internal/') && !n.includes('-fm') && !n.includes('.abi')) {
                        results.push({ addr, name: n });
                    }
                }
            } catch (_) {}
        }
    }

    return results;
}

// ===== Main =====

(function main() {
    console.log('');
    console.log('=== Go-VPP Syscall Interceptor ===');
    console.log(`PID ${Process.id}  ${Process.arch}`);
    console.log('');

    const targets = findTargets();
    if (targets.length === 0) {
        console.log('ERROR: No Go syscall functions found.');
        console.log('Binary must have symbols (build without -ldflags="-s -w").');
        try {
            const all = DebugSymbol.findFunctionsMatching('*yscall*');
            console.log(`Found ${all.length} *yscall* symbols:`);
            for (let i = 0; i < Math.min(all.length, 15); i++) {
                const s = DebugSymbol.fromAddress(all[i]);
                console.log(`  ${s.name} @ ${all[i]}`);
            }
        } catch (_) {}
        return;
    }

    for (const t of targets) {
        try {
            installHook(t.addr, t.name);
        } catch (e) {
            console.log(`[HOOK] FAILED ${t.name}: ${e.message}`);
        }
    }

    // Load libvppcom eagerly on Frida's injector thread (proper C stack).
    // Loading inside the syscall interceptor would overflow Go's goroutine stacks.
    console.log('');
    if (tryLoadVPP()) {
        console.log('[VPP] Will connect to VPP on first networking syscall');
    } else {
        console.log('[VPP] libvppcom not available — logging mode only');
        console.log('      Set VPPCOM_LIB=/path/to/libvppcom.so if not in default search path');
    }
    console.log('');
    console.log('=== Hooks active ===');
    console.log('');

    // When Frida detaches (quit / Ctrl+C), skip VPP cleanup —
    // vls_close/vls_app_exit can block waiting for VPP acks and
    // hang the Frida shutdown. The OS will clean up on process exit.
    Script.bindWeak(globalThis, () => {
        cleanupDone = true;
    });
})();
