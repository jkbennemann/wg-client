// stale-reset-lab — root-only experiment for resetting TCP connections that are stranded on
// a tunnel address that has gone away (see Sources/Helper/StaleConnections.swift).
//
// It answers, on this Mac's kernel:
//   1. Does root see other users' TCP PCBs in net.inet.tcp.pcblist64, with sequence numbers?
//      Does a PCB's inp_gencnt stay put, and do newer PCBs get a larger one?
//   2. Baseline: what a connected socket does once its local address disappears (the hang).
//   3. Does a forged RST reach the connection, for every combination of
//        family:    IPv4, IPv6
//        state:     ESTABLISHED (idle, blocked in recv), ESTABLISHED (writing), SYN_SENT
//        placement: where the local address A is when the RST is injected
//                     lo0     A is a lo0 alias (control case)
//                     utun    A sits on a utun as `inet A A` (p2p), like the helper assigns it
//                     gone>lo0 A was on a utun that was destroyed, then A is aliased on lo0
//                     gone    A was on a utun that was destroyed (only for the helper, which
//                             aliases lo0 itself)
//        strategy:  bpf     write to lo0 through /dev/bpf (DLT_NULL, header complete)
//                   raw     raw IPv4 socket with IP_HDRINCL (IPv4 only)
//                   helper  the helper binary's own implementation:
//                           `wireguard-client-helper --reset-connections <A>`
//   4. Same-address handover (two tunnels with the same address, make-before-break): A was on
//      an old utun and a new utun at once, the old one is closed, A lives on the new one.
//      IPv6 drops lo0 input for an address on a utun (ip6 check_interface, "hybrid"), so:
//        bpf+dup  A also aliased on lo0 for the moment of the reset, then that copy removed
//        move     A taken off the new utun, aliased on lo0, reset, put back on the utun
//      Each such row then checks the new utun still works: A still on it, the route for A,
//      and a SYN written into the utun (as wireguard-go would) answered with a SYN|ACK.
//
// Safety: it only adds/removes lo0 aliases in 198.18.0.0/15 and 2001:2::/48 (benchmarking
// ranges, RFC 2544/5180), creates its own utun interfaces through the utun control socket
// (they and their routes vanish when it exits) and adds host routes only via those utuns.
// It refuses to start if any lab address is already assigned anywhere, and removes what it
// added on exit, Ctrl-C or SIGTERM. No pf changes.
//
// Build/run: scripts/dev/stale-reset-lab.sh (compiles unprivileged, runs under sudo).

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <netinet/in_pcb.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/tcp_fsm.h>
#include <netinet/tcp_var.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define A4 "198.18.0.1"   // the "tunnel" address the connection is bound to
#define R4 "198.18.0.2"   // the "remote" end (a lo0 alias, so the handshake completes locally)
#define X4 "198.18.1.1"   // a remote nobody answers: routed into the lab utun
#define A6 "2001:2::a"
#define R6 "2001:2::b"
#define X6 "2001:2::1:1"
#define H4 "198.18.1.2"   // the peer of the health check after a handover row
#define H6 "2001:2::1:2"

static int verbose;
static int wait_ms = 2000;       // how long a row waits for the socket to fail
static int baseline_ms = 5000;   // how long the baseline waits
static const char *helper_path;
static char row_utun[IFNAMSIZ];   // the utun A is on in the current row, if any
static int expect_no_effect;      // the current row is a control expected to show no effect

static int wait_v6_ready(const char *ifname, const char *addr);

static uint64_t now_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static double ms_since(uint64_t t) { return (double)(now_ns() - t) / 1e6; }

// MARK: - Cleanup bookkeeping

struct alias { int v6; char addr[64]; int used; };
static struct alias aliases[16];
static int utuns[16];
static int nutuns;

static int run_argv(const char *const argv[], int quiet) {
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (quiet) {
        posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
        posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    }
    pid_t pid;
    int rc = posix_spawn(&pid, argv[0], &fa, NULL, (char *const *)argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) return -1;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (verbose) {
        fprintf(stderr, "  $");
        for (int i = 0; argv[i]; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, "  -> %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int alias_add(int v6, const char *addr) {
    char cidr[80];
    snprintf(cidr, sizeof cidr, "%s/%d", addr, v6 ? 128 : 32);
    const char *argv[] = {"/sbin/ifconfig", "lo0", v6 ? "inet6" : "inet", cidr, "alias", NULL};
    if (run_argv(argv, !verbose) != 0) return -1;
    // The helper uses its lo0 aliases at once; say so if this kernel makes them tentative.
    if (v6 && wait_v6_ready("lo0", addr) > 0) printf("     note: lo0 alias %s was tentative (DAD) at first\n", addr);
    for (int i = 0; i < 16; i++) {
        if (!aliases[i].used) {
            aliases[i].used = 1;
            aliases[i].v6 = v6;
            strlcpy(aliases[i].addr, addr, sizeof aliases[i].addr);
            break;
        }
    }
    return 0;
}

static void alias_del(int v6, const char *addr) {
    const char *argv[] = {"/sbin/ifconfig", "lo0", v6 ? "inet6" : "inet", addr, "-alias", NULL};
    run_argv(argv, !verbose);
    for (int i = 0; i < 16; i++) {
        if (aliases[i].used && aliases[i].v6 == v6 && strcmp(aliases[i].addr, addr) == 0) aliases[i].used = 0;
    }
}

static void utun_close(int fd) {
    for (int i = 0; i < nutuns; i++) {
        if (utuns[i] == fd) {
            utuns[i] = utuns[--nutuns];
            break;
        }
    }
    close(fd);
}

// While A is aliased on lo0 after its utun is gone, a SYN_SENT socket's retransmitted SYN to
// X would follow the default route out of the Mac; a blackhole route for X keeps it local.
static int blackholed[2];

static void blackhole(int v6, int on) {
    if (blackholed[v6] == on) return;
    const char *argv[] = {"/sbin/route", "-q", "-n", on ? "add" : "delete", v6 ? "-inet6" : "-inet", "-host",
                          v6 ? X6 : X4, v6 ? "::1" : "127.0.0.1", on ? "-blackhole" : NULL, NULL};
    if (run_argv(argv, !verbose) == 0 || !on) blackholed[v6] = on;
}

static void cleanup(void) {
    while (nutuns > 0) utun_close(utuns[0]);
    blackhole(0, 0);
    blackhole(1, 0);
    for (int i = 0; i < 16; i++) {
        if (aliases[i].used) alias_del(aliases[i].v6, aliases[i].addr);
    }
}

static void on_signal(int sig) {
    (void)sig;
    // Not async-signal-safe in the strict sense, but the lab is single-purpose and about to exit.
    cleanup();
    _exit(130);
}

// MARK: - Addresses

static int parse_addr(int v6, const char *text, void *out) {
    return inet_pton(v6 ? AF_INET6 : AF_INET, text, out) == 1 ? 0 : -1;
}

static void mk_sa(int v6, const char *addr, uint16_t port, struct sockaddr_storage *ss, socklen_t *len) {
    memset(ss, 0, sizeof *ss);
    if (v6) {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)ss;
        s->sin6_len = sizeof *s;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons(port);
        parse_addr(1, addr, &s->sin6_addr);
        *len = sizeof *s;
    } else {
        struct sockaddr_in *s = (struct sockaddr_in *)ss;
        s->sin_len = sizeof *s;
        s->sin_family = AF_INET;
        s->sin_port = htons(port);
        parse_addr(0, addr, &s->sin_addr);
        *len = sizeof *s;
    }
}

static uint16_t sa_port(const struct sockaddr_storage *ss) {
    return ntohs(ss->ss_family == AF_INET6 ? ((const struct sockaddr_in6 *)ss)->sin6_port
                                           : ((const struct sockaddr_in *)ss)->sin_port);
}

// Whether `addr` is assigned to any interface; its name in `ifname` if so.
static int addr_assigned(int v6, const char *addr, char *ifname) {
    unsigned char want[16];
    parse_addr(v6, addr, want);
    struct ifaddrs *head, *ifa;
    if (getifaddrs(&head) != 0) return 0;
    int found = 0;
    for (ifa = head; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (!v6 && ifa->ifa_addr->sa_family == AF_INET &&
            memcmp(&((struct sockaddr_in *)ifa->ifa_addr)->sin_addr, want, 4) == 0) found = 1;
        if (v6 && ifa->ifa_addr->sa_family == AF_INET6 &&
            memcmp(&((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr, want, 16) == 0) found = 1;
        if (found) {
            if (ifname) strlcpy(ifname, ifa->ifa_name, IFNAMSIZ);
            break;
        }
    }
    freeifaddrs(head);
    return found;
}

// Whether `addr` is assigned to the interface `ifname`.
static int addr_on(int v6, const char *addr, const char *ifname) {
    unsigned char want[16];
    parse_addr(v6, addr, want);
    struct ifaddrs *head, *ifa;
    if (getifaddrs(&head) != 0) return 0;
    int found = 0;
    for (ifa = head; ifa && !found; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || strcmp(ifa->ifa_name, ifname) != 0) continue;
        if (!v6 && ifa->ifa_addr->sa_family == AF_INET &&
            memcmp(&((struct sockaddr_in *)ifa->ifa_addr)->sin_addr, want, 4) == 0) found = 1;
        if (v6 && ifa->ifa_addr->sa_family == AF_INET6 &&
            memcmp(&((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr, want, 16) == 0) found = 1;
    }
    freeifaddrs(head);
    return found;
}

// IPv6 addresses go through DAD on some interfaces; a tentative address is not "ours" yet.
// The helper's addresses have long been settled, so wait the way time would.
static int wait_v6_ready(const char *ifname, const char *addr) {
    for (int i = 0; i < 40; i++) {
        char cmd[128];
        snprintf(cmd, sizeof cmd, "/sbin/ifconfig %s", ifname);
        FILE *f = popen(cmd, "r");
        if (!f) return 0;
        char line[256];
        int tentative = 0, present = 0;
        while (fgets(line, sizeof line, f)) {
            if (strstr(line, addr)) {
                present = 1;
                if (strstr(line, "tentative")) tentative = 1;
            }
        }
        pclose(f);
        if (present && !tentative) return i;
        usleep(100000);
    }
    return 40;
}

// MARK: - utun

static int utun_open(char *name) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return -1;
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof info.ctl_name);
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) { close(fd); return -1; }
    struct sockaddr_ctl sc = {0};
    sc.sc_len = sizeof sc;
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = info.ctl_id;
    sc.sc_unit = 0;  // next free utun
    if (connect(fd, (struct sockaddr *)&sc, sizeof sc) < 0) { close(fd); return -1; }
    socklen_t len = IFNAMSIZ;
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &len) < 0) { close(fd); return -1; }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    utuns[nutuns++] = fd;
    return fd;
}

// The helper's form: `ifconfig utunN inet A A alias` / `ifconfig utunN inet6 A/128 alias`.
static int utun_assign(const char *ifname, int v6, const char *addr) {
    int rc;
    if (v6) {
        char cidr[80];
        snprintf(cidr, sizeof cidr, "%s/128", addr);
        const char *argv[] = {"/sbin/ifconfig", ifname, "inet6", cidr, "alias", NULL};
        rc = run_argv(argv, !verbose);
    } else {
        const char *argv[] = {"/sbin/ifconfig", ifname, "inet", addr, addr, "alias", NULL};
        rc = run_argv(argv, !verbose);
    }
    const char *up[] = {"/sbin/ifconfig", ifname, "mtu", "1420", "up", NULL};
    if (rc == 0) rc = run_argv(up, !verbose);
    if (rc == 0 && v6) wait_v6_ready(ifname, addr);
    return rc;
}

// Packets the kernel sent into the utun within `ms`; the first one's family and TCP flags.
static int utun_drain(int fd, int ms, int *first_tcp_flags) {
    int count = 0;
    uint64_t start = now_ns();
    if (first_tcp_flags) *first_tcp_flags = -1;
    while (ms_since(start) < ms) {
        unsigned char buf[2048];
        ssize_t n = read(fd, buf, sizeof buf);
        if (n > 4) {
            if (count == 0 && first_tcp_flags) {
                uint32_t af;
                memcpy(&af, buf, 4);
                af = ntohl(af);
                size_t off = af == AF_INET6 ? 4 + 40 : 4 + (size_t)((buf[4] & 0x0f) * 4);
                int proto = af == AF_INET6 ? buf[4 + 6] : buf[4 + 9];
                if (proto == IPPROTO_TCP && (size_t)n > off + 13) *first_tcp_flags = buf[off + 13];
            }
            count++;
            continue;
        }
        usleep(1000);
    }
    return count;
}

// Whether a TCP packet with exactly `flags` comes out of the utun within `ms`; other packets
// (neighbor discovery, MLD) are skipped.
static int utun_wait_tcp(int fd, int ms, int flags) {
    uint64_t start = now_ns();
    while (ms_since(start) < ms) {
        unsigned char buf[2048];
        ssize_t n = read(fd, buf, sizeof buf);
        if (n <= 4) {
            usleep(1000);
            continue;
        }
        uint32_t af;
        memcpy(&af, buf, 4);
        af = ntohl(af);
        size_t off = af == AF_INET6 ? 4 + 40 : 4 + (size_t)((buf[4] & 0x0f) * 4);
        int proto = af == AF_INET6 ? buf[4 + 6] : buf[4 + 9];
        if (proto == IPPROTO_TCP && (size_t)n > off + 13 && buf[off + 13] == flags) return 1;
    }
    return 0;
}

// MARK: - PCB list

struct pcbinfo {
    int found;
    int state;
    uint32_t rcv_nxt, last_ack_sent, snd_nxt, snd_max, iss, irs;
    uint64_t gencnt;
    uid_t uid;
};

static char *read_pcblist(size_t *out_len) {
    for (int attempt = 0; attempt < 5; attempt++) {
        size_t len = 0;
        if (sysctlbyname("net.inet.tcp.pcblist64", NULL, &len, NULL, 0) != 0) return NULL;
        len += len / 2 + 4096;
        char *buf = malloc(len);
        if (sysctlbyname("net.inet.tcp.pcblist64", buf, &len, NULL, 0) == 0) {
            *out_len = len;
            return buf;
        }
        free(buf);
        if (errno != ENOMEM) return NULL;
    }
    return NULL;
}

typedef int (*pcb_visit)(const struct xtcpcb64 *x, void *ctx);

static uint64_t pcb_walk(pcb_visit visit, void *ctx) {
    size_t len;
    char *buf = read_pcblist(&len);
    if (!buf) return 0;
    struct xinpgen *head = (struct xinpgen *)buf;
    uint64_t gen = head->xig_gen;
    char *p = buf + head->xig_len;
    while (p + sizeof(struct xinpgen) <= buf + len) {
        struct xinpgen *g = (struct xinpgen *)p;
        if (g->xig_len <= sizeof(struct xinpgen)) break;  // the trailing xinpgen
        if (visit((const struct xtcpcb64 *)p, ctx)) break;
        p += g->xig_len;
    }
    free(buf);
    return gen;
}

struct find_ctx {
    int v6;
    unsigned char laddr[16], faddr[16];
    uint16_t lport, fport;  // network order
    struct pcbinfo *out;
};

static int find_visit(const struct xtcpcb64 *x, void *vctx) {
    struct find_ctx *c = vctx;
    const struct xinpcb64 *in = &x->xt_inpcb;
    if (in->inp_lport != c->lport || in->inp_fport != c->fport) return 0;
    if (c->v6) {
        if (!(in->inp_vflag & INP_IPV6)) return 0;
        if (memcmp(&in->inp_dependladdr.inp6_local, c->laddr, 16) != 0) return 0;
        if (memcmp(&in->inp_dependfaddr.inp6_foreign, c->faddr, 16) != 0) return 0;
    } else {
        if (!(in->inp_vflag & INP_IPV4)) return 0;
        if (memcmp(&in->inp_dependladdr.inp46_local.ia46_addr4, c->laddr, 4) != 0) return 0;
        if (memcmp(&in->inp_dependfaddr.inp46_foreign.ia46_addr4, c->faddr, 4) != 0) return 0;
    }
    struct pcbinfo *o = c->out;
    o->found = 1;
    o->state = x->t_state;
    o->rcv_nxt = x->rcv_nxt;
    o->last_ack_sent = x->last_ack_sent;
    o->snd_nxt = x->snd_nxt;
    o->snd_max = x->snd_max;
    o->iss = x->iss;
    o->irs = x->irs;
    o->gencnt = in->inp_gencnt;
    o->uid = in->xi_socket.so_uid;
    return 1;
}

// The PCB of the socket whose local end is `local` and remote end `remote`.
static uint64_t pcb_find(int v6, const struct sockaddr_storage *local, const struct sockaddr_storage *remote,
                         struct pcbinfo *out) {
    memset(out, 0, sizeof *out);
    struct find_ctx c = {.v6 = v6, .out = out};
    if (v6) {
        memcpy(c.laddr, &((const struct sockaddr_in6 *)local)->sin6_addr, 16);
        memcpy(c.faddr, &((const struct sockaddr_in6 *)remote)->sin6_addr, 16);
        c.lport = ((const struct sockaddr_in6 *)local)->sin6_port;
        c.fport = ((const struct sockaddr_in6 *)remote)->sin6_port;
    } else {
        memcpy(c.laddr, &((const struct sockaddr_in *)local)->sin_addr, 4);
        memcpy(c.faddr, &((const struct sockaddr_in *)remote)->sin_addr, 4);
        c.lport = ((const struct sockaddr_in *)local)->sin_port;
        c.fport = ((const struct sockaddr_in *)remote)->sin_port;
    }
    return pcb_walk(find_visit, &c);
}

struct count_ctx { int total, other_uid, other_uid_with_seq; };

static int count_visit(const struct xtcpcb64 *x, void *vctx) {
    struct count_ctx *c = vctx;
    c->total++;
    if (x->xt_inpcb.xi_socket.so_uid != 0) {
        c->other_uid++;
        if (x->rcv_nxt != 0 && x->xt_inpcb.inp_fport != 0) c->other_uid_with_seq++;
    }
    return 0;
}

// MARK: - Packets

static uint32_t csum_add(uint32_t sum, const void *data, size_t len) {
    const unsigned char *p = data;
    for (size_t i = 0; i + 1 < len; i += 2) sum += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (len & 1) sum += (uint32_t)(p[len - 1] << 8);
    return sum;
}

static uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

// A bare TCP segment (no options, no payload) from src:sport to dst:dport inside an IP
// header. `raw_host_order`: IPv4 ip_len/ip_off in host byte order, as BSD raw sockets with
// IP_HDRINCL take them. Returns the packet length.
static size_t build_segment(int v6, const void *src, uint16_t sport, const void *dst, uint16_t dport,
                            uint32_t seq, uint32_t ack, uint8_t flags, int raw_host_order, unsigned char *out) {
    unsigned char tcp[20] = {0};
    tcp[0] = sport >> 8; tcp[1] = sport & 0xff;
    tcp[2] = dport >> 8; tcp[3] = dport & 0xff;
    tcp[4] = seq >> 24; tcp[5] = seq >> 16; tcp[6] = seq >> 8; tcp[7] = seq;
    tcp[8] = ack >> 24; tcp[9] = ack >> 16; tcp[10] = ack >> 8; tcp[11] = ack;
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    uint32_t sum = 0;
    if (v6) {
        sum = csum_add(sum, src, 16);
        sum = csum_add(sum, dst, 16);
        unsigned char ph[8] = {0, 0, 0, 20, 0, 0, 0, IPPROTO_TCP};
        sum = csum_add(sum, ph, 8);
    } else {
        sum = csum_add(sum, src, 4);
        sum = csum_add(sum, dst, 4);
        unsigned char ph[4] = {0, IPPROTO_TCP, 0, 20};
        sum = csum_add(sum, ph, 4);
    }
    sum = csum_add(sum, tcp, 20);
    uint16_t c = csum_fold(sum);
    tcp[16] = c >> 8; tcp[17] = c & 0xff;

    if (v6) {
        unsigned char *ip = out;
        memset(ip, 0, 40);
        ip[0] = 0x60;
        ip[5] = 20;  // payload length
        ip[6] = IPPROTO_TCP;
        ip[7] = 64;
        memcpy(ip + 8, src, 16);
        memcpy(ip + 24, dst, 16);
        memcpy(ip + 40, tcp, 20);
        return 60;
    }
    unsigned char *ip = out;
    memset(ip, 0, 20);
    ip[0] = 0x45;
    ip[2] = 0; ip[3] = 40;        // total length
    ip[6] = 0x40; ip[7] = 0;      // DF
    ip[8] = 64;
    ip[9] = IPPROTO_TCP;
    memcpy(ip + 12, src, 4);
    memcpy(ip + 16, dst, 4);
    uint16_t hc = csum_fold(csum_add(0, ip, 20));
    ip[10] = hc >> 8; ip[11] = hc & 0xff;
    if (raw_host_order) {
        uint16_t len = 40, off = 0x4000;
        memcpy(ip + 2, &len, 2);
        memcpy(ip + 6, &off, 2);
    }
    memcpy(ip + 20, tcp, 20);
    return 40;
}

// The lab's own packets against vectors computed independently (Python struct + RFC 1071).
static int check_packets(void) {
    struct { int v6; const char *src, *dst; uint32_t seq, ack; uint8_t flags; const char *hex; } v[] = {
        {0, "203.0.113.7", "10.254.0.3", 0x12345678, 0, TH_RST,
         "45000028000040004006f3c7cb0071070afe000301bbc822123456780000000050040000364e0000"},
        {0, "203.0.113.7", "10.254.0.3", 0, 0x01020304, TH_RST | TH_ACK,
         "45000028000040004006f3c7cb0071070afe000301bbc8220000000001020304501400009ae40000"},
        {1, "2001:db8::1", "fd00::3", 0xdeadbeef, 0, TH_RST,
         "600000000014064020010db8000000000000000000000001fd00000000000000000000000000000301bbc822deadbeef00000000500400001da80000"},
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof v / sizeof *v; i++) {
        unsigned char src[16], dst[16], pkt[64];
        parse_addr(v[i].v6, v[i].src, src);
        parse_addr(v[i].v6, v[i].dst, dst);
        size_t len = build_segment(v[i].v6, src, 443, dst, 51234, v[i].seq, v[i].ack, v[i].flags, 0, pkt);
        char hex[200] = "";
        for (size_t j = 0; j < len; j++) snprintf(hex + 2 * j, 3, "%02x", pkt[j]);
        if (strcmp(hex, v[i].hex) != 0) {
            bad++;
            printf("packet vector %zu MISMATCH:\n  got  %s\n  want %s\n", i, hex, v[i].hex);
        }
    }
    printf("packet builder: %s\n", bad ? "MISMATCH (results below are not trustworthy)" : "matches the reference vectors");
    return bad;
}

// MARK: - Injection

static int inject_bpf(int v6, const unsigned char *pkt, size_t len, char *note, size_t notelen) {
    int fd = -1;
    for (int i = 0; i < 256 && fd < 0; i++) {
        char dev[32];
        snprintf(dev, sizeof dev, "/dev/bpf%d", i);
        fd = open(dev, O_RDWR);
        if (fd < 0 && errno != EBUSY) break;
    }
    if (fd < 0) { snprintf(note, notelen, "open /dev/bpf: %s", strerror(errno)); return -1; }
    // Capture nothing: this device only writes.
    struct bpf_insn reject = BPF_STMT(BPF_RET | BPF_K, 0);
    struct bpf_program prog = {1, &reject};
    struct ifreq ifr = {0};
    strlcpy(ifr.ifr_name, "lo0", sizeof ifr.ifr_name);
    u_int one = 1, dlt = 0;
    if (ioctl(fd, BIOCSETF, &prog) < 0 || ioctl(fd, BIOCSETIF, &ifr) < 0 || ioctl(fd, BIOCSHDRCMPLT, &one) < 0) {
        snprintf(note, notelen, "bpf setup: %s", strerror(errno));
        close(fd);
        return -1;
    }
    ioctl(fd, BIOCGDLT, &dlt);
    unsigned char frame[128];
    uint32_t af = v6 ? AF_INET6 : AF_INET;  // DLT_NULL: address family in host byte order
    memcpy(frame, &af, 4);
    memcpy(frame + 4, pkt, len);
    ssize_t n = write(fd, frame, len + 4);
    int saved = errno;
    close(fd);
    if (n != (ssize_t)(len + 4)) {
        snprintf(note, notelen, "bpf write: %s (dlt %u)", n < 0 ? strerror(saved) : "short", dlt);
        return -1;
    }
    if (dlt != DLT_NULL) snprintf(note, notelen, "lo0 DLT is %u, not DLT_NULL", dlt);
    return 0;
}

static int raw_order_known = -1;  // 1: host order works, 0: network order works

static int inject_raw(const void *src, uint16_t sport, const void *dst, uint16_t dport, uint32_t seq,
                      uint32_t ack, uint8_t flags, char *note, size_t notelen) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) { snprintf(note, notelen, "raw socket: %s", strerror(errno)); return -1; }
    int one = 1;
    setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof one);
    struct sockaddr_in to = {.sin_len = sizeof to, .sin_family = AF_INET};
    memcpy(&to.sin_addr, dst, 4);
    int rc = -1, err = 0;
    for (int host = 1; host >= 0; host--) {
        if (raw_order_known >= 0 && host != raw_order_known) continue;
        unsigned char pkt[64];
        size_t len = build_segment(0, src, sport, dst, dport, seq, ack, flags, host, pkt);
        if (sendto(fd, pkt, len, 0, (struct sockaddr *)&to, sizeof to) == (ssize_t)len) {
            raw_order_known = host;
            rc = 0;
            break;
        }
        err = errno;
    }
    close(fd);
    if (rc != 0) snprintf(note, notelen, "sendto: %s", strerror(err));
    return rc;
}

// MARK: - Waiting for the socket to fail

enum { W_RECV, W_CONNECT };

struct waiter {
    pthread_t thread;
    int fd, mode, timeout_ms;
    atomic_int done;
    int err;          // errno of the failure, 0 for EOF / success
    ssize_t ret;
    uint64_t t_done;
};

static void *waiter_main(void *arg) {
    struct waiter *w = arg;
    if (w->mode == W_RECV) {
        struct timeval tv = {w->timeout_ms / 1000, (w->timeout_ms % 1000) * 1000};
        setsockopt(w->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char c;
        w->ret = recv(w->fd, &c, 1, 0);
        w->err = w->ret < 0 ? errno : 0;
    } else {
        struct pollfd p = {w->fd, POLLOUT, 0};
        int r = poll(&p, 1, w->timeout_ms);
        if (r == 0) {
            w->ret = -1;
            w->err = EAGAIN;
        } else {
            int soerr = 0;
            socklen_t sl = sizeof soerr;
            getsockopt(w->fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
            w->ret = soerr ? -1 : 0;
            w->err = soerr;
        }
    }
    w->t_done = now_ns();
    atomic_store(&w->done, 1);
    return NULL;
}

static void waiter_start(struct waiter *w, int fd, int mode, int timeout_ms) {
    memset(w, 0, sizeof *w);
    w->fd = fd;
    w->mode = mode;
    w->timeout_ms = timeout_ms;
    pthread_create(&w->thread, NULL, waiter_main, w);
    usleep(20000);  // let it block
}

static const char *errname(int e) {
    switch (e) {
    case 0: return "EOF";
    case ECONNRESET: return "ECONNRESET";
    case ECONNREFUSED: return "ECONNREFUSED";
    case ETIMEDOUT: return "ETIMEDOUT";
    case EAGAIN: return "EAGAIN";
    case EADDRNOTAVAIL: return "EADDRNOTAVAIL";
    case EHOSTUNREACH: return "EHOSTUNREACH";
    case ENETDOWN: return "ENETDOWN";
    case ENETUNREACH: return "ENETUNREACH";
    case EPIPE: return "EPIPE";
    default: return strerror(e);
    }
}

// MARK: - Rows

enum placement { P_LO0, P_UTUN, P_GONE_REALIAS, P_GONE, P_HANDOVER };
enum strategy { S_BPF, S_RAW, S_HELPER, S_NONE, S_BPF_DUP, S_MOVE };
static const char *placement_names[] = {"lo0", "utun", "gone>lo0", "gone", "handover"};
static const char *strategy_names[] = {"bpf", "raw", "helper", "none", "bpf+dup", "move"};

static int rows_ok, rows_failed, rows_skipped, rows_expected;

static void count_row(int ok) {
    if (ok) rows_ok++;
    else if (expect_no_effect) rows_expected++;
    else rows_failed++;
}

static void row(int v6, const char *state, enum placement p, enum strategy s, const char *outcome, const char *note) {
    printf("%-4s %-12s %-9s %-7s %-34s %s\n", v6 ? "v6" : "v4", state, placement_names[p], strategy_names[s],
           outcome, note ? note : "");
    fflush(stdout);
}

static int run_helper(const char *addr, char *note, size_t notelen) {
    if (!helper_path) { snprintf(note, notelen, "no helper binary given"); return -1; }
    const char *argv[] = {helper_path, "--reset-connections", addr, NULL};
    // Its log line ("Reset 1 connection bound to …") follows on the same line.
    printf("     helper: ");
    fflush(stdout);
    int rc = run_argv(argv, 0);
    if (rc != 0) snprintf(note, notelen, "helper exited %d", rc);
    return rc == 0 ? 0 : -1;
}

// Injects the reset(s) for the PCB `info` of local `l` / remote `r` with `s`.
static int inject(int v6, enum strategy s, const char *a, const struct sockaddr_storage *l,
                  const struct sockaddr_storage *r, const struct pcbinfo *info, char *note, size_t notelen) {
    if (s == S_HELPER) return run_helper(a, note, notelen);
    if (s == S_BPF_DUP && alias_add(v6, a) != 0) {
        snprintf(note, notelen, "could not alias A on lo0 next to %s", row_utun);
        return -1;
    }
    if (s == S_MOVE) {
        const char *off[] = {"/sbin/ifconfig", row_utun, v6 ? "inet6" : "inet", a, "-alias", NULL};
        if (run_argv(off, !verbose) != 0 || alias_add(v6, a) != 0) {
            snprintf(note, notelen, "could not move A from %s to lo0", row_utun);
            return -1;
        }
    }
    const void *laddr = v6 ? (const void *)&((const struct sockaddr_in6 *)l)->sin6_addr
                           : (const void *)&((const struct sockaddr_in *)l)->sin_addr;
    const void *raddr = v6 ? (const void *)&((const struct sockaddr_in6 *)r)->sin6_addr
                           : (const void *)&((const struct sockaddr_in *)r)->sin_addr;
    uint16_t lport = sa_port(l), rport = sa_port(r);
    uint32_t seqs[2];
    int nseq = 0;
    uint32_t ack = 0;
    uint8_t flags = TH_RST;
    if (info->state == TCPS_SYN_SENT) {
        flags = TH_RST | TH_ACK;
        ack = info->snd_max != info->iss ? info->snd_max : info->iss + 1;
        seqs[nseq++] = 0;
    } else {
        // RFC 5961: XNU acts on a RST only if its sequence number is exactly last_ack_sent;
        // that trails rcv_nxt while a delayed ACK is pending.
        seqs[nseq++] = info->last_ack_sent;
        if (info->rcv_nxt != info->last_ack_sent) seqs[nseq++] = info->rcv_nxt;
    }
    for (int i = 0; i < nseq; i++) {
        int rc;
        if (s != S_RAW) {
            unsigned char pkt[64];
            size_t len = build_segment(v6, raddr, rport, laddr, lport, seqs[i], ack, flags, 0, pkt);
            rc = inject_bpf(v6, pkt, len, note, notelen);
        } else {
            rc = inject_raw(raddr, rport, laddr, lport, seqs[i], ack, flags, note, notelen);
        }
        if (rc != 0) return rc;
    }
    return 0;
}

// Undoes what `inject` set up for bpf+dup and move, once the row has its result.
static void after_inject(int v6, enum strategy s, const char *a, char *note, size_t notelen) {
    if (s == S_BPF_DUP) {
        alias_del(v6, a);  // only lo0's copy: SIOCDIFADDR on lo0
    } else if (s == S_MOVE) {
        alias_del(v6, a);
        uint64_t t = now_ns();
        utun_assign(row_utun, v6, a);
        char text[120];
        snprintf(text, sizeof text, "A back on %s, usable after %.0f ms%s", row_utun, ms_since(t),
                 v6 ? " (incl. waiting out tentative/DAD)" : "");
        if (note[0]) strlcat(note, "; ", notelen);
        strlcat(note, text, notelen);
    }
}

// The interface `route get` names for `addr`.
static void route_iface(int v6, const char *addr, char *out, size_t outlen) {
    char cmd[160];
    snprintf(cmd, sizeof cmd, "/sbin/route -n get %s %s 2>/dev/null", v6 ? "-inet6" : "-inet", addr);
    snprintf(out, outlen, "none");
    FILE *f = popen(cmd, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char *p = strstr(line, "interface:");
        if (p) {
            p += strlen("interface:");
            while (*p == ' ') p++;
            p[strcspn(p, "\n")] = 0;
            snprintf(out, outlen, "%s", p);
        }
    }
    pclose(f);
}

// After a handover row: is the new utun (`fd`, `row_utun`) still fully usable for A? A must
// still be on it (and not left on lo0), and a SYN arriving through it, written into the utun
// the way wireguard-go writes received packets, must be answered with a SYN|ACK.
static void health_check(int v6, const char *a, int fd, char *note, size_t notelen) {
    char text[220], rif[IFNAMSIZ + 8];
    int on = addr_on(v6, a, row_utun), dup = addr_on(v6, a, "lo0");
    route_iface(v6, a, rif, sizeof rif);
    const char *h = v6 ? H6 : H4;
    const char *rt[] = {"/sbin/route", "-q", "-n", "add", v6 ? "-inet6" : "-inet", "-host", h, "-interface", row_utun, NULL};
    run_argv(rt, !verbose);
    int fam = v6 ? AF_INET6 : AF_INET;
    struct sockaddr_storage ls;
    socklen_t ll;
    mk_sa(v6, a, 0, &ls, &ll);
    int lst = socket(fam, SOCK_STREAM, 0);
    int answered = 0;
    if (bind(lst, (struct sockaddr *)&ls, ll) == 0 && listen(lst, 1) == 0) {
        getsockname(lst, (struct sockaddr *)&ls, &ll);
        unsigned char src[16], dst[16], frame[4 + 64];
        parse_addr(v6, h, src);
        parse_addr(v6, a, dst);
        utun_drain(fd, 20, NULL);  // whatever was queued before
        size_t len = build_segment(v6, src, 40000, dst, sa_port(&ls), 0x10000, 0, TH_SYN, 0, frame + 4);
        uint32_t af = htonl(v6 ? AF_INET6 : AF_INET);  // utun frames: family in network order
        memcpy(frame, &af, 4);
        if (write(fd, frame, len + 4) == (ssize_t)(len + 4)) answered = utun_wait_tcp(fd, 500, TH_SYN | TH_ACK);
    }
    close(lst);
    snprintf(text, sizeof text, "after: A %s %s%s, route for A via %s, SYN in via %s %s", on ? "on" : "NOT on",
             row_utun, dup ? " AND still on lo0" : "", rif, row_utun, answered ? "answered" : "NOT answered");
    if (note[0]) strlcat(note, "; ", notelen);
    strlcat(note, text, notelen);
    if (!on || dup || !answered) strlcat(note, " => NEW TUNNEL DISTURBED", notelen);
}

// Closes a row's sockets with a reset instead of a FIN (nothing left to retransmit), while
// A is local: otherwise the server's packets to A would follow the default route off the Mac.
static void close_quietly(int v6, const char *a, int acc, int cli) {
    if (!addr_assigned(v6, a, NULL)) alias_add(v6, a);
    struct linger abort_close = {1, 0};
    setsockopt(acc, SOL_SOCKET, SO_LINGER, &abort_close, sizeof abort_close);
    setsockopt(cli, SOL_SOCKET, SO_LINGER, &abort_close, sizeof abort_close);
    close(acc);
    close(cli);
}

// Places A as the row wants it. `utun_fd`/`ifname` receive the utun if one is left open.
static int place(int v6, const char *a, enum placement p, int *utun_fd, char *ifname) {
    *utun_fd = -1;
    row_utun[0] = 0;
    if (p == P_LO0) return 0;
    alias_del(v6, a);
    int fd = utun_open(ifname);
    if (fd < 0 || utun_assign(ifname, v6, a) != 0) return -1;
    if (p == P_UTUN) {
        *utun_fd = fd;
        strlcpy(row_utun, ifname, sizeof row_utun);
        return 0;
    }
    if (p == P_HANDOVER) {
        // Make-before-break: the new tunnel comes up with the same address, the old one goes.
        char newname[IFNAMSIZ];
        int nfd = utun_open(newname);
        if (nfd < 0 || utun_assign(newname, v6, a) != 0) return -1;
        usleep(50000);
        utun_close(fd);
        if (!addr_on(v6, a, newname)) return -1;
        *utun_fd = nfd;
        strlcpy(row_utun, newname, sizeof row_utun);
        strlcpy(ifname, newname, IFNAMSIZ);
        return 0;
    }
    usleep(50000);
    utun_close(fd);  // A disappears with the interface, as when wireguard-go exits
    if (addr_assigned(v6, a, NULL)) return -1;
    if (p == P_GONE_REALIAS) return alias_add(v6, a);
    return 0;
}

static void unplace(int v6, const char *a, int utun_fd) {
    if (utun_fd >= 0) utun_close(utun_fd);
    if (addr_on(v6, a, "lo0")) alias_del(v6, a);
    blackhole(v6, 0);
    row_utun[0] = 0;
}

// An established connection A -> R, idle (blocked in recv) or writing, then A is placed and
// the reset injected. `strategy` < 0: baseline, no reset.
static void run_established(int v6, enum placement p, int strategy, int writer) {
    const char *a = v6 ? A6 : A4, *rr = v6 ? R6 : R4;
    char note[400] = "", outcome[80];
    const char *state = writer ? "ESTAB-write" : "ESTAB-idle";
    enum strategy s = strategy < 0 ? S_NONE : (enum strategy)strategy;
    if (s == S_HELPER && !helper_path) {
        rows_skipped++;
        row(v6, state, p, s, "skipped", "no helper binary given");
        return;
    }
    if (alias_add(v6, a) != 0) { row(v6, state, p, s, "setup failed", "alias A on lo0"); rows_failed++; return; }
    int fam = v6 ? AF_INET6 : AF_INET;
    struct sockaddr_storage ls, rs, cl;
    socklen_t ll, rl, cll;
    mk_sa(v6, rr, 0, &rs, &rl);
    int srv = socket(fam, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    bind(srv, (struct sockaddr *)&rs, rl);
    listen(srv, 4);
    getsockname(srv, (struct sockaddr *)&rs, &rl);
    int cli = socket(fam, SOCK_STREAM, 0);
    mk_sa(v6, a, 0, &ls, &ll);
    bind(cli, (struct sockaddr *)&ls, ll);
    if (connect(cli, (struct sockaddr *)&rs, rl) != 0) {
        snprintf(note, sizeof note, "connect: %s", strerror(errno));
        row(v6, state, p, s, "setup failed", note);
        rows_failed++;
        close(cli); close(srv); alias_del(v6, a);
        return;
    }
    int acc = accept(srv, NULL, NULL);
    cll = sizeof cl;
    getsockname(cli, (struct sockaddr *)&cl, &cll);
    char buf[16];
    send(acc, "hello", 5, 0);
    recv(cli, buf, 5, MSG_WAITALL);
    send(cli, "hi", 2, 0);
    recv(acc, buf, 2, MSG_WAITALL);
    usleep(250000);  // let delayed ACKs go out while A is still reachable

    int utun_fd = -1;
    char ifname[IFNAMSIZ] = "";
    if (place(v6, a, p, &utun_fd, ifname) != 0) {
        row(v6, state, p, s, "setup failed", "placing A");
        rows_failed++;
        close_quietly(v6, a, acc, cli);
        close(srv);
        unplace(v6, a, utun_fd);
        return;
    }

    struct waiter w;
    int limit = strategy < 0 ? baseline_ms : wait_ms;
    waiter_start(&w, cli, W_RECV, limit + 500);

    char sendnote[80] = "";
    if (writer) {
        // Some bytes leave (or fail to) after A moved; snd_nxt moves, rcv_nxt must not.
        for (int i = 0; i < 3; i++) {
            ssize_t n = send(cli, "x", 1, 0);
            if (i == 0) snprintf(sendnote, sizeof sendnote, "send() after move: %s; ", n == 1 ? "ok" : errname(errno));
            usleep(100000);
        }
    }

    struct pcbinfo info;
    pcb_find(v6, &cl, &rs, &info);
    uint64_t t0 = now_ns();
    if (strategy < 0) {
        // Baseline: keep writing (if a writer) and see whether anything ever fails.
        while (!atomic_load(&w.done) && ms_since(t0) < limit) {
            if (writer) send(cli, "x", 1, 0);
            usleep(writer ? 200000 : 5000);
        }
        pthread_join(w.thread, NULL);
        if (w.ret < 0 && w.err == EAGAIN) {
            snprintf(outcome, sizeof outcome, "still blocked after %d ms", limit);
            snprintf(note, sizeof note, "%sHANG REPRODUCED", sendnote);
        } else {
            snprintf(outcome, sizeof outcome, "%s after %.0f ms", errname(w.err), (double)(w.t_done - t0) / 1e6);
            snprintf(note, sizeof note, "%s", sendnote);
        }
        row(v6, state, p, s, outcome, note);
    } else if (!info.found) {
        pthread_join(w.thread, NULL);
        row(v6, state, p, s, "setup failed", "PCB not found in pcblist64");
        rows_failed++;
    } else {
        inject(v6, s, a, &cl, &rs, &info, note, sizeof note);  // failures land in `note`
        while (!atomic_load(&w.done) && ms_since(t0) < limit) usleep(200);
        int gone_into_utun = (s == S_RAW && utun_fd >= 0) ? utun_drain(utun_fd, 50, NULL) : 0;
        after_inject(v6, s, a, note, sizeof note);
        if (p == P_HANDOVER && utun_fd >= 0) health_check(v6, a, utun_fd, note, sizeof note);
        int ok = atomic_load(&w.done) && w.ret < 0 && w.err == ECONNRESET;
        if (atomic_load(&w.done)) {
            snprintf(outcome, sizeof outcome, "%s in %.1f ms", w.ret < 0 ? errname(w.err) : "EOF/data",
                     (double)(w.t_done - t0) / 1e6);
        } else {
            snprintf(outcome, sizeof outcome, "no effect (blocked %d ms)", limit);
        }
        char extra[600];
        snprintf(extra, sizeof extra, "%sseq=last_ack_sent%s", sendnote,
                 info.rcv_nxt != info.last_ack_sent ? " and rcv_nxt" : "");
        if (note[0]) {
            strlcat(extra, "; ", sizeof extra);
            strlcat(extra, note, sizeof extra);
        }
        if (gone_into_utun) strlcat(extra, "; packet went INTO the utun", sizeof extra);
        row(v6, state, p, s, outcome, extra);
        count_row(ok);
        if (!atomic_load(&w.done)) shutdown(cli, SHUT_RDWR);
        pthread_join(w.thread, NULL);
    }
    close_quietly(v6, a, acc, cli);
    close(srv);
    unplace(v6, a, utun_fd);
}

// A connection A -> X whose SYN vanishes into the utun (stuck in SYN_SENT), then A is placed
// and a RST|ACK injected.
static void run_synsent(int v6, enum placement p, enum strategy s) {
    const char *a = v6 ? A6 : A4, *x = v6 ? X6 : X4;
    char note[200] = "", outcome[80];
    if (s == S_HELPER && !helper_path) {
        rows_skipped++;
        row(v6, "SYN_SENT", p, s, "skipped", "no helper binary given");
        return;
    }
    char ifname[IFNAMSIZ];
    int fd = utun_open(ifname);
    if (fd < 0 || utun_assign(ifname, v6, a) != 0) {
        row(v6, "SYN_SENT", p, s, "setup failed", "utun");
        rows_failed++;
        if (fd >= 0) utun_close(fd);
        return;
    }
    char host[80];
    snprintf(host, sizeof host, "%s", x);
    const char *rt[] = {"/sbin/route", "-q", "-n", "add", v6 ? "-inet6" : "-inet", "-host", host, "-interface", ifname, NULL};
    run_argv(rt, !verbose);

    struct sockaddr_storage ls, xs, cl;
    socklen_t ll, xl, cll;
    int cli = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    mk_sa(v6, a, 0, &ls, &ll);
    mk_sa(v6, x, 443, &xs, &xl);
    bind(cli, (struct sockaddr *)&ls, ll);
    fcntl(cli, F_SETFL, O_NONBLOCK);
    int rc = connect(cli, (struct sockaddr *)&xs, xl);
    if (rc == 0 || errno != EINPROGRESS) {
        snprintf(note, sizeof note, "connect: %s", rc == 0 ? "connected?!" : strerror(errno));
        row(v6, "SYN_SENT", p, s, "setup failed", note);
        rows_failed++;
        close(cli);
        utun_close(fd);
        return;
    }
    cll = sizeof cl;
    getsockname(cli, (struct sockaddr *)&cl, &cll);
    int flags = -1;
    int syns = utun_drain(fd, 300, &flags);
    struct waiter w;
    waiter_start(&w, cli, W_CONNECT, wait_ms + 500);

    int utun_fd = fd;
    strlcpy(row_utun, ifname, sizeof row_utun);
    if (p == P_HANDOVER) {
        // The new tunnel comes up with the same address, then the old one (and its route to X) goes.
        char newname[IFNAMSIZ];
        int nfd = utun_open(newname);
        if (nfd < 0 || utun_assign(newname, v6, a) != 0) {
            row(v6, "SYN_SENT", p, s, "setup failed", "second utun");
            rows_failed++;
            shutdown(cli, SHUT_RDWR);
            pthread_join(w.thread, NULL);
            close(cli);
            if (nfd >= 0) utun_close(nfd);
            unplace(v6, a, fd);
            return;
        }
        usleep(50000);
        utun_close(fd);
        blackhole(v6, 1);
        utun_fd = nfd;
        strlcpy(row_utun, newname, sizeof row_utun);
    } else if (p != P_UTUN) {
        utun_close(fd);  // takes A and the route to X with it
        utun_fd = -1;
        row_utun[0] = 0;
        blackhole(v6, 1);
        if (p == P_GONE_REALIAS) alias_add(v6, a);
    }
    struct pcbinfo info;
    pcb_find(v6, &cl, &xs, &info);
    if (!info.found || info.state != TCPS_SYN_SENT) {
        snprintf(note, sizeof note, "PCB %s (state %d); %d packet(s) seen on utun", info.found ? "found" : "missing",
                 info.state, syns);
        row(v6, "SYN_SENT", p, s, "setup failed", note);
        rows_failed++;
        shutdown(cli, SHUT_RDWR);
        pthread_join(w.thread, NULL);
        close(cli);
        unplace(v6, a, utun_fd);
        return;
    }
    uint64_t t0 = now_ns();
    rc = inject(v6, s, a, &cl, &xs, &info, note, sizeof note);
    while (!atomic_load(&w.done) && ms_since(t0) < wait_ms) usleep(200);
    int into = (s == S_RAW && utun_fd >= 0) ? utun_drain(utun_fd, 50, NULL) : 0;
    char post[400] = "";
    after_inject(v6, s, a, post, sizeof post);
    if (p == P_HANDOVER && utun_fd >= 0) health_check(v6, a, utun_fd, post, sizeof post);
    int ok = atomic_load(&w.done) && w.ret < 0 && (w.err == ECONNREFUSED || w.err == ECONNRESET);
    if (atomic_load(&w.done)) {
        snprintf(outcome, sizeof outcome, "%s in %.1f ms", w.ret < 0 ? errname(w.err) : "connected?!",
                 (double)(w.t_done - t0) / 1e6);
    } else {
        snprintf(outcome, sizeof outcome, "no effect (blocked %d ms)", wait_ms);
    }
    char extra[700];
    snprintf(extra, sizeof extra, "SYN seen on utun: %s%s%s%s%s%s", syns ? "yes" : "no", rc ? "; " : "", rc ? note : "",
             into ? "; packet went INTO the utun" : "", post[0] ? "; " : "", post);
    row(v6, "SYN_SENT", p, s, outcome, extra);
    count_row(ok);
    shutdown(cli, SHUT_RDWR);
    pthread_join(w.thread, NULL);
    close(cli);
    unplace(v6, a, utun_fd);
}

// MARK: - PCB visibility

// A connected loopback pair; the server sends `n` bytes, the client reads them.
static int loop_pair(int n, int *cli_out, int *srv_out, int *acc_out) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&a, sizeof a) != 0 || listen(srv, 2) != 0) return -1;
    socklen_t al = sizeof a;
    getsockname(srv, (struct sockaddr *)&a, &al);
    int cli = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(cli, (struct sockaddr *)&a, sizeof a) != 0) return -1;
    int acc = accept(srv, NULL, NULL);
    char buf[64] = {0};
    send(acc, buf, n, 0);
    recv(cli, buf, n, MSG_WAITALL);
    *cli_out = cli; *srv_out = srv; *acc_out = acc;
    return 0;
}

static void endpoints(int fd, struct sockaddr_storage *l, struct sockaddr_storage *r) {
    socklen_t len = sizeof *l;
    getsockname(fd, (struct sockaddr *)l, &len);
    len = sizeof *r;
    getpeername(fd, (struct sockaddr *)r, &len);
}

static void pcb_visibility(void) {
    printf("\n== PCB visibility (net.inet.tcp.pcblist64)\n");
    struct count_ctx cc = {0};
    pcb_walk(count_visit, &cc);
    printf("all PCBs: %d; owned by uid != 0: %d, of those connected with rcv_nxt != 0: %d\n", cc.total, cc.other_uid,
           cc.other_uid_with_seq);

    // A child as nobody with its own connection; 7 bytes received, so rcv_nxt - irs == 8.
    int to_parent[2], to_child[2];
    pipe(to_parent);
    pipe(to_child);
    pid_t pid = fork();
    if (pid == 0) {
        close(to_parent[0]);
        close(to_child[1]);
        if (setgid((gid_t)-2) != 0 || setuid((uid_t)-2) != 0) _exit(1);
        int cli, srv, acc;
        if (loop_pair(7, &cli, &srv, &acc) != 0) _exit(2);
        struct sockaddr_storage l, r;
        endpoints(cli, &l, &r);
        write(to_parent[1], &l, sizeof l);
        write(to_parent[1], &r, sizeof r);
        char c;
        read(to_child[0], &c, 1);
        _exit(0);
    }
    close(to_parent[1]);
    close(to_child[0]);
    struct sockaddr_storage l, r;
    if (read(to_parent[0], &l, sizeof l) == sizeof l && read(to_parent[0], &r, sizeof r) == sizeof r) {
        struct pcbinfo info;
        pcb_find(0, &l, &r, &info);
        if (info.found) {
            printf("other process (uid %u) PCB: VISIBLE, state %d, rcv_nxt-irs=%u (expect 8) => %s\n", info.uid,
                   info.state, info.rcv_nxt - info.irs, info.rcv_nxt - info.irs == 8 ? "OK" : "MISMATCH");
        } else {
            printf("other process PCB: NOT VISIBLE to root\n");
        }
    } else {
        printf("other process PCB: child failed to set up\n");
    }
    write(to_child[1], "x", 1);
    waitpid(pid, NULL, 0);
    close(to_parent[0]);
    close(to_child[1]);

    // inp_gencnt: constant across I/O, and newer PCBs get larger ones than an earlier xig_gen.
    int c1, s1, a1, c2, s2, a2;
    if (loop_pair(5, &c1, &s1, &a1) != 0) { printf("gencnt: setup failed\n"); return; }
    struct sockaddr_storage l1, r1, l2, r2;
    endpoints(c1, &l1, &r1);
    struct pcbinfo before, after, newer;
    uint64_t gen = pcb_find(0, &l1, &r1, &before);
    char buf[64] = {0};
    send(a1, buf, 9, 0);
    recv(c1, buf, 9, MSG_WAITALL);
    send(c1, buf, 3, 0);
    pcb_find(0, &l1, &r1, &after);
    loop_pair(1, &c2, &s2, &a2);
    endpoints(c2, &l2, &r2);
    pcb_find(0, &l2, &r2, &newer);
    printf("gencnt: snapshot xig_gen=%llu; existing PCB %llu -> %llu after I/O (%s, %s); new PCB %llu (%s)\n",
           (unsigned long long)gen, (unsigned long long)before.gencnt, (unsigned long long)after.gencnt,
           before.gencnt == after.gencnt ? "stable" : "CHANGED", before.gencnt <= gen ? "<= snapshot" : "> SNAPSHOT?!",
           (unsigned long long)newer.gencnt, newer.gencnt > gen ? "> snapshot: OK" : "<= SNAPSHOT?!");
    close(c1); close(s1); close(a1); close(c2); close(s2); close(a2);
}

// MARK: - main

// Runs the helper binary on an address nobody uses; how long a whole helper process takes.
static double time_helper_run(void) {
    if (!helper_path) return -1;
    const char *argv[] = {helper_path, "--reset-connections", "198.18.255.254", NULL};
    printf("     helper: ");
    uint64_t t = now_ns();
    run_argv(argv, 0);
    return ms_since(t);
}

int main(int argc, char **argv) {
    int handover_only = 0;
    setvbuf(stdout, NULL, _IOLBF, 0);  // keeps rows and the helper's output in order when piped
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) verbose = 1;
        else if (strcmp(argv[i], "--helper") == 0 && i + 1 < argc) helper_path = argv[++i];
        else if (strcmp(argv[i], "--baseline-ms") == 0 && i + 1 < argc) baseline_ms = atoi(argv[++i]);
        else if (strcmp(argv[i], "--check-packets") == 0) return check_packets() ? 1 : 0;
        else if (strcmp(argv[i], "--handover-only") == 0) handover_only = 1;
        else {
            fprintf(stderr, "usage: %s [-v] [--helper /path/to/wireguard-client-helper] [--baseline-ms N] [--check-packets] [--handover-only]\n", argv[0]);
            return 2;
        }
    }
    if (geteuid() != 0) {
        fprintf(stderr, "stale-reset-lab must run as root (it adds lo0 aliases, creates a utun and writes to "
                        "/dev/bpf). Run it via scripts/dev/stale-reset-lab.sh, which uses sudo.\n");
        return 1;
    }
    const char *mine[][2] = {{"4", A4}, {"4", R4}, {"4", X4}, {"4", H4}, {"6", A6}, {"6", R6}, {"6", X6}, {"6", H6}};
    for (size_t i = 0; i < sizeof mine / sizeof *mine; i++) {
        char ifname[IFNAMSIZ];
        if (addr_assigned(mine[i][0][0] == '6', mine[i][1], ifname)) {
            fprintf(stderr, "%s is already assigned (on %s); refusing to run. Remove it or reboot.\n", mine[i][1], ifname);
            return 1;
        }
    }
    atexit(cleanup);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGHUP, on_signal);
    signal(SIGPIPE, SIG_IGN);

    char product[64] = "?";
    size_t plen = sizeof product;
    sysctlbyname("kern.osproductversion", product, &plen, NULL, 0);
    int checkif = -1, checkif6 = -1;
    size_t ilen = sizeof checkif;
    sysctlbyname("net.inet.ip.check_interface", &checkif, &ilen, NULL, 0);
    ilen = sizeof checkif6;
    sysctlbyname("net.inet6.ip6.check_interface", &checkif6, &ilen, NULL, 0);
    printf("== Environment\nmacOS %s; net.inet.ip.check_interface=%d net.inet6.ip6.check_interface=%d; helper: %s\n",
           product, checkif, checkif6, helper_path ? helper_path : "(none)");
    check_packets();

    pcb_visibility();

    if (alias_add(0, R4) != 0 || alias_add(1, R6) != 0) {
        fprintf(stderr, "could not alias the lab's remote addresses on lo0\n");
        return 1;
    }
    wait_v6_ready("lo0", R6);

    if (handover_only) goto handover;
    printf("\n== Baseline: local address A vanishes with its utun, no reset (waits %d ms each)\n", baseline_ms);
    printf("%-4s %-12s %-9s %-7s %-34s %s\n", "fam", "state", "A at", "inject", "outcome", "notes");
    run_established(0, P_GONE, -1, 0);
    run_established(0, P_GONE, -1, 1);
    run_established(1, P_GONE, -1, 0);

    printf("\n== Injection matrix (each row waits up to %d ms)\n", wait_ms);
    printf("%-4s %-12s %-9s %-7s %-34s %s\n", "fam", "state", "A at", "inject", "outcome", "notes");
    enum placement places[] = {P_LO0, P_UTUN, P_GONE_REALIAS};
    for (int v6 = 0; v6 <= 1; v6++) {
        for (size_t i = 0; i < 3; i++) {
            run_established(v6, places[i], S_BPF, 0);
            if (!v6) run_established(v6, places[i], S_RAW, 0);
        }
        run_established(v6, P_GONE_REALIAS, S_BPF, 1);
        run_synsent(v6, P_UTUN, S_BPF);
        if (!v6) run_synsent(v6, P_UTUN, S_RAW);
        run_synsent(v6, P_GONE_REALIAS, S_BPF);
        if (!v6) run_synsent(v6, P_GONE_REALIAS, S_RAW);
    }

handover:
    printf("\n== Same-address handover: A on the new utun when the reset comes (each row waits up to %d ms)\n", wait_ms);
    printf("%-4s %-12s %-9s %-7s %-34s %s\n", "fam", "state", "A at", "inject", "outcome", "notes");
    run_established(0, P_HANDOVER, S_BPF, 0);
    expect_no_effect = 1;  // control: the case the first lab run found broken
    run_established(1, P_HANDOVER, S_BPF, 0);
    expect_no_effect = 0;
    run_established(1, P_HANDOVER, S_BPF_DUP, 0);
    run_established(1, P_HANDOVER, S_BPF_DUP, 1);
    run_synsent(1, P_HANDOVER, S_BPF_DUP);
    run_established(1, P_HANDOVER, S_MOVE, 0);

    printf("\n== The helper's implementation (%s --reset-connections A)\n", helper_path ? helper_path : "not given");
    if (helper_path) {
        // The first exec of a freshly built binary pays for its first launch (signature and
        // malware checks); time it apart from the rows.
        double first = time_helper_run(), second = time_helper_run();
        printf("helper process, nothing to reset: first run %.0f ms, second run %.0f ms\n", first, second);
    }
    printf("%-4s %-12s %-9s %-7s %-34s %s\n", "fam", "state", "A at", "inject", "outcome", "notes");
    for (int v6 = 0; v6 <= 1; v6++) {
        if (!handover_only) {
            run_established(v6, P_UTUN, S_HELPER, 0);
            run_established(v6, P_GONE, S_HELPER, 0);
            run_established(v6, P_GONE, S_HELPER, 1);
            run_synsent(v6, P_GONE, S_HELPER);
        }
        run_established(v6, P_HANDOVER, S_HELPER, 0);
        run_synsent(v6, P_HANDOVER, S_HELPER);
    }

    printf("\n== Summary: %d rows reset as expected, %d did not, %d controls showed no effect as expected, %d skipped\n",
           rows_ok, rows_failed, rows_expected, rows_skipped);
    if (raw_order_known >= 0) printf("raw socket ip_len/ip_off: %s byte order\n", raw_order_known ? "host" : "network");
    int leftovers = 0;
    cleanup();
    const char *all[] = {A4, R4, X4, H4, A6, R6, X6, H6};
    for (int i = 0; i < 8; i++) leftovers += addr_assigned(i >= 4, all[i], NULL);
    printf("cleanup: %s\n", leftovers ? "SOME LAB ADDRESSES ARE STILL ASSIGNED" : "all lab addresses removed");
    return rows_failed ? 3 : 0;
}
