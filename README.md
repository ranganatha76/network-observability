# Wirewatch

Wirewatch is a Linux packet activity detector built with Go and eBPF. It attaches an XDP program to a network interface and reports each ingress Ethernet frame it can publish to its event buffer. For IPv4 and IPv6 packets, it prints source and destination addresses and the IP protocol; for other frames, such as ARP, it prints the EtherType.

The XDP program observes packets early in the Linux network path and returns `XDP_PASS`, so packets continue through the normal network stack. Wirewatch reports packet metadata only; it does not copy or print packet payloads. It watches ingress on one selected interface, not egress. The event buffer is finite, so events may be lost under heavy load; the eBPF program counts failed event reservations internally, but the current CLI does not display that counter.

## Prerequisites

- A Linux host with kernel BTF enabled and available at `/sys/kernel/btf/vmlinux`.
- A kernel with eBPF ring-buffer support (Linux 5.8 or newer) and an interface that supports XDP. Native XDP depends on the network driver; generic/SKB mode may be available if native mode is unsupported.
- Go 1.23 or newer.
- `clang`, `llvm`, `bpftool`, `libbpf` development headers (including `bpf/bpf_helpers.h`), `make`, and `ip` from `iproute2`.
- Root privileges, or equivalent capabilities, to load eBPF programs and attach XDP.

On Debian or Ubuntu, install the system build tools with:

```sh
sudo apt update
sudo apt install clang llvm bpftool libbpf-dev make iproute2
```

Install Go 1.23 or newer if your distribution does not provide it. Check the installed version and required kernel BTF file:

```sh
go version
test -r /sys/kernel/btf/vmlinux && echo "Kernel BTF is available"
```

## Build

From the `network-observability` directory, generate the kernel type header and build the Go executable. `make build` also runs `go generate` to compile the eBPF C program and generate its Go bindings.

```sh
mkdir -p headers
bpftool btf dump file /sys/kernel/btf/vmlinux format c > headers/vmlinux.h
make build
```

The executable is created at `bin/wirewatch`.

## Run

Find the interface name with `ip -br link`, then run Wirewatch with that interface. Replace `eth0` with the interface you want to observe:

```sh
ip -br link
sudo ./bin/wirewatch -i eth0
```

Example output:

```text
[PACKET] ifindex=2 eth=IPv4 192.0.2.10 -> 198.51.100.20 | TCP
[PACKET] ifindex=2 eth=ARP non-IP or truncated IP frame
```

Press Ctrl+C to stop. Wirewatch closes the reader and detaches the XDP program on exit.

## Project layout

```text
bpf/xdp_packet.bpf.c          XDP ingress detector and ring-buffer event writer
packet-handler/                Go package that loads XDP and reads packet events
cmd/wirewatch/main.go          CLI entry point
headers/vmlinux.h              Generated kernel types (not checked in)
```
