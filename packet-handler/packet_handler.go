package packethandler

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -type packet_event xdp ../bpf/xdp_packet.bpf.c -- -I../headers

// Run attaches the packet detector to ifaceName and prints each received event.
func Run(ifaceName string) error {
	// Resolve the interface name to the kernel interface index required by XDP.
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("find interface %q: %w", ifaceName, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memory lock limit: %w", err)
	}

	objects := xdpObjects{}
	// Load the generated eBPF program and its maps (including the event ring buffer)
	// into the kernel. The XDP program begins observing once it is attached below.
	if err := loadXdpObjects(&objects, nil); err != nil {
		return fmt.Errorf("load XDP objects (run `make generate` first): %w", err)
	}
	defer objects.Close()

	// Attach the detector to ingress on this interface. XDP runs before the
	// normal network stack; the C program returns XDP_PASS for observed frames.
	attached, err := link.AttachXDP(link.XDPOptions{
		Program:   objects.DetectPackets,
		Interface: iface.Index,
	})
	if err != nil {
		return fmt.Errorf("attach XDP to %s (run as root on an XDP-capable Linux interface): %w", iface.Name, err)
	}
	defer attached.Close()

	// Open the userspace reader for the same ring buffer that the BPF program
	// fills with packet metadata using bpf_ringbuf_submit.
	reader, err := ringbuf.NewReader(objects.PacketEvents)
	if err != nil {
		return fmt.Errorf("open packet event ring buffer: %w", err)
	}
	defer reader.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	go func() {
		<-stop
		// Closing the reader unblocks Read so Run can exit and detach XDP.
		_ = reader.Close()
	}()

	fmt.Printf("Watching ingress packets on %s (Ctrl+C to stop)\n", iface.Name)
	for {
		// Read waits for the next event published by the kernel. RawSample is
		// the metadata record, not the packet's payload bytes.
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			fmt.Fprintf(os.Stderr, "read packet event: %v\n", err)
			continue
		}
		if len(record.RawSample) < 48 {
			fmt.Fprintf(os.Stderr, "skip malformed packet event (%d bytes)\n", len(record.RawSample))
			continue
		}
		var event packetEvent
		// Decode bytes using the same field layout as struct packet_event in C.
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.NativeEndian, &event); err != nil {
			fmt.Fprintf(os.Stderr, "decode packet event: %v\n", err)
			continue
		}
		// Format the decoded addresses and protocol for display in the terminal.
		printEvent(event)
	}
}

func printEvent(event packetEvent) {
	fmt.Printf("[PACKET] ifindex=%d eth=%s", event.Ifindex, etherTypeName(event.EthProtocol))
	if event.IPVersion != 0 {
		addressLength := 4
		if event.IPVersion == 6 {
			addressLength = 16
		}
		fmt.Printf(" %s -> %s | %s", net.IP(event.SrcAddr[:addressLength]), net.IP(event.DstAddr[:addressLength]), protocolName(event.Protocol))
	} else {
		fmt.Print(" non-IP or truncated IP frame")
	}
	fmt.Println()
}

func protocolName(protocol uint8) string {
	switch protocol {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	default:
		return fmt.Sprintf("IP protocol %d", protocol)
	}
}

func etherTypeName(protocol uint16) string {
	switch protocol {
	case 0x0800:
		return "IPv4"
	case 0x86dd:
		return "IPv6"
	case 0x0806:
		return "ARP"
	default:
		return fmt.Sprintf("0x%04x", protocol)
	}
}

