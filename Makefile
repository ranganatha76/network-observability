CLANG ?= clang
BPF2GO ?= go run github.com/cilium/ebpf/cmd/bpf2go

.PHONY: generate build run clean

generate:
	cd packet-handler && go generate

build: generate
	go build -o bin/wirewatch ./cmd/wirewatch

run: build
	sudo ./bin/wirewatch -i $(IFACE)

clean:
	rm -f bin/wirewatch packet-handler/xdp_bpf*.go packet-handler/xdp_bpf*.o
