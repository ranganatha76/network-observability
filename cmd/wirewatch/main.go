package main

import (
	"flag"
	"log"

	packethandler "github.com/rangd/wirewatch/packet-handler"
)

func main() {
	ifaceName := flag.String("i", "", "network interface to monitor (required)")
	flag.Parse()
	if *ifaceName == "" {
		log.Fatal("select an interface with -i (for example: -i eth0)")
	}
	if err := packethandler.Run(*ifaceName); err != nil {
		log.Fatal(err)
	}
}
