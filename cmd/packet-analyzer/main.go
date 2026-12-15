// Command packet-analyzer captures or reads Ethernet frames, decodes their
// IPv4, TCP, UDP and ICMP headers and prints them with live statistics.
//
// Usage:
//
//	sudo packet-analyzer -i eth0                     # live capture (Linux)
//	packet-analyzer -r testdata/sample.pcap          # read a pcap file
//	packet-analyzer -r capture.pcap -proto tcp -port 443
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/CristianInBits/go-packet-analyzer/internal/capture"
	"github.com/CristianInBits/go-packet-analyzer/internal/filter"
	"github.com/CristianInBits/go-packet-analyzer/internal/output"
	"github.com/CristianInBits/go-packet-analyzer/internal/pipeline"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		iface     = flag.String("i", "", "capture live from this network `interface` (Linux, needs root)")
		readFile  = flag.String("r", "", "read packets from a pcap `file`")
		writeFile = flag.String("w", "", "also save the shown packets to a pcap `file`")
		proto     = flag.String("proto", "", "show only this `protocol`: tcp, udp or icmp")
		host      = flag.String("host", "", "show only packets from or to this IPv4 `address`")
		port      = flag.Int("port", 0, "show only packets from or to this `port`")
		count     = flag.Uint64("c", 0, "stop after `n` shown packets (0 = no limit)")
		quiet     = flag.Bool("q", false, "hide individual packets, show only statistics")
		every     = flag.Duration("stats", 5*time.Second, "live statistics `period` (0 = only at the end)")
		noColor   = flag.Bool("no-color", false, "disable ANSI colours")
		list      = flag.Bool("list", false, "list network interfaces and exit")
	)
	flag.Usage = usage
	flag.Parse()

	if *list {
		return listInterfaces()
	}
	if (*iface == "") == (*readFile == "") {
		usage()
		return errors.New("use exactly one of -i <interface> or -r <file>")
	}

	f, err := filter.New(*proto, *host, *port)
	if err != nil {
		return err
	}

	// The source: a live socket or a file. Both satisfy capture.Source.
	var src capture.Source
	if *iface != "" {
		src, err = capture.OpenLive(*iface)
	} else {
		src, err = capture.OpenPcap(*readFile)
	}
	if err != nil {
		return err
	}
	defer src.Close()

	cfg := pipeline.Config{
		Filter:     f,
		Count:      *count,
		Quiet:      *quiet,
		StatsEvery: *every,
		Live:       *iface != "",
		Printer:    output.NewPrinter(os.Stdout, !*noColor && isTerminal(os.Stdout)),
	}
	if *writeFile != "" {
		w, err := capture.CreatePcap(*writeFile)
		if err != nil {
			return err
		}
		defer w.Close()
		cfg.Save = w
	}

	// Ctrl+C (SIGINT) or SIGTERM cancel ctx, which starts a clean shutdown.
	// After the first signal, stop() restores the default behaviour, so a
	// second Ctrl+C kills the program immediately if something hangs.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()

	what := *readFile
	if cfg.Live {
		what = "interface " + *iface
	}
	fmt.Fprintf(os.Stderr, "Reading %s, showing %s. Press Ctrl+C to stop.\n", what, f)

	_, err = pipeline.Run(ctx, src, cfg)
	return err
}

func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprintf(out, "packet-analyzer: decode Ethernet / IPv4 / TCP / UDP / ICMP traffic.\n\n")
	fmt.Fprintf(out, "Usage:\n  sudo packet-analyzer -i <interface> [filters] [options]\n")
	fmt.Fprintf(out, "  packet-analyzer -r <file.pcap> [filters] [options]\n\nOptions:\n")
	flag.PrintDefaults()
}

func listInterfaces() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, ifc := range ifaces {
		state := "down"
		if ifc.Flags&net.FlagUp != 0 {
			state = "up"
		}
		addrs, _ := ifc.Addrs()
		fmt.Printf("%-16s %-4s %-17s %v\n", ifc.Name, state, ifc.HardwareAddr, addrs)
	}
	return nil
}

// isTerminal reports whether f is an interactive terminal (and not a file or
// a pipe), using only the standard library.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
