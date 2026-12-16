package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

func installOptions(args []string, sourceVersion string) (int, bool, error) {
	if sourceVersion != "" && sourceVersion != Version {
		return 0, false, E("Source VERSION does not match the verified panel executable")
	}
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	raw := fs.String("port", "8092", "panel TCP port")
	only := fs.Bool("panel-only", false, "preserve installed Tailscale client")
	if err := fs.Parse(args); err != nil {
		return 0, false, err
	}
	if fs.NArg() != 0 {
		return 0, false, E("Unexpected install argument")
	}
	port, err := strconv.ParseUint(*raw, 10, 16)
	if err != nil || port < 1024 {
		return 0, false, E("Invalid panel port")
	}
	return int(port), *only, nil
}

func installCLI(args []string) error {
	// Older binaries still accept "install" with the same arguments. Pass
	// source metadata separately and never propagate it to Entware services.
	version, bootstrap := os.LookupEnv("TSK_INSTALL_VERSION")
	_ = os.Unsetenv("TSK_INSTALL_VERSION")
	port, only, err := installOptions(args, version)
	if err != nil {
		return err
	}
	if err := installNative(port, only); err != nil {
		return err
	}
	if bootstrap {
		// A reinstall keeps its configured port regardless of --port.
		cfg := readJSON(filepath.Join(liveState, "config.json"))
		if saved, ok := cfg["port"].(float64); ok && saved >= 1 && saved <= 65535 {
			port = int(saved)
		}
		fmt.Printf("TailscaleKeen %s is installed. Open your configured panel address on port %d.\n", Version, port)
	}
	return nil
}
