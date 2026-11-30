// Small process fixture for the isolated ARM64 installer test.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	if slices.Contains(os.Args[1:], "--tun=opkgtun0") || slices.Contains(os.Args[1:], "--tun=opkgtun1") {
		for {
			time.Sleep(time.Hour)
		}
	}
	switch os.Args[1] {
	case "status":
		if os.Getenv("MOCK_NEEDS_LOGIN") == "1" {
			json.NewEncoder(os.Stdout).Encode(map[string]any{"Version": "1.2.3", "BackendState": "NeedsLogin", "Self": map[string]bool{"Online": false}, "Peer": map[string]any{}})
			return
		}
		fmt.Println(`{"Version":"1.2.3","BackendState":"Running","Self":{"ID":"fixture","Online":true},"Peer":{}}`)
	case "debug":
		fmt.Println(`{"WantRunning":true,"ControlURL":"https://example.invalid","RouteAll":false}`)
	case "version", "--version":
		fmt.Println("1.2.3")
	default:
		os.Exit(1)
	}
}
