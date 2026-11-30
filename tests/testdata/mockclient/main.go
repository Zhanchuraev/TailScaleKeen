// Small process fixture for the isolated ARM64 installer test.
package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "--tun=opkgtun0":
		for {
			time.Sleep(time.Hour)
		}
	case "status":
		fmt.Println(`{"Version":"1.2.3","BackendState":"Running","Self":{"ID":"fixture","Online":true},"Peer":{}}`)
	case "debug":
		fmt.Println(`{"WantRunning":true,"ControlURL":"https://example.invalid","RouteAll":false}`)
	case "version", "--version":
		fmt.Println("1.2.3")
	default:
		os.Exit(1)
	}
}
