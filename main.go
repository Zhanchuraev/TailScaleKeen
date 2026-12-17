package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"strings"

	"os"
	"os/signal"
	"runtime"
	"runtime/debug"

	"sync"
	"syscall"
	"time"
)

// limitListener не даёт открыть больше N одновременных соединений (как в Python-версии: 32).
type limitListener struct {
	net.Listener
	sem chan struct{}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			c.Close()
		}
	}
}

func main() {
	// Экономия памяти на роутере: два потока, агрессивный сборщик мусора, мягкий предел.
	runtime.GOMAXPROCS(2)
	debug.SetGCPercent(40)
	debug.SetMemoryLimit(32 << 20)
	os.Setenv("PATH", "/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin")
	// Entware installs its CA bundle under /opt, outside Go's default Linux paths.
	if os.Getenv("SSL_CERT_FILE") == "" {
		for _, path := range []string{"/opt/etc/ssl/certs/ca-certificates.crt", "/opt/etc/ssl/cert.pem"} {
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
				_ = os.Setenv("SSL_CERT_FILE", path)
				break
			}
		}
	}
	_ = syscall.Umask(0o077)

	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		handled, err := lifecycleCLI(os.Args[1:])
		if !handled && err == nil {
			err = manageCLI(os.Args[1:])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	state := flag.String("state", "/opt/etc/tailscale-panel", "каталог настроек панели")
	showVersion := flag.Bool("version", false, "показать версию")
	flag.Parse()
	if *showVersion {
		fmt.Println(Version)
		return
	}

	svc := NewService(*state)
	app, err := NewApp(*state, svc)
	if err != nil {
		log.Fatalf("не удалось запустить панель: %v", err)
	}

	bind := gs(svc.config, "bind")
	if bind == "" {
		bind = "0.0.0.0"
	}
	port := 8092
	if f, ok := svc.config["port"].(float64); ok && f >= 1 && f <= 65535 {
		port = int(f)
	}
	app.ports = &Ports{app: app, bind: bind, timeout: 120 * time.Second}
	svc.reboot = newRouterReboot(svc, app.ports)
	if err := app.ports.start(port); err != nil {
		log.Fatalf("не удалось открыть порт %d: %v", port, err)
	}
	// An interrupted process may still have an active worker. Never rewrite
	// that worker's receipt while it holds the shared operation lock.
	svc.jobs.recoverPending()
	exitCtx, stopExit := context.WithCancel(context.Background())
	sitesDone := make(chan struct{})
	go func() { defer close(sitesDone); svc.watchSites(exitCtx) }()
	publicDone := make(chan struct{})
	go func() { defer close(publicDone); svc.watchPublic(exitCtx) }()
	exitDone := make(chan struct{})
	go func() { defer close(exitDone); svc.watchExit(exitCtx) }()
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if svc.state == panelState {
			if err := syncStartupLAN(svc.state, lanHook); err != nil {
				log.Print("Startup LAN sync failed; check the network hook audit and LAN settings")
			}
		}
		svc.maintain(stop)
	}()
	log.Printf("TailscaleKeen %s слушает %s:%d", Version, bind, port)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	<-sig
	app.stopping.Store(true)
	stopExit()
	close(stop)
	app.ports.close()
	svc.jobs.lock.Lock()
	svc.jobs.lock.Unlock()
	<-finished
	<-exitDone
	<-sitesDone
	<-publicDone
}
