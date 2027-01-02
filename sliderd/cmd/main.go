// Command sliderd runs the headless Slider Desktop backend daemon (HTTP/SSE
// control API + slider-ctl local control plane) for native clients such as the
// Xcode macOS app.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rurreac/slider/pkg/daemon"
)

func main() {
	var (
		dir         = flag.String("dir", "", "config directory (default: UserConfigDir/slider-desktop)")
		useTCP      = flag.Bool("tcp", false, "listen on loopback TCP with bearer token instead of Unix socket")
		listenAddr  = flag.String("listen", "127.0.0.1:0", "loopback TCP listen address (used with --tcp)")
		socketPath  = flag.String("socket", "", "explicit Unix socket path override")
		printInfo   = flag.Bool("print-info", false, "print connection info JSON line to stdout on startup")
		noAutostart = flag.Bool("no-autostart", false, "skip auto-starting local hub and auto-attaching saved hubs")
	)
	flag.Parse()

	if *dir != "" {
		daemon.SetConfigDir(*dir)
	}

	ctrl := daemon.NewController()
	defer ctrl.Shutdown()

	if ctlSrv, err := daemon.StartCtlServer(ctrl); err != nil {
		log.Printf("slider-ctl listener: %v", err)
	} else {
		ctrl.SetCtl(ctlSrv)
		defer ctlSrv.Close()
	}

	srv, err := daemon.StartDaemonServer(ctrl, daemon.ServerOptions{
		Dir:        *dir,
		UseTCP:     *useTCP,
		ListenAddr: *listenAddr,
		SocketPath: *socketPath,
	})
	if err != nil {
		log.Fatalf("sliderd: %v", err)
	}
	defer srv.Close()

	if !*noAutostart {
		go func() {
			ctrl.MaybeAutostart()
			ctrl.AutoAttachSaved()
		}()
	}

	if *printInfo {
		b, _ := json.Marshal(srv.Info())
		fmt.Println(string(b))
	} else {
		info := srv.Info()
		if info.Transport == "unix" {
			log.Printf("sliderd listening on unix://%s (pid %d)", info.Socket, info.PID)
		} else {
			log.Printf("sliderd listening on http://%s (pid %d)", info.Addr, info.PID)
		}
	}

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}
