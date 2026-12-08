package main

import (
	"fmt"
	"os"
)

func main() {
	cfg := parseFlags()
	if cfg.ShowVersion {
		fmt.Println(version)
		return
	}

	// PAM helper mode: send event and exit immediately.
	if cfg.PAMMode {
		runPAMHelper(cfg.SocketPath)
		return
	}

	// Read-only local queries run without Telegram credentials.
	if cfg.Sessions || cfg.History {
		if err := runLocalQuery(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "sshguard:", err)
			os.Exit(1)
		}
		return
	}

	// Set server alias before building notification text.
	if cfg.Alias != "" {
		applyServerName(cfg.Alias)
	}

	d := newDaemon(cfg)
	if code := d.run(); code != 0 {
		os.Exit(code)
	}
}
