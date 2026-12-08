package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/flyinsky2004/sshguard/internal/localstate"
)

// runLocalQuery prints the read-only local view and never contacts Telegram.
// It requires the local store to be enabled; the daemon owns the state files.
func runLocalQuery(cfg *Config) error {
	if !cfg.LocalState {
		return fmt.Errorf("本地查询需要启用 SSHGUARD_LOCAL_STATE=true")
	}
	if cfg.Limit < 0 {
		return fmt.Errorf("无效的 -limit: %d", cfg.Limit)
	}

	now := time.Now()
	if cfg.Sessions {
		sessions, err := localstate.ReadActive(cfg.StateDir, now)
		if err != nil {
			return fmt.Errorf("读取活跃会话失败: %w", err)
		}
		printSessions(os.Stdout, sessions)
	}
	if cfg.History {
		events, err := localstate.ReadHistory(cfg.StateDir, cfg.Limit)
		if err != nil {
			return fmt.Errorf("读取历史失败: %w", err)
		}
		printHistory(os.Stdout, events)
	}
	return nil
}

func printSessions(w io.Writer, sessions []localstate.Session) {
	fmt.Fprintf(w, "活跃 SSH 连接: %d\n", len(sessions))
	if len(sessions) == 0 {
		return
	}
	fmt.Fprintln(w, "开始时间\t用户\t来源\t认证方式\tPID")
	for _, session := range sessions {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n",
			session.StartedAt.Format(time.RFC3339),
			dashField(session.User),
			endpointText(session.IP, session.Port),
			dashField(session.Method),
			session.PID,
		)
	}
}

func printHistory(w io.Writer, events []localstate.Event) {
	fmt.Fprintf(w, "SSH 历史事件: %d\n", len(events))
	if len(events) == 0 {
		return
	}
	fmt.Fprintln(w, "时间\t类型\t用户\t来源\t认证方式")
	for _, event := range events {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			event.At.Format(time.RFC3339),
			event.Kind,
			dashField(event.User),
			endpointText(event.IP, event.Port),
			dashField(event.Method),
		)
	}
}

func endpointText(ip string, port uint16) string {
	if ip == "" {
		return "-"
	}
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

func dashField(value string) string {
	if value == "" {
		return "-"
	}
	return value
}
