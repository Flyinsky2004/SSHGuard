package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultStateDir = "/var/lib/sshguard"

// Config holds all configuration for SSHGuard.
type Config struct {
	LogPath     string
	Token       string
	ChatID      string
	Alias       string
	Mode        string
	SocketPath  string
	PAMMode     bool
	ShowVersion bool

	AuthSource string

	FailureAlerts      string
	FailureWindow      time.Duration
	FailureThreshold   int
	AlertAfterFailures bool
	AlertNovelty       bool

	LocalState    bool
	StateDir      string
	LogoutEnabled bool
	LogoutMin     time.Duration

	WatchPaths []string

	Fail2ban      string
	Fail2banLog   string
	Fail2banJails []string

	Sessions bool
	History  bool
	Limit    int
}

func parseFlags() *Config {
	cfg := &Config{
		Token:       os.Getenv("SSHGUARD_TELEGRAM_TOKEN"),
		ChatID:      os.Getenv("SSHGUARD_TELEGRAM_CHAT_ID"),
		LogPath:     os.Getenv("SSHGUARD_LOG_PATH"),
		Alias:       os.Getenv("SSHGUARD_ALIAS"),
		Mode:        stringEnv("SSHGUARD_MODE", "socket"),
		SocketPath:  stringEnv("SSHGUARD_SOCKET_PATH", "/run/sshguard.sock"),
		AuthSource:  os.Getenv("SSHGUARD_AUTH_SOURCE"),
		StateDir:    stringEnv("SSHGUARD_STATE_DIR", defaultStateDir),
		Fail2ban:    os.Getenv("SSHGUARD_FAIL2BAN"),
		Fail2banLog: stringEnv("SSHGUARD_FAIL2BAN_LOG", "/var/log/fail2ban.log"),
	}
	failureAlertsDefault := os.Getenv("SSHGUARD_FAILURE_ALERTS")
	watchPathsDefault := os.Getenv("SSHGUARD_WATCH_PATHS")
	jailsDefault := stringEnv("SSHGUARD_FAIL2BAN_JAILS", "sshd")

	flag.StringVar(&cfg.Token, "token", cfg.Token, "Telegram Bot Token (环境变量: SSHGUARD_TELEGRAM_TOKEN)")
	flag.StringVar(&cfg.ChatID, "chat-id", cfg.ChatID, "Telegram Chat ID (环境变量: SSHGUARD_TELEGRAM_CHAT_ID)")
	flag.StringVar(&cfg.LogPath, "log", cfg.LogPath, "SSH 认证日志路径 (留空则自动检测; 环境变量: SSHGUARD_LOG_PATH)")
	flag.StringVar(&cfg.Alias, "alias", cfg.Alias, "服务器别名 (环境变量: SSHGUARD_ALIAS)")
	flag.StringVar(&cfg.Mode, "mode", cfg.Mode, "运行模式: socket 或 log (默认: socket)")
	flag.StringVar(&cfg.SocketPath, "socket", cfg.SocketPath, "Unix Socket 路径 (环境变量: SSHGUARD_SOCKET_PATH)")
	flag.BoolVar(&cfg.PAMMode, "pam", false, "PAM Helper 模式 (由 pam_exec.so 调用)")
	flag.BoolVar(&cfg.ShowVersion, "version", false, "显示版本号")

	flag.StringVar(&cfg.AuthSource, "auth-source", cfg.AuthSource, "认证日志源: auto|file|journal (环境变量: SSHGUARD_AUTH_SOURCE)")
	flag.StringVar(&failureAlertsDefault, "failure-alerts", failureAlertsDefault, "认证失败告警: off|aggregate|immediate (环境变量: SSHGUARD_FAILURE_ALERTS)")
	flag.DurationVar(&cfg.FailureWindow, "failure-window", 0, "失败聚合窗口 (环境变量: SSHGUARD_FAILURE_WINDOW)")
	flag.IntVar(&cfg.FailureThreshold, "failure-threshold", 0, "失败聚合阈值 (环境变量: SSHGUARD_FAILURE_THRESHOLD)")
	flag.BoolVar(&cfg.AlertAfterFailures, "alert-after-failures", false, "成功通知附带窗口内失败数 (环境变量: SSHGUARD_ALERT_AFTER_FAILURES)")
	flag.BoolVar(&cfg.AlertNovelty, "alert-novelty", false, "成功通知标记新网段/新指纹 (环境变量: SSHGUARD_ALERT_NOVELTY)")
	flag.BoolVar(&cfg.LocalState, "local-state", false, "启用本地会话状态 (环境变量: SSHGUARD_LOCAL_STATE)")
	flag.StringVar(&cfg.StateDir, "state-dir", cfg.StateDir, "本地状态目录 (环境变量: SSHGUARD_STATE_DIR)")
	flag.DurationVar(&cfg.LogoutMin, "logout-min-duration", 0, "退出通知的最小连接时长 (环境变量: SSHGUARD_LOGOUT_MIN_DURATION)")
	flag.StringVar(&watchPathsDefault, "watch-paths", watchPathsDefault, "监控的绝对路径或 glob，逗号分隔 (环境变量: SSHGUARD_WATCH_PATHS)")
	flag.StringVar(&cfg.Fail2ban, "fail2ban", cfg.Fail2ban, "Fail2ban 观察: off|auto|file|journal (环境变量: SSHGUARD_FAIL2BAN)")
	flag.StringVar(&cfg.Fail2banLog, "fail2ban-log", cfg.Fail2banLog, "Fail2ban 日志路径 (环境变量: SSHGUARD_FAIL2BAN_LOG)")
	flag.StringVar(&jailsDefault, "fail2ban-jails", jailsDefault, "允许的 Fail2ban jail，逗号分隔 (环境变量: SSHGUARD_FAIL2BAN_JAILS)")
	flag.BoolVar(&cfg.Sessions, "sessions", false, "只读打印活跃 SSH 连接后退出")
	flag.BoolVar(&cfg.History, "history", false, "只读打印历史 SSH 事件后退出")
	flag.IntVar(&cfg.Limit, "limit", 50, "历史查询返回的最大行数")

	flag.Parse()
	if cfg.ShowVersion || cfg.PAMMode {
		return cfg
	}

	set := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg.AuthSource = lowerTrim(cfg.AuthSource)
	cfg.FailureAlerts = lowerTrim(failureAlertsDefault)
	cfg.Fail2ban = lowerTrim(cfg.Fail2ban)
	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		cfg.StateDir = defaultStateDir
	}

	if cfg.Sessions || cfg.History {
		if !set["local-state"] {
			cfg.LocalState = boolEnv("SSHGUARD_LOCAL_STATE")
		}
		// Logout notifications imply the local store; honour the same rule for
		// read-only queries so a deployment that only sets the duration works.
		if !cfg.LocalState {
			if raw := strings.TrimSpace(os.Getenv("SSHGUARD_LOGOUT_MIN_DURATION")); raw != "" {
				d, err := time.ParseDuration(raw)
				if err != nil || d <= 0 {
					exitErr("无效的 SSHGUARD_LOGOUT_MIN_DURATION: " + raw)
				}
				cfg.LocalState = true
			}
		}
		return cfg
	}

	if cfg.Token == "" {
		exitErr("缺少 Telegram Bot Token (-token 或环境变量 SSHGUARD_TELEGRAM_TOKEN)")
	}
	if cfg.ChatID == "" {
		exitErr("缺少 Telegram Chat ID (-chat-id 或环境变量 SSHGUARD_TELEGRAM_CHAT_ID)")
	}
	if cfg.Mode != "socket" && cfg.Mode != "log" {
		exitErr("无效的运行模式: -mode 必须是 socket 或 log")
	}
	if cfg.Limit < 0 {
		exitErr("无效的 -limit: 不能为负数")
	}

	applyFeatureConfig(cfg, set, watchPathsDefault, jailsDefault)
	return cfg
}

func applyFeatureConfig(cfg *Config, set map[string]bool, watchRaw, jailsRaw string) {
	switch cfg.AuthSource {
	case "", "auto", "file", "journal":
	default:
		exitErr("无效的 SSHGUARD_AUTH_SOURCE: 必须是 auto、file 或 journal")
	}

	if cfg.FailureAlerts == "" {
		cfg.FailureAlerts = "off"
	}
	switch cfg.FailureAlerts {
	case "off", "aggregate", "immediate":
	default:
		exitErr("无效的 SSHGUARD_FAILURE_ALERTS: 必须是 off、aggregate 或 immediate")
	}

	if !set["failure-window"] {
		if raw := strings.TrimSpace(os.Getenv("SSHGUARD_FAILURE_WINDOW")); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil {
				exitErr("无效的 SSHGUARD_FAILURE_WINDOW: " + raw)
			}
			cfg.FailureWindow = d
		}
	}
	if cfg.FailureWindow < 0 {
		exitErr("无效的 SSHGUARD_FAILURE_WINDOW: 不能为负数")
	}
	if cfg.FailureWindow == 0 {
		cfg.FailureWindow = 5 * time.Minute
	}

	if !set["failure-threshold"] {
		if raw := strings.TrimSpace(os.Getenv("SSHGUARD_FAILURE_THRESHOLD")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				exitErr("无效的 SSHGUARD_FAILURE_THRESHOLD: " + raw)
			}
			cfg.FailureThreshold = n
		}
	}
	if cfg.FailureThreshold < 0 {
		exitErr("无效的 SSHGUARD_FAILURE_THRESHOLD: 不能为负数")
	}
	if cfg.FailureThreshold == 0 {
		cfg.FailureThreshold = 5
	}

	if !set["alert-after-failures"] {
		cfg.AlertAfterFailures = boolEnv("SSHGUARD_ALERT_AFTER_FAILURES")
	}
	if !set["alert-novelty"] {
		cfg.AlertNovelty = boolEnv("SSHGUARD_ALERT_NOVELTY")
	}
	if !set["local-state"] {
		cfg.LocalState = boolEnv("SSHGUARD_LOCAL_STATE")
	}

	if set["logout-min-duration"] {
		if cfg.LogoutMin <= 0 {
			exitErr("无效的 SSHGUARD_LOGOUT_MIN_DURATION: 必须为正时长")
		}
		cfg.LogoutEnabled = true
	} else if raw := strings.TrimSpace(os.Getenv("SSHGUARD_LOGOUT_MIN_DURATION")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			exitErr("无效的 SSHGUARD_LOGOUT_MIN_DURATION: " + raw)
		}
		cfg.LogoutMin = d
		cfg.LogoutEnabled = true
	}
	if cfg.LogoutEnabled {
		// Logout notifications need the local session store and log collection.
		cfg.LocalState = true
	}

	cfg.WatchPaths = splitCommaList(watchRaw)

	switch cfg.Fail2ban {
	case "":
		cfg.Fail2ban = "off"
	case "off", "auto", "file", "journal":
	default:
		exitErr("无效的 SSHGUARD_FAIL2BAN: 必须是 off、auto、file 或 journal")
	}
	cfg.Fail2banLog = strings.TrimSpace(cfg.Fail2banLog)
	if cfg.Fail2banLog == "" {
		cfg.Fail2banLog = "/var/log/fail2ban.log"
	}
	cfg.Fail2banJails = splitCommaList(jailsRaw)
	if len(cfg.Fail2banJails) == 0 {
		cfg.Fail2banJails = []string{"sshd"}
	}
}

func stringEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func lowerTrim(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func splitCommaList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func boolEnv(key string) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return false
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		exitErr("无效的 " + key + ": 必须是布尔值")
	}
	return v
}

func exitErr(msg string) {
	fmt.Fprintln(os.Stderr, "sshguard:", msg)
	fmt.Fprintln(os.Stderr, "用法: sshguard -token <bot_token> -chat-id <chat_id> [-mode socket|log]")
	os.Exit(1)
}
