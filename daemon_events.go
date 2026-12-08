package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/flyinsky2004/sshguard/internal/authpolicy"
	"github.com/flyinsky2004/sshguard/internal/fail2ban"
	"github.com/flyinsky2004/sshguard/internal/fileaudit"
	"github.com/flyinsky2004/sshguard/internal/localstate"
	"github.com/flyinsky2004/sshguard/internal/logfeed"
	"github.com/flyinsky2004/sshguard/internal/sshlog"
)

// daemon wires the parsed log stream to Telegram, authpolicy, localstate,
// fileaudit and fail2ban. It owns the shutdown order: sources stop first, then
// the local store closes, and the notification queue drains last.
type daemon struct {
	cfg    *Config
	ctx    context.Context
	cancel context.CancelFunc

	notifier *notifier
	listener net.Listener
	started  bool

	logActive atomic.Bool
	fatalCh   chan error

	storeMu sync.Mutex
	store   *localstate.Store

	policy *authpolicy.Policy
	dedup  *eventDeduper

	lastFailureUsers map[string]string
}

func newDaemon(cfg *Config) *daemon {
	return &daemon{
		cfg:              cfg,
		fatalCh:          make(chan error, 1),
		lastFailureUsers: make(map[string]string),
	}
}

func (d *daemon) run() int {
	d.ctx, d.cancel = context.WithCancel(context.Background())
	defer d.cancel()

	if err := d.start(); err != nil {
		log.Printf("启动失败: %v", err)
		d.shutdown()
		return 1
	}
	return d.wait()
}

func (d *daemon) start() error {
	d.notifier = newNotifier(d.cfg.Token, d.cfg.ChatID)
	d.dedup = newEventDeduper(500*time.Millisecond, 4096)

	if err := d.startLocalState(); err != nil {
		log.Printf("本地会话状态不可用，相关功能降级: %v", err)
	}
	if err := d.startPolicy(); err != nil {
		log.Printf("认证告警不可用，相关功能降级: %v", err)
	}
	if err := d.startAuthSource(); err != nil {
		return err
	}
	if d.cfg.Mode == "socket" {
		if err := d.startSocket(); err != nil {
			return err
		}
	}
	if err := d.startWatchPaths(); err != nil {
		log.Printf("配置文件变更监控不可用，继续提供 SSH 通知: %v", err)
	}
	if err := d.startFail2ban(); err != nil {
		log.Printf("Fail2ban 观察不可用，继续提供 SSH 通知: %v", err)
	}

	// The status message is sent only after the sources are in place.
	d.enqueue(buildStatusText("在线"))
	d.started = true
	return nil
}

func (d *daemon) wait() int {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		log.Printf("收到信号 %v，正在关闭", sig)
		d.shutdown()
		return 0
	case err := <-d.fatalCh:
		log.Printf("认证日志源已终止，退出以便 systemd 重启: %v", err)
		d.shutdown()
		return 1
	}
}

func (d *daemon) shutdown() {
	if d.cancel != nil {
		d.cancel()
	}
	if d.listener != nil {
		d.listener.Close()
		d.listener = nil
	}

	d.storeMu.Lock()
	if d.store != nil {
		if err := d.store.Close(); err != nil {
			log.Printf("关闭本地会话状态失败: %v", err)
		}
		d.store = nil
	}
	d.storeMu.Unlock()

	if d.notifier != nil {
		if d.started {
			d.enqueue(buildStatusText("离线"))
		}
		d.notifier.close(15 * time.Second)
	}
}

func (d *daemon) enqueue(text string) {
	if d.notifier == nil || text == "" {
		return
	}
	if err := d.notifier.enqueue(text); err != nil && !errors.Is(err, errNotifierClosed) {
		log.Printf("通知未发送: %v", err)
	}
}

// wantAuthLog reports whether the SSH authentication log source should be
// opened. log mode always needs one; socket mode opens it only when the
// administrator asked for it or enabled a feature that depends on it.
func (d *daemon) wantAuthLog() bool {
	if d.cfg.Mode == "log" {
		return true
	}
	if d.cfg.AuthSource != "" {
		return true
	}
	return d.cfg.FailureAlerts != authpolicy.ModeOff ||
		d.cfg.LocalState ||
		d.cfg.LogoutEnabled ||
		d.cfg.AlertAfterFailures ||
		d.cfg.AlertNovelty
}

type authSource struct {
	kind string
	path string
}

func resolveAuthSource(cfg *Config) (authSource, error) {
	mode := cfg.AuthSource
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "file":
		path := cfg.LogPath
		if path == "" {
			path = detectExistingLogPath()
			if path == "" {
				return authSource{}, errors.New("未找到可用的认证日志文件 (auth.log/secure)")
			}
		}
		if _, err := os.Stat(path); err != nil {
			return authSource{}, fmt.Errorf("指定的认证日志不可用 %s: %w", path, err)
		}
		return authSource{kind: "file", path: path}, nil
	case "journal":
		if _, err := exec.LookPath("journalctl"); err != nil {
			return authSource{}, fmt.Errorf("指定了 journal 日志源，但 journalctl 不可用: %w", err)
		}
		return authSource{kind: "journal"}, nil
	case "auto":
		if cfg.LogPath != "" && fileExists(cfg.LogPath) {
			return authSource{kind: "file", path: cfg.LogPath}, nil
		}
		if path := detectExistingLogPath(); path != "" {
			return authSource{kind: "file", path: path}, nil
		}
		if _, err := exec.LookPath("journalctl"); err == nil {
			return authSource{kind: "journal"}, nil
		}
		return authSource{}, errors.New("没有可用的认证日志源（未找到 auth.log/secure，且 journalctl 不可用）")
	default:
		return authSource{}, fmt.Errorf("未知的认证日志源模式: %s", mode)
	}
}

func detectExistingLogPath() string {
	for _, path := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if fileExists(path) {
			return path
		}
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func (d *daemon) startAuthSource() error {
	if !d.wantAuthLog() {
		return nil
	}

	src, err := resolveAuthSource(d.cfg)
	if err != nil {
		if d.cfg.Mode == "log" {
			return fmt.Errorf("日志模式需要认证日志源: %w", err)
		}
		log.Printf("无法启用认证日志源，继续使用 PAM 通知: %v", err)
		return nil
	}

	emit := d.handleLogRecord
	report := d.handleSourceReport
	switch src.kind {
	case "file":
		if err := logfeed.StartFile(d.ctx, src.path, emit, report); err != nil {
			if d.cfg.Mode == "log" {
				return fmt.Errorf("启动认证日志文件源失败: %w", err)
			}
			log.Printf("认证日志文件源不可用，继续使用 PAM 通知: %v", err)
			return nil
		}
		log.Printf("认证日志源: 文件 %s", src.path)
	case "journal":
		if err := logfeed.StartJournal(d.ctx, sshdJournalFilters(), emit, report); err != nil {
			if d.cfg.Mode == "log" {
				return fmt.Errorf("启动认证 journal 日志源失败: %w", err)
			}
			log.Printf("认证 journal 日志源不可用，继续使用 PAM 通知: %v", err)
			return nil
		}
		log.Printf("认证日志源: systemd journal")
	default:
		return fmt.Errorf("未知的认证日志源: %s", src.kind)
	}

	d.logActive.Store(true)
	return nil
}

func sshdJournalFilters() []string {
	// journalctl ANDs matches joined by "+", so this selects any of the three
	// OpenSSH server program names that sshlog understands.
	return []string{"_COMM=sshd", "+", "_COMM=sshd-session", "+", "_COMM=sshd-auth"}
}

func (d *daemon) handleSourceReport(err error) {
	if err == nil {
		return
	}
	if !errors.Is(err, logfeed.ErrSourceStopped) {
		log.Printf("认证日志源读取错误: %v", err)
		return
	}

	d.logActive.Store(false)
	if d.cfg.Mode == "log" {
		select {
		case d.fatalCh <- err:
		default:
		}
		return
	}
	log.Printf("认证日志源已停止，降级为 PAM 登录通知: %v", err)
	d.closeLocalState("认证日志源已停止，活跃快照不再可信")
}

func (d *daemon) closeLocalState(reason string) {
	d.storeMu.Lock()
	defer d.storeMu.Unlock()
	if d.store == nil {
		return
	}
	if err := d.store.Close(); err != nil {
		log.Printf("关闭本地会话状态失败: %v", err)
	}
	d.store = nil
	log.Printf("%s", reason)
}

func (d *daemon) startSocket() error {
	events := make(chan *SSHEvent, 64)
	listener, err := listenSocket(d.cfg.SocketPath, events)
	if err != nil {
		return fmt.Errorf("启动 Socket 监听失败: %w", err)
	}
	d.listener = listener
	go func() {
		for ev := range events {
			d.handlePAMEvent(ev)
		}
	}()
	return nil
}

func (d *daemon) handlePAMEvent(ev *SSHEvent) {
	if ev == nil {
		return
	}
	// While the authentication log source is healthy it is the single source
	// of successful-login notifications. The socket stays readable, but a PAM
	// event must not produce a second notification for the same connection.
	if d.logActive.Load() {
		return
	}
	d.enqueue(buildLoginText(ev, loginNotice{}))
}

func (d *daemon) handleLogRecord(record logfeed.Record) {
	ev, ok := sshlog.Parse(record, time.Now())
	if !ok {
		return
	}
	if d.dedup.duplicate(dedupKey(ev, record)) {
		return
	}
	d.handleSSHEvent(ev)
}

func dedupKey(ev sshlog.Event, record logfeed.Record) string {
	raw := record.Line
	if raw == "" {
		raw = record.Message
	}
	ip := ""
	if ev.IP.IsValid() {
		ip = ev.IP.Unmap().String()
	}
	return strings.Join([]string{
		ev.Kind,
		strconv.Itoa(ev.PID),
		ip,
		strconv.Itoa(int(ev.Port)),
		ev.User,
		ev.Method,
		ev.KeyFingerprint,
		strconv.FormatInt(ev.At.UnixNano(), 10),
		raw,
	}, "\x1f")
}

func (d *daemon) handleSSHEvent(ev sshlog.Event) {
	d.observeLocal(ev)

	var decision authpolicy.Decision
	if d.policy != nil {
		if ev.Kind == sshlog.KindFailed || ev.Kind == sshlog.KindInvalidUser {
			if user := d.rememberFailureUser(ev); user != "" {
				ev.User = user
			}
		}
		var err error
		decision, err = d.policy.Observe(authpolicy.Attempt{
			At:             ev.At,
			User:           ev.User,
			IP:             ev.IP,
			Port:           ev.Port,
			PID:            ev.PID,
			Method:         ev.Method,
			KeyFingerprint: ev.KeyFingerprint,
			InvalidUser:    ev.InvalidUser,
			Kind:           ev.Kind,
		})
		if err != nil {
			log.Printf("认证告警状态更新失败: %v", err)
		}
	}

	switch ev.Kind {
	case sshlog.KindAccepted:
		d.notifyLogin(ev, decision)
	case sshlog.KindFailed, sshlog.KindInvalidUser:
		if decision.NotifyFailure {
			d.notifyFailure(ev, decision)
		}
	}
}

func (d *daemon) rememberFailureUser(ev sshlog.Event) string {
	if !ev.IP.IsValid() {
		return ev.User
	}
	key := ev.IP.Unmap().String()
	if ev.User != "" {
		if len(d.lastFailureUsers) >= 4096 {
			d.lastFailureUsers = make(map[string]string)
		}
		d.lastFailureUsers[key] = ev.User
		return ev.User
	}
	return d.lastFailureUsers[key]
}

func (d *daemon) notifyLogin(ev sshlog.Event, decision authpolicy.Decision) {
	login := &SSHEvent{
		Timestamp:  ev.At,
		Hostname:   ev.Host,
		User:       ev.User,
		SourceIP:   ev.IP.String(),
		SourcePort: strconv.Itoa(int(ev.Port)),
		AuthMethod: ev.Method,
	}
	extra := loginNotice{
		ShowRecentFailures: d.cfg.AlertAfterFailures,
		RecentFailures:     decision.RecentFailures,
		NewNetwork:         decision.NewNetwork,
		NewKey:             decision.NewKey,
	}
	if d.cfg.AlertNovelty {
		extra.Fingerprint = ev.KeyFingerprint
	}
	d.enqueue(buildLoginText(login, extra))
}

func buildFailureText(ev sshlog.Event, decision authpolicy.Decision) string {
	user := ev.User
	if user == "" {
		user = "未知"
	}
	method := ev.Method
	switch {
	case method == "password":
		method = "password（密码认证失败）"
	case method == "" && ev.InvalidUser:
		method = "无效用户（认证方式未知）"
	case method == "":
		method = "未知"
	}

	source := "-"
	if ev.IP.IsValid() {
		source = formatEndpointText(ev.IP.Unmap().String(), ev.Port)
	}
	var b strings.Builder
	fmt.Fprintf(&b,
		"<b>SSH 认证失败</b> 于 <code>%s</code>\n\n"+
			"用户: <b>%s</b>\n"+
			"来源: <code>%s</code>\n"+
			"认证方式: %s\n"+
			"时间: %s\n"+
			"窗口失败次数: %d",
		escapeHTML(serverIdent),
		escapeHTML(limitText(user, 128)),
		escapeHTML(source),
		escapeHTML(limitText(method, 64)),
		ev.At.Format("2006-01-02 15:04:05"),
		decision.FailureCount,
	)
	if decision.FailureWindow > 0 {
		fmt.Fprintf(&b, "（%s 窗口）", decision.FailureWindow)
	}
	if ev.InvalidUser {
		b.WriteString("\n无效用户: 是")
	}
	if len(decision.FailureUsers) > 0 {
		users := limitText(strings.Join(decision.FailureUsers, ", "), 512)
		fmt.Fprintf(&b, "\n涉及账号: %s", escapeHTML(users))
	}
	return b.String()
}

func (d *daemon) notifyFailure(ev sshlog.Event, decision authpolicy.Decision) {
	d.enqueue(buildFailureText(ev, decision))
}

func (d *daemon) observeLocal(ev sshlog.Event) {
	d.storeMu.Lock()
	defer d.storeMu.Unlock()
	if d.store == nil {
		return
	}

	ip := ""
	if ev.IP.IsValid() {
		ip = ev.IP.Unmap().String()
	}
	ended, err := d.store.Observe(localstate.Event{
		Kind:           ev.Kind,
		At:             ev.At,
		User:           ev.User,
		IP:             ip,
		Port:           ev.Port,
		PID:            ev.PID,
		Method:         ev.Method,
		KeyFingerprint: ev.KeyFingerprint,
		InvalidUser:    ev.InvalidUser,
	})
	if err != nil {
		log.Printf("本地会话状态更新失败: %v", err)
		return
	}
	if ended != nil && d.cfg.LogoutEnabled && ended.Duration >= d.cfg.LogoutMin {
		d.enqueue(buildLogoutText(*ended))
	}
}

func buildLogoutText(ended localstate.Ended) string {
	return fmt.Sprintf(
		"<b>SSH 退出</b> 于 <code>%s</code>\n\n"+
			"用户: <b>%s</b>\n"+
			"来源: <code>%s</code>\n"+
			"认证方式: %s\n"+
			"连接时长: %s\n"+
			"退出时间: %s",
		escapeHTML(serverIdent),
		escapeHTML(limitText(ended.Session.User, 128)),
		escapeHTML(formatEndpointText(ended.Session.IP, ended.Session.Port)),
		escapeHTML(limitText(ended.Session.Method, 64)),
		ended.Duration.Round(time.Second),
		ended.EndedAt.Format("2006-01-02 15:04:05"),
	)
}

func (d *daemon) startLocalState() error {
	if !d.cfg.LocalState {
		return nil
	}
	store, err := localstate.Open(d.cfg.StateDir, time.Now())
	if err != nil {
		return err
	}
	d.storeMu.Lock()
	d.store = store
	d.storeMu.Unlock()
	log.Printf("本地会话状态已启用: %s", d.cfg.StateDir)

	go func() {
		ticker := time.NewTicker(localstate.RefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-d.ctx.Done():
				return
			case now := <-ticker.C:
				d.storeMu.Lock()
				if d.store != nil {
					if err := d.store.Refresh(now); err != nil {
						log.Printf("刷新本地会话快照失败: %v", err)
					}
				}
				d.storeMu.Unlock()
			}
		}
	}()
	return nil
}

func (d *daemon) startPolicy() error {
	needed := d.cfg.FailureAlerts != authpolicy.ModeOff || d.cfg.AlertAfterFailures || d.cfg.AlertNovelty
	if !needed {
		return nil
	}

	opts := authpolicy.Options{
		FailureMode: d.cfg.FailureAlerts,
		Window:      d.cfg.FailureWindow,
		Threshold:   d.cfg.FailureThreshold,
		Novelty:     d.cfg.AlertNovelty,
	}
	if d.cfg.AlertNovelty {
		if err := ensurePrivateStateDir(d.cfg.StateDir); err != nil {
			return err
		}
		opts.BaselinePath = filepath.Join(d.cfg.StateDir, "authpolicy-baseline.json")
	}
	policy, err := authpolicy.New(opts)
	if err != nil {
		return err
	}
	d.policy = policy
	return nil
}

func ensurePrivateStateDir(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("状态目录是符号链接: %s", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("状态路径不是目录: %s", dir)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return fmt.Errorf("状态目录 %s 具有组/其他权限 %04o", dir, perm)
		}
		return nil
	case os.IsNotExist(err):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建状态目录失败: %w", err)
		}
		return os.Chmod(dir, 0o700)
	default:
		return fmt.Errorf("检查状态目录失败: %w", err)
	}
}

func (d *daemon) startWatchPaths() error {
	if len(d.cfg.WatchPaths) == 0 {
		return nil
	}
	err := fileaudit.Start(d.ctx, d.cfg.WatchPaths, 0, func(change fileaudit.Change) {
		d.enqueue(buildFileChangeText(change))
	}, func(err error) {
		log.Printf("配置文件变更监控: %v", err)
	})
	if err != nil {
		return err
	}
	log.Printf("已监控配置文件: %s", strings.Join(d.cfg.WatchPaths, ", "))
	return nil
}

func buildFileChangeText(change fileaudit.Change) string {
	kind := change.Kind
	switch change.Kind {
	case "added":
		kind = "新增"
	case "modified":
		kind = "修改"
	case "removed":
		kind = "删除"
	}
	return fmt.Sprintf(
		"<b>配置文件变更</b> 于 <code>%s</code>\n\n"+
			"文件: <code>%s</code>\n"+
			"变更: %s\n"+
			"时间: %s",
		escapeHTML(serverIdent),
		escapeHTML(limitText(sanitizeText(filepath.Base(change.Path)), 128)),
		escapeHTML(kind),
		change.At.Format("2006-01-02 15:04:05"),
	)
}

func (d *daemon) startFail2ban() error {
	mode := d.cfg.Fail2ban
	if mode == "" || mode == "off" {
		return nil
	}

	source := mode
	if mode == "auto" {
		if fileExists(d.cfg.Fail2banLog) {
			source = "file"
		} else {
			source = "journal"
		}
	}

	deduper := &fail2ban.Deduper{}
	emit := func(event fail2ban.Event) {
		if !fail2ban.MatchesJail(event.Jail, d.cfg.Fail2banJails) {
			return
		}
		if !deduper.New(event) {
			return
		}
		d.enqueue(buildFail2banText(event))
	}
	report := func(err error) {
		log.Printf("Fail2ban 日志源: %v", err)
	}

	switch source {
	case "file":
		err := logfeed.StartFile(d.ctx, d.cfg.Fail2banLog, func(record logfeed.Record) {
			if event, ok := fail2ban.ParseLine(record.Line, time.Now()); ok {
				emit(event)
			}
		}, report)
		if err != nil {
			return fmt.Errorf("Fail2ban 文件源不可用: %w", err)
		}
	case "journal":
		err := logfeed.StartJournal(d.ctx, []string{"-u", "fail2ban.service"}, func(record logfeed.Record) {
			if event, ok := fail2ban.ParseJournal(record.Message, record.At); ok {
				emit(event)
			}
		}, report)
		if err != nil {
			return fmt.Errorf("Fail2ban journal 源不可用: %w", err)
		}
	default:
		return fmt.Errorf("未知的 Fail2ban 模式: %s", mode)
	}

	log.Printf("Fail2ban 封禁观察已启用 (%s)", source)
	return nil
}

func buildFail2banText(event fail2ban.Event) string {
	action := "封禁"
	if event.Kind == fail2ban.KindUnban {
		action = "解封"
	}
	return fmt.Sprintf(
		"<b>Fail2ban %s</b> 于 <code>%s</code>\n\n"+
			"Jail: <code>%s</code>\n"+
			"IP: <code>%s</code>\n"+
			"时间: %s",
		escapeHTML(action),
		escapeHTML(serverIdent),
		escapeHTML(limitText(sanitizeText(event.Jail), 64)),
		escapeHTML(event.IP.String()),
		event.At.Format("2006-01-02 15:04:05"),
	)
}

func formatEndpointText(ip string, port uint16) string {
	if ip == "" {
		return "-"
	}
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

// eventDeduper suppresses a repeated copy of the same structured event for a
// short, bounded time. The key includes the exact PID, port, timestamp and the
// original record text, so submissions that differ in any of those fields are
// not merged.
type eventDeduper struct {
	mu        sync.Mutex
	ttl       time.Duration
	limit     int
	seen      map[string]time.Time
	lastSweep time.Time
}

func newEventDeduper(ttl time.Duration, limit int) *eventDeduper {
	if ttl <= 0 {
		ttl = time.Second
	}
	if limit <= 0 {
		limit = 4096
	}
	return &eventDeduper{
		ttl:   ttl,
		limit: limit,
		seen:  make(map[string]time.Time),
	}
}

func (d *eventDeduper) duplicate(key string) bool {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.lastSweep.IsZero() || now.Sub(d.lastSweep) >= d.ttl {
		for k, at := range d.seen {
			if now.Sub(at) >= d.ttl {
				delete(d.seen, k)
			}
		}
		d.lastSweep = now
	}
	if at, ok := d.seen[key]; ok && now.Sub(at) < d.ttl {
		return true
	}
	if len(d.seen) >= d.limit {
		for k := range d.seen {
			delete(d.seen, k)
			if len(d.seen) < d.limit {
				break
			}
		}
	}
	d.seen[key] = now
	return false
}
