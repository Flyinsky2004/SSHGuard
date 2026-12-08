package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// SSHEvent represents a parsed SSH login event.
type SSHEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Hostname   string    `json:"hostname"`
	User       string    `json:"user"`
	SourceIP   string    `json:"source_ip"`
	SourcePort string    `json:"source_port"`
	AuthMethod string    `json:"auth_method"`
}

// newEventFromPAM creates an SSHEvent from PAM environment variables.
func newEventFromPAM(user, sourceIP, hostname string) *SSHEvent {
	return &SSHEvent{
		Timestamp:  time.Now(),
		Hostname:   hostname,
		User:       user,
		SourceIP:   sourceIP,
		SourcePort: "",
		AuthMethod: "pam",
	}
}

type telegramMessage struct {
	ChatID    string `json:"chat_id"`
	Text      string `json:"text"`
	ParseMode string `json:"parse_mode"`
}

type telegramResponse struct {
	OK          bool   `json:"ok"`
	ErrorCode   int    `json:"error_code"`
	Description string `json:"description"`
}

var telegramClient = &http.Client{Timeout: 10 * time.Second}

// url.Error includes the request URL, which contains the Telegram bot token.
func telegramRequestError(err error) error {
	var requestErr *neturl.Error
	if errors.As(err, &requestErr) {
		return requestErr.Err
	}
	return err
}

// sendMessageText is the single HTTP path for every Telegram notification.
// Only sendMessage is used; no bot commands, polling or webhooks are added.
func sendMessageText(token, chatID, text string) error {
	body, err := json.Marshal(telegramMessage{
		ChatID:    chatID,
		Text:      text,
		ParseMode: "HTML",
	})
	if err != nil {
		return fmt.Errorf("序列化消息失败: %w", err)
	}

	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", token)
	resp, err := telegramClient.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("发送请求失败: %w", telegramRequestError(err))
	}
	defer resp.Body.Close()

	var result telegramResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("解析响应失败: %w", err)
	}
	if !result.OK {
		return fmt.Errorf("Telegram API 错误 %d: %s", result.ErrorCode, limitText(sanitizeText(result.Description), 200))
	}
	return nil
}

// notifyTelegram sends one login notification synchronously. The daemon uses
// the asynchronous notifier instead; this helper stays for direct callers.
func notifyTelegram(token, chatID string, ev *SSHEvent) error {
	if err := sendMessageText(token, chatID, buildLoginText(ev, loginNotice{})); err != nil {
		return err
	}
	log.Printf("通知已发送: 用户=%s IP=%s", ev.User, ev.SourceIP)
	return nil
}

// loginNotice carries the optional lines added to a successful login message.
type loginNotice struct {
	ShowRecentFailures bool
	RecentFailures     int
	NewNetwork         bool
	NewKey             bool
	Fingerprint        string
}

func buildLoginText(ev *SSHEvent, extra loginNotice) string {
	var b strings.Builder
	fmt.Fprintf(&b,
		"<b>SSH 登录</b> 于 <code>%s</code>\n\n"+
			"用户: <b>%s</b>\n"+
			"来源: <code>%s</code>\n"+
			"认证方式: %s\n"+
			"时间: %s",
		escapeHTML(serverIdent),
		escapeHTML(limitText(ev.User, 128)),
		escapeHTML(formatSource(ev)),
		escapeHTML(limitText(ev.AuthMethod, 64)),
		ev.Timestamp.Format("2006-01-02 15:04:05"),
	)
	if extra.ShowRecentFailures && extra.RecentFailures > 0 {
		fmt.Fprintf(&b, "\n窗口内失败次数: %d", extra.RecentFailures)
	}
	if extra.NewNetwork {
		b.WriteString("\n标记: 新来源网段")
	}
	if extra.NewKey {
		b.WriteString("\n标记: 新公钥指纹")
	}
	if extra.NewKey && extra.Fingerprint != "" {
		fmt.Fprintf(&b, "\n指纹: <code>%s</code>", escapeHTML(limitText(extra.Fingerprint, 128)))
	}
	return b.String()
}

func buildStatusText(status string) string {
	emoji := "🟢"
	if status == "离线" {
		emoji = "🔴"
	}
	return fmt.Sprintf(
		"%s SSHHGuard <b>%s</b>\n服务器: <code>%s</code>\n时间: %s",
		emoji,
		status,
		escapeHTML(serverIdent),
		time.Now().Format("2006-01-02 15:04:05"),
	)
}

func notifyStatus(token, chatID, status string) error {
	return sendMessageText(token, chatID, buildStatusText(status))
}

var serverIdent string
var serverName string

func init() {
	buildServerIdent()
}

func buildServerIdent() {
	hn, _ := os.Hostname()
	ip := primaryIPv4()

	label := hn
	if serverName != "" {
		label = serverName
	}

	if ip != "" {
		if label != "" && label != "localhost" && label != "localhost.localdomain" {
			serverIdent = fmt.Sprintf("%s (%s)", label, ip)
		} else {
			serverIdent = ip
		}
	} else {
		if label != "" {
			serverIdent = label
		} else {
			serverIdent = "unknown"
		}
	}
}

func applyServerName(name string) {
	serverName = name
	buildServerIdent()
}

// primaryIPv4 returns the first non-loopback IPv4 address.
func primaryIPv4() string {
	// Prefer the outbound IP used to reach the internet.
	conn, err := net.Dial("udp", "8.8.8.8:53")
	if err == nil {
		addr := conn.LocalAddr().(*net.UDPAddr)
		conn.Close()
		if ip := addr.IP.To4(); ip != nil && !ip.IsLoopback() {
			return ip.String()
		}
	}

	// Fallback: scan network interfaces.
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if ip := ipnet.IP.To4(); ip != nil && !ip.IsLoopback() {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// formatSource renders IP:port. JoinHostPort adds the brackets an IPv6
// address needs so the value stays a single unambiguous host:port token.
func formatSource(ev *SSHEvent) string {
	if ev.SourcePort != "" {
		return net.JoinHostPort(ev.SourceIP, ev.SourcePort)
	}
	return ev.SourceIP
}

// escapeHTML escapes text that originates outside the program, such as log
// fields and file names, before it enters an HTML Telegram message.
func escapeHTML(s string) string {
	repl := map[byte]string{
		'&':  "&amp;",
		'<':  "&lt;",
		'>':  "&gt;",
		'"':  "&quot;",
		'\'': "&#39;",
	}
	var buf []byte
	for i := 0; i < len(s); i++ {
		if r, ok := repl[s[i]]; ok {
			buf = append(buf, []byte(r)...)
		} else {
			buf = append(buf, s[i])
		}
	}
	return string(buf)
}

// sanitizeText removes control characters so external text cannot break the
// message layout. Newlines and tabs are kept; other control bytes are dropped.
func sanitizeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			// drop
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// limitText bounds a string to max runes, appending an ellipsis when cut.
func limitText(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + "…"
}

var (
	errNotifierClosed = errors.New("通知队列已关闭")
	errNotifierBusy   = errors.New("通知队列已满")
)

// notifier serialises Telegram sends through a single worker and a bounded
// queue. Enqueue never blocks, so a slow HTTP request cannot stall a PAM
// helper or a local log observer.
type notifier struct {
	ch     chan string
	send   func(string) error
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

const notifierQueueSize = 64

func newNotifier(token, chatID string) *notifier {
	return newNotifierWithSend(notifierQueueSize, func(text string) error {
		return sendMessageText(token, chatID, text)
	})
}

func newNotifierWithSend(size int, send func(string) error) *notifier {
	if size < 1 {
		size = 1
	}
	n := &notifier{ch: make(chan string, size), send: send}
	n.wg.Add(1)
	go n.loop()
	return n
}

func (n *notifier) loop() {
	defer n.wg.Done()
	for text := range n.ch {
		if err := n.send(text); err != nil {
			log.Printf("Telegram 通知发送失败: %v", err)
		}
	}
}

// enqueue queues one message. It returns errNotifierBusy when the queue is
// full so the caller can drop the message and record the overload.
func (n *notifier) enqueue(text string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return errNotifierClosed
	}
	select {
	case n.ch <- text:
		return nil
	default:
		return errNotifierBusy
	}
}

// close stops accepting messages, drains the queue and waits up to timeout.
// The channel is closed under the same mutex enqueue holds, so a send on a
// closed channel cannot happen.
func (n *notifier) close(timeout time.Duration) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.closed = true
	close(n.ch)
	n.mu.Unlock()

	done := make(chan struct{})
	go func() {
		n.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		log.Printf("通知队列关闭超时，仍有消息未发送")
	}
}
