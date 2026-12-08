package logfeed

import (
	"bufio"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoppedErrorIsRecognizable(t *testing.T) {
	if !errors.Is(stoppedError(nil), ErrSourceStopped) {
		t.Fatal("clean termination is not recognizable as ErrSourceStopped")
	}
	if !errors.Is(stoppedError(io.ErrUnexpectedEOF), ErrSourceStopped) {
		t.Fatal("termination with cause is not recognizable as ErrSourceStopped")
	}
	if errors.Is(io.ErrUnexpectedEOF, ErrSourceStopped) {
		t.Fatal("ordinary error must not match ErrSourceStopped")
	}
}

func TestParseJournalJSON(t *testing.T) {
	line := []byte(`{"MESSAGE":"Accepted publickey for alice from 192.0.2.10 port 54321 ssh2: ED25519 SHA256:abc","SYSLOG_IDENTIFIER":"sshd-session","_PID":"14193","_HOSTNAME":"host1","__REALTIME_TIMESTAMP":"1758758925511991"}`)
	record, ok, err := parseJournalJSON(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("record was ignored")
	}
	if record.Message != "Accepted publickey for alice from 192.0.2.10 port 54321 ssh2: ED25519 SHA256:abc" {
		t.Fatalf("message = %q", record.Message)
	}
	if record.Program != "sshd-session" || record.PID != 14193 || record.Host != "host1" {
		t.Fatalf("unexpected metadata: %+v", record)
	}
	if !record.At.Equal(time.UnixMicro(1758758925511991)) {
		t.Fatalf("timestamp = %v", record.At)
	}
}

func TestParseJournalJSONByteArrayAndFallbacks(t *testing.T) {
	line := []byte(`{"MESSAGE":[72,105],"SYSLOG_IDENTIFIER":"","_COMM":"sshd-auth","SYSLOG_PID":"321","_HOSTNAME":"h","__REALTIME_TIMESTAMP":1758758925511991}`)
	record, ok, err := parseJournalJSON(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("record was ignored")
	}
	if record.Message != "Hi" {
		t.Fatalf("message = %q", record.Message)
	}
	if record.Program != "sshd-auth" || record.PID != 321 || record.Host != "h" {
		t.Fatalf("unexpected metadata: %+v", record)
	}
	if record.At.IsZero() {
		t.Fatal("numeric timestamp was not accepted")
	}
}

func TestParseJournalJSONInvalidAndEmpty(t *testing.T) {
	if _, _, err := parseJournalJSON([]byte(`not-json-secret-line`)); err == nil {
		t.Fatal("invalid JSON was accepted")
	} else if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaked the original line: %v", err)
	}

	if _, ok, err := parseJournalJSON([]byte(`{"MESSAGE":"","SYSLOG_IDENTIFIER":"sshd"}`)); err != nil || ok {
		t.Fatalf("empty message should be ignored: ok=%v err=%v", ok, err)
	}
}

func TestReadLineBounded(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("abcdefghij\nok\nlast"))

	line, tooLong, err := readLine(br, 5)
	if err != nil || !tooLong || len(line) != 0 {
		t.Fatalf("overlong line: line=%q tooLong=%v err=%v", line, tooLong, err)
	}

	line, tooLong, err = readLine(br, 5)
	if err != nil || tooLong || string(line) != "ok" {
		t.Fatalf("normal line: line=%q tooLong=%v err=%v", line, tooLong, err)
	}

	line, tooLong, err = readLine(br, 5)
	if err != io.EOF || tooLong || string(line) != "last" {
		t.Fatalf("final line: line=%q tooLong=%v err=%v", line, tooLong, err)
	}
}

func TestStartFileMissingReturnsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.log")
	err := StartFile(context.Background(), path, func(Record) {}, func(error) {})
	if err == nil {
		t.Fatal("missing file should fail synchronously")
	}
}
