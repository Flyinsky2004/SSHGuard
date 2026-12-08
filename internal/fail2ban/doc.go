// Package fail2ban turns observed Fail2ban ban and unban log records into
// structured Events for downstream SSHGuard notifications.
//
// The package only restates facts that Fail2ban has already written. It never
// runs Fail2ban, tails a file, talks to a firewall, or sends a message.
// Callers feed file-log lines to ParseLine or journald MESSAGE fields to
// ParseJournal, and decide which jails are SSH-related with MatchesJail.
//
// Supported file-log shape (the canonical Fail2ban actions format):
//
//	2026-12-09 10:15:00,112 fail2ban.actions        [183]: NOTICE  [sshd] Ban 192.0.2.40
//	2026-12-09 10:15:01.113 fail2ban.actions        [183]: NOTICE  [sshd] Unban 2001:db8::40
//
// A leading RFC 3339 timestamp (a "T" separator and/or a zone) with an
// optional hostname before the logger is also accepted, for syslog-style
// copies. Zone-less calendar timestamps are interpreted in the location of
// the caller-supplied now. Journald messages may be the full action-logger
// line without a timestamp, or the simplified strict form
// "NOTICE [jail] Ban|Unban <address>".
//
// Only exact, case-sensitive Ban/Unban actions with a valid jail token and a
// syntactically valid, unzoned IPv4/IPv6 address are accepted. Found, Restore
// Ban, Already banned, ports, CIDR networks, arbitrary text containing the
// word Ban, control characters, overlong input, and invalid jails are
// rejected. The package never emits the original line or trailing text.
package fail2ban
