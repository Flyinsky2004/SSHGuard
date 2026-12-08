package fail2ban

// MatchesJail reports whether jail is one of the SSH jails the caller allows.
// Matching is exact and case-sensitive. An empty allow list means the default
// SSH jail name "sshd". Administrators must list any additional SSH jails
// (for example "sshd-ddos") explicitly; custom jails are not assumed to be
// SSH-related.
func MatchesJail(jail string, allow []string) bool {
	if jail == "" {
		return false
	}
	if len(allow) == 0 {
		return jail == "sshd"
	}
	for _, a := range allow {
		if jail == a {
			return true
		}
	}
	return false
}
