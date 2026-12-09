package ssh

import (
	"fmt"
	"regexp"
	"strings"
)

// Lines OpenSSH prints when a known_hosts entry no longer matches:
//
//	Offending ED25519 key in /Users/me/.ssh/known_hosts:5
//	Host key for [127.0.0.1]:2222 has changed and you have requested strict checking.
var (
	offendingKeyPattern = regexp.MustCompile(`Offending \S+ key in (.+):(\d+)`)
	changedHostPattern  = regexp.MustCompile(`Host key for (\S+) has changed`)
)

// connectionProblem explains an ssh failure (exit 255) that retrying cannot
// fix: what went wrong, quoting ssh, and what to do about it. It returns ""
// for every other failure, such as the usbmux tunnel resetting a new
// connection, which is worth retrying.
func (t *target) connectionProblem(stderr string) string {
	var problem string

	switch {
	// Checked before "Host key verification failed", which ssh prints after
	// this warning too.
	case strings.Contains(stderr, "REMOTE HOST IDENTIFICATION HAS CHANGED"):
		problem = t.changedHostKey(stderr)

	case strings.Contains(stderr, "Host key verification failed"):
		problem = fmt.Sprintf("the device's host key is not in known_hosts (ssh: %q), and foulplay never answers ssh's prompts. Connect once by hand and accept the key: %s",
			stderrLine(stderr, "Host key verification failed"), t.manualCommand("ssh"))

		if t.destination != DefaultUser+"@"+DefaultHost {
			problem += `, or add "StrictHostKeyChecking accept-new" to the Host block`
		}

	case strings.Contains(stderr, "Permission denied ("),
		strings.Contains(stderr, "Too many authentication failures"):
		line := stderrLine(stderr, "Permission denied (")
		if line == "" {
			line = stderrLine(stderr, "Too many authentication failures")
		}

		problem = fmt.Sprintf("the device refused the login (ssh: %q). foulplay cannot type passwords or key passphrases: give ssh a key the device accepts, with IdentityFile in ssh_config or loaded with ssh-add. To install your public key on the device: %s",
			line, t.manualCommand("ssh-copy-id"))

	case strings.Contains(stderr, "Could not resolve hostname"):
		problem = fmt.Sprintf("ssh could not resolve the device's host name (ssh: %q); check HostName for %s in ssh_config",
			stderrLine(stderr, "Could not resolve hostname"), t.destination)

	case strings.Contains(stderr, "Bad configuration option"),
		strings.Contains(stderr, "Bad owner or permissions on"):
		problem = fmt.Sprintf("ssh rejected its configuration (%s); fix the file it names, then check it with \"foulplay config\"",
			strings.ReplaceAll(describeSSHConfigErrors(stderr, t.configFile), "\n", "; "))

	default:
		return ""
	}

	return "cannot connect to the device: " + problem
}

// changedHostKey explains a known_hosts entry that no longer matches,
// naming the entry and the command that removes it when ssh said which.
func (t *target) changedHostKey(stderr string) string {
	problem := "the device's host key differs from the one saved in known_hosts"

	removal := "remove the old key from known_hosts"

	offending := offendingKeyPattern.FindStringSubmatch(stderr)
	if offending != nil {
		problem += fmt.Sprintf(" (line %s of %s)", offending[2], offending[1])
	}

	if host := changedHostPattern.FindStringSubmatch(stderr); host != nil {
		removal = "remove the old key with: ssh-keygen -R " + ShellQuote(host[1])
		if offending != nil {
			removal += " -f " + ShellQuote(offending[1])
		}
	}

	return problem + ". That is expected after the device is restored or re-jailbroken, but it can also mean the connection is being intercepted. If the device was restored, " +
		removal + ", then connect once by hand to accept the new key: " + t.manualCommand("ssh")
}

// stderrLine returns the first line of stderr containing marker, trimmed,
// or "" when there is none.
func stderrLine(stderr, marker string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, marker) {
			return strings.TrimSpace(line)
		}
	}

	return ""
}
