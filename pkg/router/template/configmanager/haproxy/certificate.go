package haproxy

import (
	"fmt"
	"strings"
)

// sslFileKind is the kind of SSL file managed via the HAProxy CLI, used as
// part of the command: "set ssl <kind>", "commit ssl <kind>", ...
type sslFileKind string

const (
	sslFileCert sslFileKind = "cert"

	// sslFileCAFile is not used by the router yet. Note that committing a CA
	// file only rebuilds the SSL contexts linked to it: as of HAProxy 3.2,
	// these are bind lines and servers with a client certificate ("crt").
	// The ca-file of a server without "crt", like the reencrypt destination
	// CA, is not updated, see isCommitSSLFileSuccess().
	sslFileCAFile sslFileKind = "ca-file"
)

// ReplaceCertificate atomically replaces, on the running HAProxy, the content
// of a certificate file already referenced by the configuration, e.g. a
// crt-list entry. It implements templaterouter.ConfigManager.
func (cm *haproxyConfigManager) ReplaceCertificate(path string, pem []byte) error {
	return cm.replaceSSLFile(sslFileCert, path, pem)
}

func (cm *haproxyConfigManager) replaceSSLFile(kind sslFileKind, path string, pem []byte) error {
	// HAProxy has a single ongoing transaction per SSL file kind, so we serialize them. Any other
	// transaction found is either from a failed attempt that couldn't be aborted, or from an external
	// client.
	cm.lock.Lock()
	defer cm.lock.Unlock()

	if cm.reloadInProgress {
		return fmt.Errorf("router reload in progress, cannot dynamically replace ssl %s %s", kind, path)
	}

	return replaceSSLFile(cm.client, kind, path, pem)
}

// replaceSSLFile replaces the content of an SSL file via a runtime API transaction:
//
//   - set ssl <kind> <path> <<: creates a transaction with the new content;
//   - commit ssl <kind> <path>: atomically rebuilds every SSL context using the file, frontend and
//     backend sides, or keeps the old content on failure.
//
// The transaction is aborted on failure so it doesn't block later updates. Available since HAProxy
// 2.2 for certificates and 2.5 for CA files.
func replaceSSLFile(client HAProxyClient, kind sslFileKind, path string, pem []byte) error {
	if path == "" {
		return fmt.Errorf("missing ssl %s path", kind)
	}
	payload := sanitizePEMPayload(pem)
	if payload == "" {
		return fmt.Errorf("empty payload for ssl %s %s", kind, path)
	}

	// The payload is terminated by an empty line: the command ends with a line break, and the client
	// adds another one. Responses refer to the path unescaped.
	pathArg := escapeCLIArg(path)
	response, err := execCommandOutput(client, fmt.Sprintf("set ssl %s %s <<\n%s", kind, pathArg, payload))
	if err != nil {
		abortSSLFile(client, kind, pathArg)
		return fmt.Errorf("setting ssl %s %s: %w", kind, path, err)
	}
	if !isSetSSLFileSuccess(kind, response) {
		abortSSLFile(client, kind, pathArg)
		return fmt.Errorf("setting ssl %s %s: unexpected response from haproxy: %s", kind, path, response)
	}

	response, err = execCommandOutput(client, fmt.Sprintf("commit ssl %s %s", kind, pathArg))
	if err != nil {
		// we don't know if the commit happened, the caller should reload
		abortSSLFile(client, kind, pathArg)
		return fmt.Errorf("committing ssl %s %s: %w", kind, path, err)
	}
	if !isCommitSSLFileSuccess(path, response) {
		abortSSLFile(client, kind, pathArg)
		return fmt.Errorf("committing ssl %s %s: unexpected response from haproxy: %s", kind, path, response)
	}
	return nil
}

// abortSSLFile aborts an ongoing transaction, if any. pathArg is the already escaped path. This is
// best effort: the transaction may not exist, e.g. if "set" failed early.
func abortSSLFile(client HAProxyClient, kind sslFileKind, pathArg string) {
	response, err := execCommandOutput(client, fmt.Sprintf("abort ssl %s %s", kind, pathArg))
	if err != nil {
		log.V(4).Info("failed to abort ssl transaction", "kind", kind, "path", pathArg, "error", err)
		return
	}
	log.V(4).Info("aborted ssl transaction", "kind", kind, "path", pathArg, "response", response)
}

// isSetSSLFileSuccess checks the response of "set ssl cert" and "set ssl
// ca-file". Success messages, as of HAProxy 2.8 to 3.5-dev:
//
//	Transaction created for certificate <path>!
//	Transaction updated for certificate <path>!
//	transaction created for CA <path>!
//	transaction updated for CA <path>!
func isSetSSLFileSuccess(kind sslFileKind, response string) bool {
	var object string
	switch kind {
	case sslFileCert:
		object = "certificate"
	case sslFileCAFile:
		object = "ca"
	default:
		panic(fmt.Errorf("invalid ssl file kind: %q", kind))
	}
	response = strings.ToLower(strings.TrimSpace(response))
	return strings.HasPrefix(response, "transaction created for "+object+" ") ||
		strings.HasPrefix(response, "transaction updated for "+object+" ")
}

// isCommitSSLFileSuccess checks the response of "commit ssl cert" and "commit
// ssl ca-file". Commit prints "Committing <path>", one dot per rebuilt SSL
// context, then either "Success!" or an error message followed by "Failed!".
//
// A commit that rebuilds no SSL context also reports "Success!", although the
// running proxy is unchanged: it happens when the file is not, or no longer,
// in use, or for CA files referenced only by servers without a client
// certificate. This is reported as a failure, so the caller reloads.
func isCommitSSLFileSuccess(path, response string) bool {
	lines := strings.Split(strings.TrimSpace(response), "\n")
	if len(lines) != 2 || lines[1] != "Success!" {
		return false
	}
	dots, found := strings.CutPrefix(lines[0], "Committing "+path)
	return found && len(dots) > 0 && strings.Trim(dots, ".") == ""
}

// sanitizePEMPayload prepares PEM content to be sent as a CLI payload: the
// first empty line ends the payload, so empty and blank lines are removed,
// and CRLF line endings are normalized. Every line, the last one included,
// ends with a line break.
func sanitizePEMPayload(pem []byte) string {
	var payload strings.Builder
	for _, line := range strings.Split(string(pem), "\n") {
		line = strings.TrimRight(line, " \t\r")
		if line == "" {
			continue
		}
		payload.WriteString(line)
		payload.WriteString("\n")
	}
	return payload.String()
}
