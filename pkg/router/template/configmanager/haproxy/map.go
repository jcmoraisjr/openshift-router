package haproxy

import (
	"errors"
	"path"
	"strings"
)

// haproxyMapsDir is the directory of the haproxy maps, as referenced by the haproxy configuration. Maps
// are identified by their file name in the runtime API, so this should match the template references.
// Note that the template references this fixed path, regardless of the router's working directory, so
// custom templates should keep it, otherwise every dynamic route removal fails, causing a reload.
const haproxyMapsDir = "/var/lib/haproxy/conf"

// dynamicMaps are the haproxy maps that route requests to the backends. Their entries are dynamically
// removed when a route is removed. New entries are only added on reloads, so the order of the entries,
// which defines the precedence of overlapping paths, is always the one created by the template.
var dynamicMaps = []string{
	"os_http_be.map",
	"os_edge_reencrypt_be.map",
	"os_route_http_redirect.map",
	"os_tcp_be.map",
	"os_sni_passthrough.map",
}

// HAProxyMap sends dynamic configuration API commands to a specific haproxy map. It does not hold
// any state from haproxy, so it is cheap to create, and it is safe to discard after use.
type HAProxyMap struct {
	client HAProxyClient

	// name is the map identifier in the runtime API: the path of the map file.
	name string
}

// newMap returns a HAProxyMap that sends commands to the named haproxy map using the provided client.
func newMap(client HAProxyClient, name string) *HAProxyMap {
	return &HAProxyMap{
		client: client,
		name:   path.Join(haproxyMapsDir, name),
	}
}

// DeleteEntry removes the entries of the map whose key is the provided one. A missing key is not an
// error, since the desired state is already in place.
func (m *HAProxyMap) DeleteEntry(key string) error {
	cmd := "del map " + m.name + " " + escapeCLIArg(key)
	if err := execCommand(m.client, apiDelMap, cmd); err != nil && !errors.Is(err, ErrMapKeyNotFound) {
		return err
	}
	return nil
}

// cliArgEscaper escapes the characters with special meaning in a runtime API argument, see escapeCLIArg.
var cliArgEscaper = strings.NewReplacer(`\`, `\\`, ` `, `\ `, `;`, `\;`)

// escapeCLIArg escapes s so it is received unchanged by haproxy as a single runtime API argument. The
// runtime API uses spaces to separate arguments and semicolons to separate commands, and a backslash
// escapes the next character. Map keys are regular expressions that frequently have backslashes.
func escapeCLIArg(s string) string {
	return cliArgEscaper.Replace(s)
}
