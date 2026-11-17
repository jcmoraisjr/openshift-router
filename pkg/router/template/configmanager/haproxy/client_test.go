package haproxy

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openshift/router/pkg/router/client/client_testutils"
)

// TestNewClient tests the socket address of a new client.
func TestNewClient(t *testing.T) {
	testCases := map[string]struct {
		socketName      string
		expectedAddress string
	}{
		"socket file":        {socketName: "/var/lib/haproxy/run/haproxy.sock", expectedAddress: "unix:///var/lib/haproxy/run/haproxy.sock"},
		"unix socket prefix": {socketName: "unix:///var/lib/haproxy/run/haproxy.sock", expectedAddress: "unix:///var/lib/haproxy/run/haproxy.sock"},
		"tcp socket prefix":  {socketName: "tcp://127.0.0.1:1936", expectedAddress: "tcp://127.0.0.1:1936"},
	}
	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.expectedAddress, NewClient(test.socketName, 1).socketAddress)
		})
	}
}

// TestClientExecute tests command execution on a haproxy unix socket.
func TestClientExecute(t *testing.T) {
	socket, stopServer := client_testutils.CreateServerMock(t, map[string]string{
		"show info":   "Name: HAProxy\n",
		"bad command": "Unknown command, but maybe one of the following ones is a better match:\n",
	})
	defer stopServer()

	client := NewClient(socket, 1)

	response, err := client.Execute("show info")
	require.NoError(t, err)
	assert.Equal(t, "Name: HAProxy\n", string(response))

	_, err = client.Execute("bad command")
	require.EqualError(t, err, "Unknown command: bad command")

	_, err = NewClient(socket+".missing", 1).Execute("show info")
	require.Error(t, err)
}

// TestIsRetriable tests which errors are retried when executing a command.
func TestIsRetriable(t *testing.T) {
	testCases := map[string]struct {
		err       error
		retriable bool
	}{
		"connection reset":   {err: errors.New("read unix @->/var/lib/haproxy/run/haproxy.sock: read: connection reset by peer"), retriable: true},
		"connection refused": {err: errors.New("dial unix /var/lib/haproxy/run/haproxy.sock: connect: connection refused"), retriable: true},
		"missing socket":     {err: errors.New("dial unix /var/lib/haproxy/run/haproxy.sock: connect: no such file or directory")},
		"unknown command":    {err: errors.New("Unknown command: bad command")},
	}
	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.retriable, isRetriable(test.err))
		})
	}
}
