package haproxy

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHAProxyMapDeleteEntry tests removing entries from a haproxy map.
func TestHAProxyMapDeleteEntry(t *testing.T) {
	testCases := map[string]struct {
		key           string
		cmdCustomResp map[int]string
		cmdErrors     map[int]error
		errExpected   string
		cmdExpected   []string
	}{
		"should delete entry": {
			key: "host1.local",
			cmdExpected: []string{
				"del map /var/lib/haproxy/conf/os_http_be.map host1.local",
			},
		},
		"should escape backslashes, spaces and semicolons": {
			key: `^www\.example\.com\.?(:[0-9]+)?/a\x20b c;d(/.*)?$`,
			cmdExpected: []string{
				`del map /var/lib/haproxy/conf/os_http_be.map ^www\\.example\\.com\\.?(:[0-9]+)?/a\\x20b\ c\;d(/.*)?$`,
			},
		},
		"should succeed if key is not found": {
			key:           "host1.local",
			cmdCustomResp: map[int]string{0: "Key not found."},
			cmdExpected: []string{
				"del map /var/lib/haproxy/conf/os_http_be.map host1.local",
			},
		},
		"should fail if map is not found": {
			key:           "host1.local",
			cmdCustomResp: map[int]string{0: "Unknown map identifier. Please use #<id> or <file>."},
			errExpected:   "unexpected response from haproxy: Unknown map identifier. Please use #<id> or <file>.",
			cmdExpected: []string{
				"del map /var/lib/haproxy/conf/os_http_be.map host1.local",
			},
		},
		"should fail on transport error": {
			key:         "host1.local",
			cmdErrors:   map[int]error{0: errors.New("connection refused")},
			errExpected: "connection refused",
			cmdExpected: []string{
				"del map /var/lib/haproxy/conf/os_http_be.map host1.local",
			},
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			client := &fakeClient{cmdCustomResp: test.cmdCustomResp, cmdErrors: test.cmdErrors}
			err := newMap(client, "os_http_be.map").DeleteEntry(test.key)
			if test.errExpected == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, test.errExpected)
			}
			assert.Equal(t, test.cmdExpected, client.executedCmds)
		})
	}
}
