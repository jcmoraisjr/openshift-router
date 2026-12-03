package haproxy

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReplaceSSLFile(t *testing.T) {
	const certPath = "/var/lib/haproxy/router/certs/ns:route.pem"
	const caPath = "/var/lib/haproxy/router/cacerts/ns:route.pem"
	pem := []byte("-----BEGIN PRIVATE KEY-----\r\nAAA\r\n-----END PRIVATE KEY-----\r\n\r\n\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----")
	payload := "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n"

	testCases := []struct {
		name          string
		kind          sslFileKind
		path          string
		pem           []byte
		cmdCustomResp map[int]string
		cmdErrors     map[int]error
		expErr        string
		expCmds       []string
	}{
		{
			name: "certificate replaced",
			kind: sslFileCert,
			path: certPath,
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "Transaction created for certificate " + certPath + "!\n",
				1: "Committing " + certPath + "..\nSuccess!\n",
			},
			expCmds: []string{
				"set ssl cert " + certPath + " <<\n" + payload,
				"commit ssl cert " + certPath,
			},
		},
		{
			name: "certificate transaction updated",
			kind: sslFileCert,
			path: certPath,
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "Transaction updated for certificate " + certPath + "!\n",
				1: "Committing " + certPath + ".\nSuccess!\n",
			},
			expCmds: []string{
				"set ssl cert " + certPath + " <<\n" + payload,
				"commit ssl cert " + certPath,
			},
		},
		{
			name: "CA file replaced",
			kind: sslFileCAFile,
			path: caPath,
			pem:  []byte("-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----\n"),
			cmdCustomResp: map[int]string{
				0: "transaction created for CA " + caPath + "!\n",
				1: "Committing " + caPath + "...\nSuccess!\n",
			},
			expCmds: []string{
				"set ssl ca-file " + caPath + " <<\n-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----\n",
				"commit ssl ca-file " + caPath,
			},
		},
		{
			name: "certificate not referenced by the configuration",
			kind: sslFileCert,
			path: certPath,
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "Can't replace a certificate which is not referenced by the configuration!\nCan't update " + certPath + "!\n",
			},
			expErr: "setting ssl cert " + certPath + ": unexpected response from haproxy: Can't replace",
			expCmds: []string{
				"set ssl cert " + certPath + " <<\n" + payload,
				"abort ssl cert " + certPath,
			},
		},
		{
			name: "another transaction ongoing",
			kind: sslFileCert,
			path: certPath,
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "The ongoing transaction is about '/other.pem' but you are trying to set '" + certPath + "'\n",
			},
			expErr: "unexpected response from haproxy: The ongoing transaction is about",
			expCmds: []string{
				"set ssl cert " + certPath + " <<\n" + payload,
				"abort ssl cert " + certPath,
			},
		},
		{
			name: "commit failure",
			kind: sslFileCert,
			path: certPath,
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "Transaction created for certificate " + certPath + "!\n",
				1: "Committing " + certPath + "\nunable to load the private key\nFailed!\n",
			},
			expErr: "committing ssl cert " + certPath + ": unexpected response from haproxy:",
			expCmds: []string{
				"set ssl cert " + certPath + " <<\n" + payload,
				"commit ssl cert " + certPath,
				"abort ssl cert " + certPath,
			},
		},
		{
			name: "commit rebuilding no SSL context",
			kind: sslFileCAFile,
			path: caPath,
			pem:  []byte("-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----\n"),
			cmdCustomResp: map[int]string{
				0: "transaction created for CA " + caPath + "!\n",
				1: "Committing " + caPath + "\nSuccess!\n",
			},
			expErr: "committing ssl ca-file " + caPath + ": unexpected response from haproxy:",
			expCmds: []string{
				"set ssl ca-file " + caPath + " <<\n-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----\n",
				"commit ssl ca-file " + caPath,
				"abort ssl ca-file " + caPath,
			},
		},
		{
			name: "commit connection failure",
			kind: sslFileCert,
			path: certPath,
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "Transaction created for certificate " + certPath + "!\n",
			},
			cmdErrors: map[int]error{
				1: fmt.Errorf("connection reset by peer"),
			},
			expErr: "committing ssl cert " + certPath + ": connection reset by peer",
			expCmds: []string{
				"set ssl cert " + certPath + " <<\n" + payload,
				"commit ssl cert " + certPath,
				"abort ssl cert " + certPath,
			},
		},
		{
			name: "path escaped",
			kind: sslFileCert,
			path: "/tmp/a b;c.pem",
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "Transaction created for certificate /tmp/a b;c.pem!",
				1: "Committing /tmp/a b;c.pem.\nSuccess!",
			},
			expCmds: []string{
				"set ssl cert /tmp/a\\ b\\;c.pem <<\n" + payload,
				"commit ssl cert /tmp/a\\ b\\;c.pem",
			},
		},
		{
			name: "aborting escaped path",
			kind: sslFileCert,
			path: "/tmp/a b.pem",
			pem:  pem,
			cmdCustomResp: map[int]string{
				0: "Can't replace a certificate which is not referenced by the configuration!",
			},
			expErr: "setting ssl cert /tmp/a b.pem: unexpected response from haproxy: Can't replace",
			expCmds: []string{
				"set ssl cert /tmp/a\\ b.pem <<\n" + payload,
				"abort ssl cert /tmp/a\\ b.pem",
			},
		},
		{
			name:   "missing path",
			kind:   sslFileCert,
			path:   "",
			pem:    pem,
			expErr: "missing ssl cert path",
		},
		{
			name:   "empty payload",
			kind:   sslFileCert,
			path:   certPath,
			pem:    []byte("\n \r\n"),
			expErr: "empty payload for ssl cert",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := &fakeClient{cmdCustomResp: tc.cmdCustomResp, cmdErrors: tc.cmdErrors}
			err := replaceSSLFile(client, tc.kind, tc.path, tc.pem)
			if tc.expErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.expErr)
			}
			assert.Equal(t, tc.expCmds, client.executedCmds)
		})
	}
}

func TestIsCommitSSLFileSuccess(t *testing.T) {
	const path = "/var/lib/haproxy/router/certs/ns:route.pem"
	testCases := []struct {
		response string
		expected bool
	}{
		{response: "Committing " + path + ".\nSuccess!\n", expected: true},
		{response: "Committing " + path + "...\nSuccess!\n\n", expected: true},
		{response: "Committing " + path + "\nSuccess!\n", expected: false},
		{response: "Committing " + path + ".\nunable to load\nFailed!\n", expected: false},
		{response: "Committing /other.pem.\nSuccess!\n", expected: false},
		{response: "Committing " + path + ".x\nSuccess!\n", expected: false},
		{response: "No ongoing transaction!\n", expected: false},
		{response: "", expected: false},
	}
	for _, tc := range testCases {
		assert.Equal(t, tc.expected, isCommitSSLFileSuccess(path, tc.response), "response: %q", tc.response)
	}
}

func TestSanitizePEMPayload(t *testing.T) {
	testCases := map[string]string{
		"":                       "",
		"\n\n":                   "",
		"a":                      "a\n",
		"a\n":                    "a\n",
		"a\r\nb\r\n":             "a\nb\n",
		"a\n\nb\n \t\nc  \n\n\n": "a\nb\nc\n",
	}
	for input, expected := range testCases {
		assert.Equal(t, expected, sanitizePEMPayload([]byte(input)), "input: %q", input)
	}
}
