package haproxy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	routev1 "github.com/openshift/api/route/v1"

	templaterouter "github.com/openshift/router/pkg/router/template"
)

func TestReplaceRouteEndpoints(t *testing.T) {
	ep1 := templaterouter.Endpoint{ID: "ep1", IP: "10.0.1.11", Port: "8080", Weight: 1}
	ep2 := templaterouter.Endpoint{ID: "ep2", IP: "10.0.1.12", Port: "8080", Weight: 1}
	ep3 := templaterouter.Endpoint{ID: "ep3", IP: "10.0.1.13", Port: "8080", Weight: 1}

	ep2weight2 := ep2
	ep2weight2.Weight = 2

	ep2h2 := ep2
	ep2h2.AppProtocol = "h2c"

	testCases := map[string]struct {
		oldEndpoints    []templaterouter.Endpoint
		newEndpoints    []templaterouter.Endpoint
		activeEndpoints int
		cmdCustomResp   map[int]string
		cmdErrors       map[int]error
		expectedCmds    []string
		expectedError   string
	}{
		"no endpoints": {
			// e.g. a passthrough service whose weight is zero, which has no backend servers.
			expectedCmds: nil,
		},
		"adding one endpoint": {
			newEndpoints: []templaterouter.Endpoint{ep1},
			expectedCmds: []string{
				"add server be_http:service1/ep1 10.0.1.11:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep1 state ready",
				"disable health be_http:service1/ep1",
				"set server be_http:service1/ep1 health up",
			},
		},
		"adding one endpoint having more than one service": {
			newEndpoints: []templaterouter.Endpoint{ep1},
			// two activeEndpoints: one endpoint from this service, another one from the second service,
			// so health check should be enabled.
			activeEndpoints: 2,
			expectedCmds: []string{
				"add server be_http:service1/ep1 10.0.1.11:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep1 state ready",
				"enable health be_http:service1/ep1",
			},
		},
		"adding two endpoints": {
			newEndpoints: []templaterouter.Endpoint{ep1, ep2},
			expectedCmds: []string{
				"add server be_http:service1/ep1 10.0.1.11:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep1 state ready",
				"add server be_http:service1/ep2 10.0.1.12:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep2 state ready",
				"enable health be_http:service1/ep1",
				"enable health be_http:service1/ep2",
			},
		},
		"scaling out to two": {
			oldEndpoints: []templaterouter.Endpoint{ep1},
			newEndpoints: []templaterouter.Endpoint{ep1, ep2},
			expectedCmds: []string{
				"add server be_http:service1/ep2 10.0.1.12:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep2 state ready",
				"enable health be_http:service1/ep1",
				"enable health be_http:service1/ep2",
			},
		},
		"scaling out to two and first server failing to enable health": {
			oldEndpoints: []templaterouter.Endpoint{ep1},
			newEndpoints: []templaterouter.Endpoint{ep1, ep2},
			cmdCustomResp: map[int]string{
				2: "Some unknown enable health check error",
			},
			expectedError: `unexpected response from haproxy: Some unknown enable health check error`,
			expectedCmds: []string{
				"add server be_http:service1/ep2 10.0.1.12:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep2 state ready",
				"enable health be_http:service1/ep1",
				"enable health be_http:service1/ep2",
			},
		},
		"scaling out to two and first server not having health check configured": {
			oldEndpoints: []templaterouter.Endpoint{ep1},
			newEndpoints: []templaterouter.Endpoint{ep1, ep2},
			cmdCustomResp: map[int]string{
				2: "Health check was not configured on this server",
				3: "1\n#\nep1\nep2",
			},
			expectedCmds: []string{
				"add server be_http:service1/ep2 10.0.1.12:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep2 state ready",
				"enable health be_http:service1/ep1",
				"show servers state be_http:service1",
				"set server be_http:service1/ep1 state maint",
				"del server be_http:service1/ep1",
				"add server be_http:service1/ep1 10.0.1.11:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep1 state ready",
				"enable health be_http:service1/ep2",
				"enable health be_http:service1/ep1",
			},
		},
		"scaling out to three": {
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2},
			newEndpoints: []templaterouter.Endpoint{ep1, ep2, ep3},
			expectedCmds: []string{
				"add server be_http:service1/ep3 10.0.1.13:8080 weight 1 check inter 5000ms",
				"set server be_http:service1/ep3 state ready",
				"enable health be_http:service1/ep3",
			},
		},
		"scaling in to two": {
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2, ep3},
			newEndpoints: []templaterouter.Endpoint{ep1, ep2},
			expectedCmds: []string{
				"set server be_http:service1/ep3 state maint",
				"del server be_http:service1/ep3",
			},
		},
		"scaling in to one": {
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2},
			newEndpoints: []templaterouter.Endpoint{ep1},
			expectedCmds: []string{
				"set server be_http:service1/ep2 state maint",
				"del server be_http:service1/ep2",
				"disable health be_http:service1/ep1",
				"set server be_http:service1/ep1 health up",
			},
		},
		"scaling in to one, deleted server not found": {
			// e.g. the router state is out of sync with haproxy and the server was already removed.
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2},
			newEndpoints: []templaterouter.Endpoint{ep1},
			cmdCustomResp: map[int]string{
				0: "No such server.",
			},
			expectedCmds: []string{
				"set server be_http:service1/ep2 state maint",
				"disable health be_http:service1/ep1",
				"set server be_http:service1/ep1 health up",
			},
		},
		"scaling in to one failing on transport error": {
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2},
			newEndpoints: []templaterouter.Endpoint{ep1},
			cmdErrors:    map[int]error{0: errors.New("connection refused")},
			expectedCmds: []string{
				"set server be_http:service1/ep2 state maint",
			},
			expectedError: "error deleting backend server ep2: connection refused",
		},
		"scaling in to one having more than one service": {
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2},
			newEndpoints: []templaterouter.Endpoint{ep1},
			// two activeEndpoints: one endpoint from this service, another one from the second service,
			// so health check shouldn't be disabled.
			activeEndpoints: 2,
			expectedCmds: []string{
				"set server be_http:service1/ep2 state maint",
				"del server be_http:service1/ep2",
			},
		},
		"changing weight": {
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2},
			newEndpoints: []templaterouter.Endpoint{ep1, ep2weight2},
			expectedCmds: []string{
				"set server be_http:service1/ep2 weight 2",
			},
		},
		"changing backend protocol": {
			oldEndpoints: []templaterouter.Endpoint{ep1, ep2},
			newEndpoints: []templaterouter.Endpoint{ep1, ep2h2},
			cmdCustomResp: map[int]string{
				0: "1\n#\nep1\nep2",
			},
			expectedCmds: []string{
				"show servers state be_http:service1",
				"set server be_http:service1/ep2 state maint",
				"del server be_http:service1/ep2",
				"add server be_http:service1/ep2 10.0.1.12:8080 weight 1 proto h2 check inter 5000ms",
				"set server be_http:service1/ep2 state ready",
				"enable health be_http:service1/ep2",
			},
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			if test.activeEndpoints == 0 {
				test.activeEndpoints = len(test.newEndpoints)
			}
			require.GreaterOrEqual(t, test.activeEndpoints, len(test.newEndpoints), "activeEndpoints should be 0 (zero) or >=len(newEndpoints)")

			client := &fakeClient{cmdCustomResp: test.cmdCustomResp, cmdErrors: test.cmdErrors}
			cm, _, _ := newTestConfigManager(t, client, 0)
			err := cm.ReplaceRouteEndpoints(testRouteID, &templaterouter.ServiceUnit{}, test.oldEndpoints, test.newEndpoints, test.activeEndpoints)
			if test.expectedError == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, strings.TrimSpace(test.expectedError))
			}
			assert.Equal(t, test.expectedCmds, client.executedCmds)
		})
	}
}

func TestRemoveRouteEndpoints(t *testing.T) {
	testCases := map[string]struct {
		endpoints     []templaterouter.Endpoint
		cmdCustomResp map[int]string
		expectedCmds  []string
		expectedError string
	}{
		"single endpoint": {
			endpoints: []templaterouter.Endpoint{{ID: "ep1"}},
			expectedCmds: []string{
				"set server be_http:service1/ep1 state maint",
				"del server be_http:service1/ep1",
			},
		},
		"two endpoints failing first": {
			endpoints: []templaterouter.Endpoint{{ID: "ep1"}, {ID: "ep2"}},
			cmdCustomResp: map[int]string{
				0: "some error setting maintenance",
			},
			expectedCmds: []string{
				"set server be_http:service1/ep1 state maint",
				"set server be_http:service1/ep2 state maint",
				"del server be_http:service1/ep2",
			},
			expectedError: `error deleting server ep1: unexpected response from haproxy: some error setting maintenance`,
		},
		"two endpoints failing both": {
			endpoints: []templaterouter.Endpoint{{ID: "ep1"}, {ID: "ep2"}},
			cmdCustomResp: map[int]string{
				0: "some error setting maintenance on endpoint1",
				1: "some error setting maintenance on endpoint2",
			},
			expectedCmds: []string{
				"set server be_http:service1/ep1 state maint",
				"set server be_http:service1/ep2 state maint",
			},
			expectedError: `
error deleting server ep1: unexpected response from haproxy: some error setting maintenance on endpoint1
error deleting server ep2: unexpected response from haproxy: some error setting maintenance on endpoint2
`,
		},
		"two endpoints failing first to delete": {
			endpoints: []templaterouter.Endpoint{{ID: "ep1"}, {ID: "ep2"}},
			cmdCustomResp: map[int]string{
				1: "some error deleting server", // failing the first delete
			},
			expectedCmds: []string{
				"set server be_http:service1/ep1 state maint",
				"del server be_http:service1/ep1",
				"set server be_http:service1/ep2 state maint",
				"del server be_http:service1/ep2",
			},
			expectedError: "", // should have no error
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			client := &fakeClient{cmdCustomResp: test.cmdCustomResp}
			cm, _, _ := newTestConfigManager(t, client, 0)
			err := cm.RemoveRouteEndpoints(testRouteID, test.endpoints)
			if test.expectedError == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, strings.TrimSpace(test.expectedError))
			}
			require.Equal(t, test.expectedCmds, client.executedCmds)
		})
	}
}

func TestRemoveRoute(t *testing.T) {
	ep1 := templaterouter.Endpoint{ID: "ep1"}
	ep2 := templaterouter.Endpoint{ID: "ep2"}
	testCases := map[string]struct {
		endpoints     []templaterouter.Endpoint
		cmdCustomResp map[int]string
		expectedCmds  []string
		expectedError string
	}{
		"no endpoints": {},
		"two endpoints": {
			endpoints: []templaterouter.Endpoint{ep1, ep2},
			expectedCmds: []string{
				"set server be_http:service1/ep1 state maint",
				"del server be_http:service1/ep1",
				"set server be_http:service1/ep2 state maint",
				"del server be_http:service1/ep2",
			},
		},
		"two endpoints, first not found": {
			endpoints: []templaterouter.Endpoint{ep1, ep2},
			cmdCustomResp: map[int]string{
				0: "No such server.",
			},
			expectedCmds: []string{
				"set server be_http:service1/ep1 state maint",
				"set server be_http:service1/ep2 state maint",
				"del server be_http:service1/ep2",
			},
		},
		"two endpoints failing both": {
			endpoints: []templaterouter.Endpoint{ep1, ep2},
			cmdCustomResp: map[int]string{
				0: "some error setting maintenance on endpoint1",
				1: "some error setting maintenance on endpoint2",
			},
			expectedCmds: []string{
				"set server be_http:service1/ep1 state maint",
				"set server be_http:service1/ep2 state maint",
			},
			expectedError: `
error deleting server ep1: unexpected response from haproxy: some error setting maintenance on endpoint1
error deleting server ep2: unexpected response from haproxy: some error setting maintenance on endpoint2
`,
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			client := &fakeClient{cmdCustomResp: test.cmdCustomResp}
			cm, _, _ := newTestConfigManager(t, client, 0)
			err := cm.RemoveRoute(testRouteID, test.endpoints)
			if test.expectedError == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, strings.TrimSpace(test.expectedError))
			}
			require.Equal(t, test.expectedCmds, client.executedCmds)

			// The route should be unregistered, even on failures.
			require.EqualError(t, cm.RemoveRoute(testRouteID, nil), "route id service1 was not registered")
		})
	}
}

// TestRemoveRouteMapEntries tests that removing a route removes its entries from the haproxy maps.
func TestRemoveRouteMapEntries(t *testing.T) {
	const (
		host        = "www.example.com"
		delMap      = "del map /var/lib/haproxy/conf/"
		hostKey     = `^www\\.example\\.com\\.?(:[0-9]+)?(/.*)?$`
		pathKey     = `^www\\.example\\.com\\.?(:[0-9]+)?/path(/.*)?$`
		sniKey      = `^www\\.example\\.com$`
		wildcardKey = `^[^\\.]*\\.example\\.com\\.?(:[0-9]+)?(/.*)?$`
	)
	testCases := map[string]struct {
		cfg           templaterouter.ServiceAliasConfig
		otherCfg      *templaterouter.ServiceAliasConfig // registered as route id "other"
		endpoints     []templaterouter.Endpoint
		cmdCustomResp map[int]string
		expectedCmds  []string
		expectedError string
	}{
		"no host": {},
		"http": {
			cfg: templaterouter.ServiceAliasConfig{Host: host},
			expectedCmds: []string{
				delMap + "os_http_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
			},
		},
		"http with path": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, Path: "/path"},
			expectedCmds: []string{
				delMap + "os_http_be.map " + pathKey,
				delMap + "os_route_http_redirect.map " + pathKey,
			},
		},
		"wildcard http": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, IsWildcard: true},
			expectedCmds: []string{
				delMap + "os_http_be.map " + wildcardKey,
				delMap + "os_route_http_redirect.map " + wildcardKey,
			},
		},
		"edge": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, TLSTermination: routev1.TLSTerminationEdge},
			expectedCmds: []string{
				delMap + "os_edge_reencrypt_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
			},
		},
		"edge allowing insecure": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, TLSTermination: routev1.TLSTerminationEdge, InsecureEdgeTerminationPolicy: routev1.InsecureEdgeTerminationPolicyAllow},
			expectedCmds: []string{
				delMap + "os_http_be.map " + hostKey,
				delMap + "os_edge_reencrypt_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
			},
		},
		"edge redirecting insecure": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, TLSTermination: routev1.TLSTerminationEdge, InsecureEdgeTerminationPolicy: routev1.InsecureEdgeTerminationPolicyRedirect},
			expectedCmds: []string{
				delMap + "os_edge_reencrypt_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
			},
		},
		"reencrypt": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, TLSTermination: routev1.TLSTerminationReencrypt},
			expectedCmds: []string{
				delMap + "os_edge_reencrypt_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
				delMap + "os_tcp_be.map " + hostKey,
			},
		},
		"reencrypt with path": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, Path: "/path", TLSTermination: routev1.TLSTerminationReencrypt},
			expectedCmds: []string{
				delMap + "os_edge_reencrypt_be.map " + pathKey,
				delMap + "os_route_http_redirect.map " + pathKey,
			},
		},
		"passthrough": {
			cfg: templaterouter.ServiceAliasConfig{Host: host, TLSTermination: routev1.TLSTerminationPassthrough},
			expectedCmds: []string{
				delMap + "os_route_http_redirect.map " + hostKey,
				delMap + "os_tcp_be.map " + hostKey,
				delMap + "os_sni_passthrough.map " + sniKey,
			},
		},
		"key not found": {
			cfg: templaterouter.ServiceAliasConfig{Host: host},
			cmdCustomResp: map[int]string{
				0: "Key not found.",
			},
			expectedCmds: []string{
				delMap + "os_http_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
			},
		},
		"other route with another path": {
			cfg:      templaterouter.ServiceAliasConfig{Host: host},
			otherCfg: &templaterouter.ServiceAliasConfig{Host: host, Path: "/path"},
			expectedCmds: []string{
				delMap + "os_http_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
			},
		},
		"other route sharing the same keys": {
			// paths "" and "/" have the same keys, removing them would remove the entries of both routes.
			cfg:           templaterouter.ServiceAliasConfig{Host: host},
			otherCfg:      &templaterouter.ServiceAliasConfig{Host: host, Path: "/"},
			endpoints:     []templaterouter.Endpoint{{ID: "ep1"}},
			expectedCmds:  nil,
			expectedError: `error removing map entries for id service1: key ^www\.example\.com\.?(:[0-9]+)?(/.*)?$ of map os_http_be.map is shared with route id other`,
		},
		"servers are removed after the map entries": {
			cfg:       templaterouter.ServiceAliasConfig{Host: host},
			endpoints: []templaterouter.Endpoint{{ID: "ep1"}},
			expectedCmds: []string{
				delMap + "os_http_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
				"set server be_http:service1/ep1 state maint",
				"del server be_http:service1/ep1",
			},
		},
		"failing to remove from a map": {
			cfg:       templaterouter.ServiceAliasConfig{Host: host},
			endpoints: []templaterouter.Endpoint{{ID: "ep1"}}, // servers are not removed if the map entries are not
			cmdCustomResp: map[int]string{
				0: "Unknown map identifier.",
			},
			expectedCmds: []string{
				delMap + "os_http_be.map " + hostKey,
				delMap + "os_route_http_redirect.map " + hostKey,
			},
			expectedError: "error removing map entries for id service1: error removing entry from map os_http_be.map: unexpected response from haproxy: Unknown map identifier.",
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			client := &fakeClient{cmdCustomResp: test.cmdCustomResp}
			cm, _, _ := newTestConfigManager(t, client, 0)
			cm.Register(testRouteID, &test.cfg)
			if test.otherCfg != nil {
				cm.Register("other", test.otherCfg)
			}
			err := cm.RemoveRoute(testRouteID, test.endpoints)
			if test.expectedError == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, test.expectedError)
			}
			require.Equal(t, test.expectedCmds, client.executedCmds)

			// The route should be unregistered, even on failures.
			require.EqualError(t, cm.RemoveRoute(testRouteID, nil), "route id service1 was not registered")
		})
	}
}

// TestRemoveRouteDuringReload tests that a route removed during a reload is unregistered, although
// it is not dynamically removed.
func TestRemoveRouteDuringReload(t *testing.T) {
	client := &fakeClient{}
	cm, _, _ := newTestConfigManager(t, client, 0)
	cm.Notify(templaterouter.RouterEventReloadStart)
	require.EqualError(t, cm.RemoveRoute(testRouteID, nil), "Router reload in progress, cannot dynamically remove route id service1")
	cm.Notify(templaterouter.RouterEventReloadEnd)
	require.EqualError(t, cm.RemoveRoute(testRouteID, nil), "route id service1 was not registered")
	require.Empty(t, client.executedCmds)
}

// TestReRegisterRoute tests that the configuration of a registered route is replaced when it is registered again.
func TestReRegisterRoute(t *testing.T) {
	ep1 := templaterouter.Endpoint{ID: "ep1", IP: "10.0.1.11", Port: "8080", Weight: 1}
	const intervalAnnotation = "router.openshift.io/haproxy.health.check.interval"

	t.Run("new servers use the current configuration", func(t *testing.T) {
		client := &fakeClient{}
		cm, _, _ := newTestConfigManager(t, client, 0)
		cm.Register(testRouteID, &templaterouter.ServiceAliasConfig{Annotations: map[string]string{intervalAnnotation: "10s"}})
		cm.Register(testRouteID, &templaterouter.ServiceAliasConfig{Annotations: map[string]string{intervalAnnotation: "20s"}})
		require.NoError(t, cm.ReplaceRouteEndpoints(testRouteID, &templaterouter.ServiceUnit{}, nil, []templaterouter.Endpoint{ep1}, 2))
		require.Equal(t, []string{
			"add server be_http:service1/ep1 10.0.1.11:8080 weight 1 check inter 20s",
			"set server be_http:service1/ep1 state ready",
			"enable health be_http:service1/ep1",
		}, client.executedCmds)
	})

	t.Run("route removal uses the current configuration", func(t *testing.T) {
		client := &fakeClient{}
		cm, _, _ := newTestConfigManager(t, client, 0)
		cm.Register(testRouteID, &templaterouter.ServiceAliasConfig{Host: "old.example.com"})
		cm.Register(testRouteID, &templaterouter.ServiceAliasConfig{Host: "new.example.com", TLSTermination: routev1.TLSTerminationEdge})
		require.NoError(t, cm.RemoveRoute(testRouteID, []templaterouter.Endpoint{ep1}))
		require.Equal(t, []string{
			`del map /var/lib/haproxy/conf/os_edge_reencrypt_be.map ^new\\.example\\.com\\.?(:[0-9]+)?(/.*)?$`,
			`del map /var/lib/haproxy/conf/os_route_http_redirect.map ^new\\.example\\.com\\.?(:[0-9]+)?(/.*)?$`,
			"set server be_edge_http:service1/ep1 state maint",
			"del server be_edge_http:service1/ep1",
		}, client.executedCmds)
	})
}

// fakeRouter is a template router that only records Commit() calls. Any
// other method panics, since the config manager is not expected to call them.
type fakeRouter struct {
	templaterouter.RouterInterface

	commits []bool
}

// Commit records the force argument of every call.
func (r *fakeRouter) Commit(force bool) {
	r.commits = append(r.commits, force)
}

// fakeTimers replaces time.AfterFunc, so tests decide when timers fire.
type fakeTimers struct {
	timers    []*time.Timer
	funcs     []func()
	durations []time.Duration
}

// AfterFunc records f, and returns a real timer that never fires on its own.
// The timer is only used to track whether it was stopped.
func (ft *fakeTimers) AfterFunc(d time.Duration, f func()) *time.Timer {
	timer := time.AfterFunc(24*time.Hour, func() {})
	ft.timers = append(ft.timers, timer)
	ft.funcs = append(ft.funcs, f)
	ft.durations = append(ft.durations, d)
	return timer
}

// Fire emulates the passing of time, calling the function of all the timers
// that are still pending, and have not been stopped.
func (ft *fakeTimers) Fire() {
	for i, timer := range ft.timers {
		if timer.Stop() {
			ft.funcs[i]()
		}
	}
}

// Stop stops all the timers.
func (ft *fakeTimers) Stop() {
	for _, timer := range ft.timers {
		timer.Stop()
	}
}

// TestCommitInterval verifies that dynamic changes schedule a forced commit
// of the router, that changes are coalesced into a single commit, and that a
// router reload cancels a pending commit.
func TestCommitInterval(t *testing.T) {
	const commitInterval = 10 * time.Minute

	ep1 := templaterouter.Endpoint{ID: "ep1", IP: "10.0.1.11", Port: "8080", NoHealthCheck: true}
	ep2 := templaterouter.Endpoint{ID: "ep2", IP: "10.0.1.12", Port: "8080", NoHealthCheck: true}

	type step func(t *testing.T, cm *haproxyConfigManager, timers *fakeTimers)
	removeRoute := func(t *testing.T, cm *haproxyConfigManager, _ *fakeTimers) {
		require.NoError(t, cm.RemoveRoute(testRouteID, []templaterouter.Endpoint{ep1}))
	}
	removeEndpoints := func(t *testing.T, cm *haproxyConfigManager, _ *fakeTimers) {
		require.NoError(t, cm.RemoveRouteEndpoints(testRouteID, []templaterouter.Endpoint{ep1}))
	}
	addEndpoints := func(t *testing.T, cm *haproxyConfigManager, _ *fakeTimers) {
		require.NoError(t, cm.ReplaceRouteEndpoints(testRouteID, &templaterouter.ServiceUnit{}, []templaterouter.Endpoint{ep1}, []templaterouter.Endpoint{ep1, ep2}, 2))
	}
	unchangedEndpoints := func(t *testing.T, cm *haproxyConfigManager, _ *fakeTimers) {
		require.NoError(t, cm.ReplaceRouteEndpoints(testRouteID, &templaterouter.ServiceUnit{}, []templaterouter.Endpoint{ep1}, []templaterouter.Endpoint{ep1}, 1))
	}
	reload := func(_ *testing.T, cm *haproxyConfigManager, _ *fakeTimers) {
		cm.Notify(templaterouter.RouterEventReloadStart)
		cm.Notify(templaterouter.RouterEventReloadEnd)
	}
	elapse := func(_ *testing.T, _ *haproxyConfigManager, timers *fakeTimers) {
		timers.Fire()
	}

	testCases := map[string]struct {
		steps           []step
		commitsExpected []bool
	}{
		"no changes do not commit": {
			steps: []step{elapse},
		},
		"route removal commits": {
			steps:           []step{removeRoute, elapse},
			commitsExpected: []bool{true},
		},
		"endpoints removal commits": {
			steps:           []step{removeEndpoints, elapse},
			commitsExpected: []bool{true},
		},
		"endpoints replacement commits": {
			steps:           []step{addEndpoints, elapse},
			commitsExpected: []bool{true},
		},
		"unchanged endpoints do not commit": {
			steps: []step{unchangedEndpoints, elapse},
		},
		"commit waits for the interval": {
			steps: []step{removeEndpoints},
		},
		"changes in the same interval are coalesced": {
			steps:           []step{removeEndpoints, addEndpoints, removeRoute, elapse, elapse},
			commitsExpected: []bool{true},
		},
		"changes after a commit schedule a new commit": {
			steps:           []step{removeEndpoints, elapse, addEndpoints, elapse},
			commitsExpected: []bool{true, true},
		},
		"reload cancels a pending commit": {
			steps: []step{removeEndpoints, reload, elapse},
		},
		"changes after a reload schedule a new commit": {
			steps:           []step{removeEndpoints, reload, addEndpoints, elapse},
			commitsExpected: []bool{true},
		},
	}

	for name, test := range testCases {
		t.Run(name, func(t *testing.T) {
			cm, router, timers := newTestConfigManager(t, &fakeClient{}, commitInterval)

			for _, s := range test.steps {
				s(t, cm, timers)
			}

			assert.Equal(t, test.commitsExpected, router.commits)
			for _, d := range timers.durations {
				assert.Equal(t, commitInterval, d)
			}
		})
	}
}

// testRouteID is the id of the route registered by newTestConfigManager(). Its
// configuration has no TLS termination, so the haproxy backend is `be_http:service1`.
const testRouteID = templaterouter.ServiceAliasConfigKey("service1")

// newTestConfigManager returns a config manager that sends haproxy commands to client, with a
// route registered as testRouteID. Commits are sent to the returned fakeRouter, and they are
// scheduled using the returned fakeTimers, so they only happen when a test fires the timers.
func newTestConfigManager(t *testing.T, client HAProxyClient, commitInterval time.Duration) (*haproxyConfigManager, *fakeRouter, *fakeTimers) {
	router := &fakeRouter{}
	timers := &fakeTimers{}
	t.Cleanup(timers.Stop)

	cm := NewHAProxyConfigManager(templaterouter.ConfigManagerOptions{CommitInterval: commitInterval})
	cm.Initialize(router)
	cm.client = client
	cm.afterFunc = timers.AfterFunc
	cm.Register(testRouteID, &templaterouter.ServiceAliasConfig{})

	return cm, router, timers
}
