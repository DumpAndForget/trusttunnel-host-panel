package ttconf

import "tt-panel/internal/settings"

// ApplyEndpointSettings overrides the tunable fields from a name→value map.
// Only keys present in m are applied, so the same method seeds
// defaults (a full map) and then layers database overrides (a subset) on top,
// leaving unset fields untouched. Values are assumed already validated by
// settings.Def.Validate.
//
// allowed_sni is applied to the first host — the tt host — and is the one setting
// that lands in hosts.toml (SIGHUP class); the rest land in vpn.toml (restart).
func (in *Input) ApplyEndpointSettings(m map[string]string) {
	set := func(name string, f func(string)) {
		if v, ok := m[name]; ok {
			f(v)
		}
	}
	setBool := func(name string, p *bool) { set(name, func(v string) { *p = settings.BoolValue(v) }) }
	setInt := func(name string, p *int) { set(name, func(v string) { *p = settings.IntValue(v) }) }
	setStr := func(name string, p *string) { set(name, func(v string) { *p = v }) }

	setBool("enable_quic", &in.EnableQUIC)
	setBool("speedtest_enable", &in.SpeedtestEnable)
	setStr("speedtest_path", &in.SpeedtestPath)
	setBool("ping_enable", &in.PingEnable)
	setStr("ping_path", &in.PingPath)
	setBool("ipv6_available", &in.IPv6Available)
	setBool("allow_private_network_connections", &in.AllowPrivateNetwork)
	setInt("auth_failure_status_code", &in.AuthFailureStatusCode)
	setInt("tls_handshake_timeout_secs", &in.TLSHandshakeTimeout)
	setInt("client_listener_timeout_secs", &in.ClientListenerTimeout)
	setInt("connection_establishment_timeout_secs", &in.ConnEstablishmentTimeout)
	setInt("tcp_connections_timeout_secs", &in.TCPTimeout)
	setInt("udp_connections_timeout_secs", &in.UDPTimeout)

	if v, ok := m["allowed_sni"]; ok && len(in.Hosts) > 0 {
		in.Hosts[0].AllowedSNI = settings.ListValue(v)
	}

	// settings.DeeplinkProtocol is deliberately absent: it changes what the panel
	// writes into a deep link, not what the endpoint serves, so it has no TOML
	// mapping. The web tier reads it directly.
}
