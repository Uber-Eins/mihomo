package outbound

type TorOption struct {
	BasicOption
	Name           string         `proxy:"name"`
	UDP            bool           `proxy:"udp,omitempty"`
	ExecutablePath string         `proxy:"executable-path,omitempty"`
	DataDirectory  string         `proxy:"data-directory,omitempty"`
	Torrc          map[string]any `proxy:"torrc,omitempty"`
}
