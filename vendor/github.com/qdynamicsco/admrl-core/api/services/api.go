// Package services is the wire contract for the device system-services status
// API: what the init supervisor (s6) is running on a device, and whether each
// service is stable or crashing.
//
// Subject: cmd.<deviceID>.system.services (request/reply, CBOR).
package services

// Health values. They answer "is this service OK" so a dashboard does not
// have to re-derive it from the raw s6 fields.
const (
	// HealthStable: running, ready, and no recent unclean deaths.
	HealthStable = "stable"
	// HealthStarting: running but has not signalled readiness yet.
	HealthStarting = "starting"
	// HealthUnstable: running now, but it died uncleanly recently or has only
	// just come back up.
	HealthUnstable = "unstable"
	// HealthFlapping: dying uncleanly over and over (a crash loop).
	HealthFlapping = "flapping"
	// HealthRestarting: down, s6 is about to respawn it.
	HealthRestarting = "restarting"
	// HealthStopped: down and not wanted up (administratively stopped, or a
	// service that ships with a ./down file).
	HealthStopped = "stopped"
	// HealthUnavailable: down because the hardware it needs is absent (for
	// example wpa_supplicant on a board with no Wi-Fi, bluetoothd with no
	// Bluetooth). Not a fault; Service.Reason says what is missing.
	HealthUnavailable = "unavailable"
	// HealthUnsupervised: no usable s6 status (s6-supervise not running, or
	// the status file is unreadable).
	HealthUnsupervised = "unsupervised"
)

// State values: the raw s6 process state.
const (
	StateUp        = "up"
	StateDown      = "down"
	StateFinishing = "finishing" // ./finish is running
	StatePaused    = "paused"    // SIGSTOPped via s6-svc -p
)

// Request narrows a services query. An empty body means "everything".
type Request struct {
	// Name limits the reply to one service.
	Name string `json:"name,omitempty" cbor:"1,keyasint,omitempty"`
	// Deaths is how many recent deaths to include per service (default 5, max 50).
	Deaths int `json:"deaths,omitempty" cbor:"2,keyasint,omitempty"`
}

// Report is the reply.
type Report struct {
	// Supervisor is the init supervisor the data came from ("s6").
	Supervisor string `json:"supervisor" cbor:"1,keyasint"`
	// CollectedAt is unix milliseconds on the device clock.
	CollectedAt int64     `json:"collectedAt" cbor:"2,keyasint"`
	Summary     Summary   `json:"summary" cbor:"3,keyasint"`
	Services    []Service `json:"services" cbor:"4,keyasint,omitempty"`
	// Error is set when the report could not be produced (no scan dir, unknown
	// service name, ...). Services may still hold partial data.
	Error string `json:"error,omitempty" cbor:"5,keyasint,omitempty"`
}

// Summary counts services per health value. The JSON keys are always present
// so a client never has to default a missing count.
type Summary struct {
	Total        int `json:"total" cbor:"1,keyasint"`
	Stable       int `json:"stable" cbor:"2,keyasint"`
	Starting     int `json:"starting" cbor:"3,keyasint,omitempty"`
	Unstable     int `json:"unstable" cbor:"4,keyasint,omitempty"`
	Flapping     int `json:"flapping" cbor:"5,keyasint,omitempty"`
	Restarting   int `json:"restarting" cbor:"6,keyasint,omitempty"`
	Stopped      int `json:"stopped" cbor:"7,keyasint,omitempty"`
	Unsupervised int `json:"unsupervised" cbor:"8,keyasint,omitempty"`
	Unavailable  int `json:"unavailable" cbor:"9,keyasint,omitempty"`
}

// Service is one supervised service.
type Service struct {
	Name   string `json:"name" cbor:"1,keyasint"`
	State  string `json:"state" cbor:"2,keyasint"`
	Health string `json:"health" cbor:"3,keyasint"`

	PID int `json:"pid,omitempty" cbor:"4,keyasint,omitempty"`
	// Ready is false while a service with a notification-fd is still starting.
	Ready bool `json:"ready" cbor:"5,keyasint"`
	// WantUp is what s6 is trying to do; NormallyUp is false for services
	// that ship a ./down file (they are expected to be down by default).
	WantUp     bool `json:"wantUp" cbor:"6,keyasint"`
	NormallyUp bool `json:"normallyUp" cbor:"7,keyasint"`

	// SinceUnix is when the service entered its current state (unix seconds);
	// UptimeSeconds is the time since then while up.
	SinceUnix     int64 `json:"sinceUnix,omitempty" cbor:"8,keyasint,omitempty"`
	UptimeSeconds int64 `json:"uptimeSeconds,omitempty" cbor:"9,keyasint,omitempty"`

	// Deaths is the retained death count (s6 keeps the last 100 by default);
	// Crashes counts the unclean ones. The Recent* fields cover RecentWindowSeconds.
	Deaths              int   `json:"deaths" cbor:"10,keyasint"`
	Crashes             int   `json:"crashes" cbor:"11,keyasint"`
	RecentDeaths        int   `json:"recentDeaths" cbor:"12,keyasint"`
	RecentCrashes       int   `json:"recentCrashes" cbor:"13,keyasint"`
	RecentWindowSeconds int64 `json:"recentWindowSeconds" cbor:"14,keyasint"`

	// LastDeaths is newest first.
	LastDeaths []Death `json:"lastDeaths" cbor:"15,keyasint,omitempty"`
	// Reason is a short human-readable explanation of a non-stable health.
	Reason string `json:"reason,omitempty" cbor:"16,keyasint,omitempty"`
}

// Death is one recorded exit of a service process.
type Death struct {
	AtUnix int64 `json:"atUnix" cbor:"1,keyasint"`
	// ExitCode is the process exit status; 128+N when killed by signal N.
	ExitCode int `json:"exitCode" cbor:"2,keyasint"`
	// Signal is the terminating signal, 0 for a normal exit.
	Signal int `json:"signal,omitempty" cbor:"3,keyasint,omitempty"`
	// Clean is true for exit 0 or a plain SIGTERM (s6-svc -t, a managed restart).
	Clean bool `json:"clean" cbor:"4,keyasint"`
}
