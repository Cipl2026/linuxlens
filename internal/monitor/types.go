package monitor

import "time"

// Source status values reported for each data source.
const (
	StatusOK          = "ok"
	StatusPartial     = "partial"
	StatusUnavailable = "unavailable"
	StatusDisabled    = "disabled"
	StatusPending     = "pending" // a background check has not finished yet
)

// Source describes where one section of the dashboard got its data and,
// when the data is missing or incomplete, why and what to check.
type Source struct {
	Status      string    `json:"status"`
	Source      string    `json:"source,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Hint        string    `json:"hint,omitempty"`
	CollectedAt time.Time `json:"collectedAt"`
}

type Memory struct {
	Total     uint64 `json:"total"`
	Available uint64 `json:"available"`
	SwapTotal uint64 `json:"swapTotal"`
	SwapFree  uint64 `json:"swapFree"`
}

type Disk struct {
	Mount       string `json:"mount"`
	Device      string `json:"device"`
	FSType      string `json:"fsType"`
	Total       uint64 `json:"total"`
	Free        uint64 `json:"free"`
	InodesTotal uint64 `json:"inodesTotal"`
	InodesFree  uint64 `json:"inodesFree"`
}

type Process struct {
	PID  string `json:"pid"`
	Name string `json:"name"`
	User string `json:"user"`
	RSS  uint64 `json:"rss"`
}

// ProcessGroup sums processes that share a name (for example many php-fpm workers).
type ProcessGroup struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	RSS   uint64 `json:"rss"`
}

type Account struct {
	Name  string `json:"name"`
	UID   string `json:"uid"`
	Shell string `json:"shell"`
}

type Session struct {
	User               string           `json:"user"`
	Terminal           string           `json:"terminal"`
	LoginTime          string           `json:"loginTime"`
	Idle               string           `json:"idle"`
	PID                string           `json:"pid"`
	Source             string           `json:"source"`
	ProcessesAvailable bool             `json:"processesAvailable"`
	Processes          []SessionProcess `json:"processes"`
}

type SessionProcess struct {
	PID     string `json:"pid"`
	User    string `json:"user"`
	State   string `json:"state"`
	Elapsed string `json:"elapsed"`
	Command string `json:"command"`
}

// Peer groups current ESTABLISHED TCP connections by remote address.
type Peer struct {
	IP          string   `json:"ip"`
	Connections int      `json:"connections"`
	Direction   string   `json:"direction"` // inbound, outbound or mixed
	LocalPorts  []int    `json:"localPorts"`
	RemotePorts []int    `json:"remotePorts"`
	Services    []string `json:"services"`
}

// ListenPort is a TCP port the server accepts connections on.
type ListenPort struct {
	Port     int    `json:"port"`
	Address  string `json:"address"`
	Exposure string `json:"exposure"` // all, local, specific
	Service  string `json:"service"`
}

type Network struct {
	Name      string  `json:"name"`
	Received  uint64  `json:"received"`
	Sent      uint64  `json:"sent"`
	RxRate    float64 `json:"rxRate"` // bytes per second, -1 when unknown
	TxRate    float64 `json:"txRate"`
	RxPackets uint64  `json:"rxPackets"`
	TxPackets uint64  `json:"txPackets"`
	RxErrors  uint64  `json:"rxErrors"`
	TxErrors  uint64  `json:"txErrors"`
	RxDropped uint64  `json:"rxDropped"`
	TxDropped uint64  `json:"txDropped"`
	State     string  `json:"state"`     // up, down, unknown (from /sys/class/net/*/operstate)
	SpeedMbps int     `json:"speedMbps"` // -1 when the driver does not report it (common on VMs)
}

// CPUInfo describes the processor as reported by /proc/cpuinfo and cpufreq.
type CPUInfo struct {
	Model      string  `json:"model"`
	Logical    int     `json:"logical"`
	Cores      int     `json:"cores"`   // physical cores, 0 when not reported
	Sockets    int     `json:"sockets"` // 0 when not reported
	CurrentMHz float64 `json:"currentMHz"`
	MaxMHz     float64 `json:"maxMHz"`
	FreqSource string  `json:"freqSource"`
}

// TempReading is one temperature sensor. Thresholds are pointers because a
// missing threshold must not be shown as 0.
type TempReading struct {
	Label    string   `json:"label"`
	Kind     string   `json:"kind"` // cpu, cpu-cores, drive, gpu, chipset, board, wireless, other
	Chip     string   `json:"chip"`
	Celsius  float64  `json:"celsius"`
	High     *float64 `json:"high,omitempty"`
	Critical *float64 `json:"critical,omitempty"`
	Status   string   `json:"status"` // normal, high, critical, no-threshold
	Source   string   `json:"source"`
}

type Thermal struct {
	CPU      *TempReading  `json:"cpu"` // nil when no trustworthy CPU sensor exists
	Readings []TempReading `json:"readings"`
}

// Location is where the server runs, as far as it can be known without
// guessing. It comes from the first source in the resolver order that answers.
type Location struct {
	Kind        string          `json:"kind"`      // administrator, cloud-region, geoclue, ip-estimate, none
	KindLabel   string          `json:"kindLabel"` // e.g. "Cloud region", "GeoClue estimate ±3 km"
	Source      string          `json:"source"`    // where the answer came from
	CollectedAt time.Time       `json:"collectedAt"`
	Provider    string          `json:"provider"` // cloud provider from hardware (DMI) info; empty when not detected
	Region      string          `json:"region"`   // cloud region, empty when unknown
	Zone        string          `json:"zone"`
	Place       string          `json:"place"`               // administrator text, IP-estimate place, or GeoClue description
	Country     string          `json:"country"`             // ISO code when the source reports one
	Latitude    *float64        `json:"latitude,omitempty"`  // rounded per LINUXLENS_LOCATION_PRECISION; nil when hidden
	Longitude   *float64        `json:"longitude,omitempty"` // rounded the same way
	Decimals    int             `json:"decimals"`            // decimals kept in Latitude/Longitude
	AccuracyM   float64         `json:"accuracyMeters"`      // reported accuracy radius; 0 when not reported
	Approximate bool            `json:"approximate"`         // true for GeoClue and IP estimates
	External    string          `json:"external,omitempty"`  // external service contacted, if any
	Detail      string          `json:"detail"`
	Checked     []LocationCheck `json:"checked"` // every source, in resolver order
}

// LocationCheck records what one location source did during the last lookup.
type LocationCheck struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"` // used, no-result, failed, disabled, not-applicable, skipped
	Detail string `json:"detail"`
}

// Packages summarises operating-system package updates.
type Packages struct {
	Manager        string    `json:"manager"`        // apt, dnf, yum, or empty
	Updates        int       `json:"updates"`        // -1 when unknown
	Security       int       `json:"security"`       // -1 when unknown
	ListsRefreshed time.Time `json:"listsRefreshed"` // zero when unknown
	LastChange     time.Time `json:"lastChange"`     // zero when unknown
}

type ServiceFailure struct {
	Name     string `json:"name"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

type Probes struct {
	DNS       string    `json:"dns"`      // reachable, unreachable, disabled
	Internet  string    `json:"internet"` // reachable, unreachable, disabled
	DNSTarget string    `json:"dnsTarget"`
	TCPTarget string    `json:"tcpTarget"`
	CheckedAt time.Time `json:"checkedAt"`
}

// PowerSource reports an external power input exposed by Linux sysfs.
type PowerSource struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Online    bool   `json:"online"`
	HasOnline bool   `json:"hasOnline"`
}

type SSHEvent struct {
	Time           string `json:"time"`
	User           string `json:"user"`
	IP             string `json:"ip"`
	SourcePort     string `json:"sourcePort"`
	Result         string `json:"result"` // successful, failed, probe
	Method         string `json:"method"`
	Detail         string `json:"detail,omitempty"`
	KeyType        string `json:"keyType"`
	KeyFingerprint string `json:"keyFingerprint"`
}

type SSHIP struct {
	IP         string `json:"ip"`
	Successful int    `json:"successful"`
	Failed     int    `json:"failed"`
	Probes     int    `json:"probes"`
}

type SSHActivity struct {
	Available   bool       `json:"available"`
	WindowHours int        `json:"windowHours"`
	Successful  int        `json:"successful"`
	Failed      int        `json:"failed"`
	Probes      int        `json:"probes"`
	Truncated   bool       `json:"truncated"`
	Source      string     `json:"source"`
	ByIP        []SSHIP    `json:"byIP"`
	Recent      []SSHEvent `json:"recent"`
	Events      []SSHEvent `json:"-"`
}

type WebIP struct {
	IP        string `json:"ip"`
	Requests  int    `json:"requests"`
	Errors4xx int    `json:"errors4xx"`
	Errors5xx int    `json:"errors5xx"`
	Automated bool   `json:"automated"`
	Browser   string `json:"browser"`
	Device    string `json:"device"`
}

type PathCount struct {
	Path     string `json:"path"`
	Requests int    `json:"requests"`
}

type WebActivity struct {
	Available     bool        `json:"available"`
	WindowHours   int         `json:"windowHours"`
	TotalRequests int         `json:"totalRequests"`
	Errors4xx     int         `json:"errors4xx"`
	Errors5xx     int         `json:"errors5xx"`
	Automated     int         `json:"automated"`
	Truncated     bool        `json:"truncated"`
	ByIP          []WebIP     `json:"byIP"`
	TopPaths      []PathCount `json:"topPaths"`
	Sources       []string    `json:"sources"`
	Probing       []WebProbe  `json:"probing"`
}

type WebProbe struct {
	IP        string   `json:"ip"`
	Requests  int      `json:"requests"`
	ClientErrors int  `json:"clientErrors"`
	Signals   []string `json:"signals"`
}

type SecurityFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // ok, info, warn, critical
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

type Security struct {
	Findings []SecurityFinding `json:"findings"`
	CheckedAt time.Time `json:"checkedAt"`
	SSH SecuritySSH `json:"ssh"`
	ExposedPorts []ListenPort `json:"exposedPorts"`
	WebProbing []WebProbe `json:"webProbing"`
	Privilege []PrivilegeUse `json:"privilege"`
	Fail2banBans []string `json:"fail2banBans"`
	RebootRequired bool `json:"rebootRequired"`
	RebootPackages []string `json:"rebootPackages"`
	AutoUpdates []string `json:"autoUpdates"`
	KernelCurrent string `json:"kernelCurrent"`
	KernelLatest string `json:"kernelLatest"`
	TimeSync string `json:"timeSync"`
	PatchSecurity int `json:"patchSecurity"`
}

type Snapshot struct {
	Time            time.Time         `json:"time"`
	Version         string            `json:"version"`
	TimeZone        string            `json:"timeZone"`
	Host            string            `json:"host"`
	OS              string            `json:"os"`
	Kernel          string            `json:"kernel"`
	Uptime          float64           `json:"uptime"`
	BootTime        time.Time         `json:"bootTime"`
	CPUInfo         CPUInfo           `json:"cpuInfo"`
	Thermal         Thermal           `json:"thermal"`
	Location        Location          `json:"location"`
	Packages        Packages          `json:"packages"`
	CPUs            int               `json:"cpus"`
	CPU             float64           `json:"cpu"`
	Load            string            `json:"load"`
	Memory          Memory            `json:"memory"`
	Disks           []Disk            `json:"disks"`
	Processes       []Process         `json:"processes"`
	ProcessGroups   []ProcessGroup    `json:"processGroups"`
	Accounts        []Account         `json:"accounts"`
	Sessions        []Session         `json:"sessions"`
	Peers           []Peer            `json:"peers"`
	PeersTotal      int               `json:"peersTotal"`
	Listening       []ListenPort      `json:"listening"`
	Network         []Network         `json:"network"`
	ServiceFailures []ServiceFailure  `json:"serviceFailures"`
	SSH             SSHActivity       `json:"ssh"`
	Web             WebActivity       `json:"web"`
	Security        Security          `json:"security"`
	Probes          Probes            `json:"probes"`
	PowerSources    []PowerSource     `json:"powerSources"`
	DNS             string            `json:"dns"`
	Internet        string            `json:"internet"`
	Sources         map[string]Source `json:"sources"`
	Notices         []string          `json:"notices"`
}
