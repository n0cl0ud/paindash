// Package model holds the types shared by the store, the pipeline and the
// HTTP API. JSON names follow the UI contract in web/src/api/types.ts.
package model

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/n0cl0ud/paindash/internal/versions"
)

type Severity string

const (
	Critical   Severity = "Critical"
	High       Severity = "High"
	Medium     Severity = "Medium"
	Low        Severity = "Low"
	Negligible Severity = "Negligible"
	Unknown    Severity = "Unknown"
)

// Severities is ordered from worst to least severe.
var Severities = []Severity{Critical, High, Medium, Low, Negligible, Unknown}

// Rank orders severities: higher is worse.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 5
	case High:
		return 4
	case Medium:
		return 3
	case Low:
		return 2
	case Negligible:
		return 1
	}
	return 0
}

var vulnID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{2,99}$`)

// ValidVulnID tells the name of a vulnerability from anything else:
// CVE-2099-0001, GHSA-xxxx-xxxx-xxxx, RHSA-2099:0001, ALAS2-2099-001...
func ValidVulnID(id string) bool { return vulnID.MatchString(id) }

func ParseSeverity(s string) Severity {
	for _, sev := range Severities {
		if strings.EqualFold(s, string(sev)) {
			return sev
		}
	}
	return Unknown
}

// SeverityCounts always carries every severity so the UI gets a full record.
func SeverityCounts() map[Severity]int {
	m := make(map[Severity]int, len(Severities))
	for _, s := range Severities {
		m[s] = 0
	}
	return m
}

type WorkloadRef struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

func (w WorkloadRef) Key() string {
	return w.Cluster + "/" + w.Namespace + "/" + w.Kind + "/" + w.Name
}

// How a workload can be reached.
const (
	ExposureInternet = "internet" // public entrypoint or internet-facing LoadBalancer
	ExposureInternal = "internal" // internal entrypoints or LoadBalancers only
	ExposureNone     = "none"
)

// ExposureRank orders exposures: higher is wider.
func ExposureRank(e string) int {
	switch e {
	case ExposureInternet:
		return 2
	case ExposureInternal:
		return 1
	}
	return 0
}

// WiderExposure returns the widest of two exposures.
func WiderExposure(a, b string) string {
	if ExposureRank(b) > ExposureRank(a) {
		return b
	}
	if a == "" {
		return ExposureNone
	}
	return a
}

// Container is one (workload, container, digest) tuple running in a cluster.
// During a rollout a workload container can run two digests at once.
type Container struct {
	Env string
	WorkloadRef
	Container string
	Image     string // reference as deployed (tag or digest)
	Ref       string // pullable reference repo@sha256:...
	Digest    string
	Exposure  string
	FirstSeen time.Time
	LastSeen  time.Time
	Source    string // OCI label org.opencontainers.image.source, "" if unknown
	Revision  string // OCI label org.opencontainers.image.revision
	Distro    string // e.g. "debian 11.7", "" without one
	DistroEOL bool   // it reached its end of life
}

func (c Container) Key() string {
	return c.WorkloadRef.Key() + "/" + c.Container + "@" + c.Digest
}

// SlotKey identifies the workload container regardless of the image it runs.
func (c Container) SlotKey() string {
	return c.WorkloadRef.Key() + "/" + c.Container
}

// PromotionKey identifies the same workload container across clusters/envs.
func (c Container) PromotionKey() string {
	return c.Namespace + "/" + c.Kind + "/" + c.Name + "/" + c.Container
}

// Who gave a CVSS score.
const (
	ScoredByAssigner   = "assigner"   // the organization that assigned the CVE
	ScoredByNVD        = "nvd"        // the national vulnerability database
	ScoredByAdvisory   = "advisory"   // an advisory database (GitHub) or a distribution
	ScoredByEnrichment = "enrichment" // a bulk enrichment of CVE records (CISA)
)

// Scorers is ordered from the least to the most trusted.
var Scorers = []string{ScoredByEnrichment, ScoredByAdvisory, ScoredByNVD, ScoredByAssigner}

// ScorerRank orders the sources of scores: higher is more trusted, 0 is none.
func ScorerRank(source string) int { return slices.Index(Scorers, source) + 1 }

type Vuln struct {
	ID             string
	Aliases        []string
	Severity       Severity // in the match it comes from: see FindingRow.Severity
	CVSS           *float64
	CVSSSource     string // ScoredBy..., "" without a score
	CVSSScorer     string // who, when known: "NVD", "redhat.com", "GitHub"
	EPSS           *float64
	EPSSPercentile *float64
	KEV            *bool // nil: unknown, leave the stored value untouched
	KEVAddedAt     *time.Time
	Description    string
	URL            string
}

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
	PURL    string `json:"purl"`
}

// How a package was identified in an image, from most to least reliable.
const (
	SourceOS        = "os"         // OS package database (apk, dpkg, rpm)
	SourceBuildInfo = "build-info" // metadata compiled into a binary (Go, Rust auditable)
	SourceManifest  = "manifest"   // language manifest (pom.properties, package.json...)
	SourceHeuristic = "heuristic"  // version string pattern-matched in a binary
	SourceUnknown   = "unknown"
)

// Whether a package can be fixed by an upgrade.
const (
	Fixed      = "fixed"     // some versions fix it
	NotFixed   = "not-fixed" // no fix yet
	WontFix    = "wont-fix"  // the distribution does not plan one
	FixUnknown = "unknown"   // the advisory does not say
)

// Match is one vulnerability found in one package of an SBOM. Its severity
// and its advisory link are the ones of Vuln.
type Match struct {
	Vuln      Vuln
	Pkg       Package
	FixedIn   []string
	FixTarget string // the lowest fix above the installed version, "" if none
	FixState  string
	Source    string
	Location  string   // file the package was found in
	Symbols   []string // vulnerable Go functions found in the binary (MergeSymbols), none when unknown
	// NotLinked: the advisory names its vulnerable functions and the Go binary
	// has none of them. Symbols are then the ones of the advisory.
	NotLinked bool
}

// ScanResult is what matching the SBOM of an image gives.
type ScanResult struct {
	Matches   []Match
	DBBuilt   time.Time // build time of the vulnerability DB
	Distro    string    // e.g. "debian 11.7", "" without one
	DistroEOL bool
}

// FindingRow is a stored match for an image digest.
type FindingRow struct {
	VulnID string
	Pkg    Package
	// Severity in this package: distributions rate the same CVE differently.
	// "" until the image is rematched by a version that records it.
	Severity  Severity
	FixedIn   []string
	FixTarget string
	FixState  string
	URL       string // advisory matched
	FirstSeen time.Time
	Source    string
	Location  string
	// The first ShownSymbols of Match.Symbols, and how many there are.
	Symbols     []string
	SymbolCount int
}

// ShownSymbols is how many vulnerable functions of a finding are shown.
const ShownSymbols = 6

// VulnRef is the minimal view of a vuln used to describe changes in events.
type VulnRef struct {
	ID       string
	Severity Severity
	KEV      bool
}

// Dataset is everything the read API needs, loaded in one go and cached.
type Dataset struct {
	Containers []Container             // all envs
	Findings   map[string][]FindingRow // by image digest
	// The rows of Match.NotLinked, by image digest. Apart: nothing counts them,
	// and only the findings asked for with them show them.
	NotLinked   map[string][]FindingRow
	Vulns       map[string]Vuln
	ImageStatus map[string]string // digest -> pending|scanning|scanned|failed
	ImageErrors map[string]ImageError
	Exceptions  []Exception // active ones only
	State       map[string]string
	// Unscoped is the full dataset a scoped one was cut from: promotion hints
	// look for fixes in every env, whatever the scope.
	Unscoped *Dataset
}

// ImageError is the last scan failure of an image.
type ImageError struct {
	Error    string
	Attempts int
}

// ---- API payloads -----------------------------------------------------------

type EnvInfo struct {
	Name     string   `json:"name"`
	Clusters []string `json:"clusters"`
}

type User struct {
	// Email names the user: a verified address, or the closest thing that the
	// provider gives. It can be somebody else's elsewhere: Subject never is.
	Email   string   `json:"email"`
	Subject string   `json:"-"`
	Groups  []string `json:"groups"`
	// CanEdit: may record and revoke exceptions, for something at least.
	CanEdit bool `json:"canEdit"`
	// Token: a script or an agent, with the API token of that user named
	// TokenName. TokenRole is the most that it does, TokenScope what it is
	// limited to, and Claims that it may claim fix tasks (the role fixer).
	Token      bool        `json:"-"`
	TokenName  string      `json:"-"`
	TokenRole  string      `json:"-"`
	TokenScope *TokenScope `json:"-"`
	Claims     bool        `json:"-"`
}

// TokenScope names what an API token is limited to, among what its owner
// reads, with the patterns of the access policy: a name, or one with * for any
// run of characters. A dimension that is left out limits nothing.
type TokenScope struct {
	Envs       []string `json:"envs,omitempty"`
	Clusters   []string `json:"clusters,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
	Workloads  []string `json:"workloads,omitempty"` // namespace/name
}

// FixClaim tells who works on a fix task, the pull request to make in Repo. It
// lasts as long as one of the Places it was made for.
type FixClaim struct {
	Env, Kind, Repo, Image string
	Places                 []string // cluster/namespace/kind/name/container@digest
	By, Via                string   // the user, and the name of their API token
	Subject                string   // User.Subject: whose claim it is, whatever the name. Empty in the ones of before 0.9.2
	PullRequest            string
	At, ExpiresAt          time.Time
}

// Concerns reports whether the claim was made for the work of t: for one of
// its places. Who sees a part of what a pull request fixes, or would fix it
// another way, is still about the same containers.
func (c FixClaim) Concerns(t FixClaim) bool {
	return c.Env == t.Env && slices.ContainsFunc(c.Places, func(p string) bool { return slices.Contains(t.Places, p) })
}

// APIToken lets a script use /api/v1 in the name of its owner. Its text is not
// kept.
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Owner      string     `json:"owner"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	// Role is the most that it does, whatever its owner may: summary, reader
	// or fixer. Scope is what it is limited to, nil for all that its owner reads.
	Role   string      `json:"role"`
	Scope  *TokenScope `json:"scope,omitempty"`
	Claims bool        `json:"claims"` // Role is fixer: it may claim fix tasks
	Mode   string      `json:"-"`      // PAINDASH_AUTH it was made with: worthless in another
	// Groups of the owner as they were last read, at SeenAt: nil for the local
	// accounts, whose file tells them at each use.
	Groups  []string   `json:"-"`
	SeenAt  *time.Time `json:"-"`
	Account string     `json:"-"` // local: fingerprint of the account
	Subject string     `json:"-"` // User.Subject of the owner
}

type Meta struct {
	Envs   []EnvInfo `json:"envs"`
	User   *User     `json:"user"`
	VulnDB struct {
		BuiltAt   *time.Time `json:"builtAt"`
		CheckedAt *time.Time `json:"checkedAt"`
	} `json:"vulnDb"`
	Inventory struct {
		Source     string     `json:"source"`
		LastSyncAt *time.Time `json:"lastSyncAt"`
	} `json:"inventory"`
	ExposureAvailable bool   `json:"exposureAvailable"`
	Demo              bool   `json:"demo"`
	GitOpsRepo        string `json:"gitopsRepo"` // GitHub "owner/name" of the cluster manifests
	// Envs in the order fixes are promoted (e.g. dev, test, prod).
	Promotion    []string `json:"promotion"`
	AuthDisabled bool     `json:"authDisabled"`
	// SignOut: paindash holds the session (oidc, local) and signs out with
	// POST /auth/logout.
	SignOut bool `json:"signOut"`
	// Access is what the caller may read and do.
	Access AccessInfo `json:"access"`
}

// AccessInfo tells a caller what its access is. Restricted: something that
// runs is out of its reach, and the numbers it gets are those of the rest.
type AccessInfo struct {
	Role       string `json:"role"` // the highest it has somewhere: none, summary, reader, fixer, editor
	Restricted bool   `json:"restricted"`
	Tokens     bool   `json:"tokens"` // may make API tokens
	// TokensAdmin: may list and revoke the API tokens of the others.
	TokensAdmin bool `json:"tokensAdmin"`
	// Exceptions tells how far the exceptions it records may reach: "all"
	// workloads, "some" namespaces or workloads, "" when it records none.
	Exceptions string `json:"exceptions"`
}

type ImageCounts struct {
	Total   int `json:"total"`
	Scanned int `json:"scanned"`
	Pending int `json:"pending"`
	Failed  int `json:"failed"`
}

type Summary struct {
	Env               string           `json:"env"`
	KEV               int              `json:"kev"`
	CriticalFixable   int              `json:"criticalFixable"`
	BySeverity        map[Severity]int `json:"bySeverity"`
	WorkloadsAffected int              `json:"workloadsAffected"`
	WorkloadsTotal    int              `json:"workloadsTotal"`
	InternetAffected  int              `json:"internetAffected"`
	// Distinct high vulnerabilities with a fix, on internet-facing workloads.
	HighFixableInternet int         `json:"highFixableInternet"`
	Images              ImageCounts `json:"images"`
	// Left out of the counts above and of the default findings list.
	Suspect            int `json:"suspect"`
	Excepted           int `json:"excepted"`
	ExceptionsExpiring int `json:"exceptionsExpiring"`
	// Findings whose vulnerable functions are not in the Go binary (Finding.Linked),
	// suspect and excepted ones included: in no count above, and in the findings
	// list only when asked for.
	NotLinked int `json:"notLinked"`
}

type AffectedContainer struct {
	WorkloadRef
	Exposure  string `json:"exposure"`
	Container string `json:"container"`
	Image     string `json:"image"`
	Digest    string `json:"digest"`
	// In this container: the versions of the package, the worst severity, and
	// its distribution when it reached its end of life and the package is one
	// of its own (no fix will come).
	Versions  []string `json:"versions,omitempty"`
	Severity  Severity `json:"severity,omitempty"`
	EOLDistro string   `json:"eolDistro,omitempty"`
}

type PromotionHint struct {
	Env     string `json:"env"`
	Cluster string `json:"cluster"`
	Image   string `json:"image"`
	Digest  string `json:"digest"`
}

type Finding struct {
	VulnID         string     `json:"vulnId"`
	Aliases        []string   `json:"aliases"`
	Severity       Severity   `json:"severity"` // the worst among its containers
	CVSS           *float64   `json:"cvss"`
	CVSSSource     string     `json:"cvssSource"` // ScoredBy..., "" without a score
	CVSSScorer     string     `json:"cvssScorer"` // who, "" when unknown
	EPSS           *float64   `json:"epss"`
	EPSSPercentile *float64   `json:"epssPercentile"`
	KEV            bool       `json:"kev"`
	KEVAddedAt     *time.Time `json:"kevAddedAt"`
	Description    string     `json:"description"`
	URL            string     `json:"url"`
	Package        Package    `json:"package"` // Version: every installed one, ", "-separated
	// The fixes: all of them (empty: no fix), then for each installed version
	// its own and the one to move to. A version of one distribution release is
	// never sent to the fix of another. UnfixedVersions have none.
	FixedIn          []string            `json:"fixedIn"`
	FixedInByVersion map[string][]string `json:"fixedInByVersion"`
	FixTargets       map[string]string   `json:"fixTargets"`
	UnfixedVersions  []string            `json:"unfixedVersions"`
	FixState         string              `json:"fixState"`
	FirstSeen        time.Time           `json:"firstSeen"`
	Exposure         string              `json:"exposure"`
	Workloads        []AffectedContainer `json:"workloads"`
	Promotion        []PromotionHint     `json:"promotion"`
	Source           string              `json:"source"`
	Location         string              `json:"location"`
	// Go binaries: the vulnerable functions they link (ShownSymbols at most), and
	// how many in the one that has the most. Without any, the module matched by
	// its version alone.
	Symbols     []string `json:"symbols"`
	SymbolCount int      `json:"symbolCount"`
	// Linked is false when the advisory names its vulnerable functions and the Go
	// binaries of these containers have none of them: Symbols are then the ones
	// of the advisory. Such a finding is in no count and no fix task.
	Linked    bool       `json:"linked"`
	Suspect   bool       `json:"suspect"`
	Exception *Exception `json:"exception"`
}

// VEX justifications (OpenVEX "not_affected").
var VexJustifications = []string{
	"component_not_present",
	"vulnerable_code_not_present",
	"vulnerable_code_not_in_execute_path",
	"vulnerable_code_cannot_be_controlled_by_adversary",
	"inline_mitigations_already_exist",
}

// Exception is an OpenVEX "not_affected" statement for a vuln in a package,
// optionally limited to a namespace, a workload or one of its containers, and to
// the versions known when it was made, that always expires.
type Exception struct {
	ID               int64      `json:"id"`
	VulnID           string     `json:"vulnId"`
	Package          string     `json:"package"`
	Namespace        string     `json:"namespace"`
	Workload         string     `json:"workload"`
	Container        string     `json:"container"`
	MaxVersion       string     `json:"maxVersion"` // up to this one, included
	Justification    string     `json:"justification"`
	Statement        string     `json:"statement"`
	Author           string     `json:"author"`
	AuthorSubject    string     `json:"-"` // User.Subject, for the audit: a name can change hands
	CreatedAt        time.Time  `json:"createdAt"`
	ExpiresAt        time.Time  `json:"expiresAt"`
	RevokedAt        *time.Time `json:"revokedAt"`
	RevokedBy        *string    `json:"revokedBy"`
	RevokedBySubject string     `json:"-"`
	State            string     `json:"state"`
}

// InstalledPackage is a package that an image contains, and the first places
// where it is.
type InstalledPackage struct {
	Name, Version, Type string
	Locations           []string
}

// ExpiringWithin is how early an active exception is flagged as expiring.
const ExpiringWithin = 14 * 24 * time.Hour

// StateAt derives the state of an exception at a point in time.
func (e Exception) StateAt(now time.Time) string {
	switch {
	case e.RevokedAt != nil:
		return "revoked"
	case !e.ExpiresAt.After(now):
		return "expired"
	case e.ExpiresAt.Sub(now) < ExpiringWithin:
		return "expiring"
	}
	return "active"
}

// Scope says in a few words where the exception applies, "" everywhere, to add
// after what it is about.
func (e Exception) Scope() string {
	var parts []string
	switch {
	case e.Workload != "":
		parts = append(parts, e.Namespace+"/"+e.Workload)
	case e.Namespace != "":
		parts = append(parts, "namespace "+e.Namespace)
	}
	if e.Container != "" {
		parts = append(parts, "container "+e.Container)
	}
	if e.MaxVersion != "" {
		parts = append(parts, "up to "+e.MaxVersion)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// Outlasts reports whether the exception still covers all that another one does
// when that one expires.
func (e Exception) Outlasts(o Exception) bool {
	return e.ID != o.ID && e.VulnID == o.VulnID && e.Package == o.Package &&
		(e.Namespace == "" || e.Namespace == o.Namespace) &&
		(e.Workload == "" || e.Workload == o.Workload) &&
		(e.Container == "" || e.Container == o.Container) &&
		(e.MaxVersion == "" || o.MaxVersion != "" && versions.Compare(o.MaxVersion, e.MaxVersion) <= 0) &&
		(e.ExpiresAt.After(o.ExpiresAt) || e.ExpiresAt.Equal(o.ExpiresAt) && e.ID > o.ID)
}

// Covers reports whether the exception applies to a vuln in a package of a
// running container: to every version that it has.
func (e Exception) Covers(vulnID, pkg string, c AffectedContainer) bool {
	return e.VulnID == vulnID && e.Package == pkg &&
		(e.Namespace == "" || e.Namespace == c.Namespace) &&
		(e.Workload == "" || e.Workload == c.Name) &&
		(e.Container == "" || e.Container == c.Container) &&
		(e.MaxVersion == "" || len(c.Versions) > 0 && !slices.ContainsFunc(c.Versions, func(v string) bool { return versions.Compare(v, e.MaxVersion) > 0 }))
}

type WorkloadContainer struct {
	Name      string       `json:"name"`
	Image     string       `json:"image"`
	Digest    string       `json:"digest"`
	Distro    string       `json:"distro"` // e.g. "debian 11.7", "" without one
	DistroEOL bool         `json:"distroEol"`
	Origin    *ImageOrigin `json:"origin,omitempty"` // workload detail only
}

// ImageOrigin tells where to fix an image: in its source repo when we build
// it, by bumping it in the GitOps repo otherwise.
type ImageOrigin struct {
	FirstParty bool   `json:"firstParty"` // built by one of our GitHub owners
	Repo       string `json:"repo"`       // GitHub "owner/name" (upstream when third-party), "" if unknown
	Revision   string `json:"revision"`   // commit the image was built from, "" if unknown
	Guessed    bool   `json:"guessed"`    // repo inferred from the image name: no source label
}

type Workload struct {
	WorkloadRef
	Env          string              `json:"env"`
	Exposure     string              `json:"exposure"`
	Containers   []WorkloadContainer `json:"containers"`
	Counts       map[Severity]int    `json:"counts"`
	KEV          int                 `json:"kev"`
	Fixable      int                 `json:"fixable"`
	LastChangeAt time.Time           `json:"lastChangeAt"`
}

// ImageScan is the scan state of one image running in an env.
type ImageScan struct {
	Image     string              `json:"image"` // reference as deployed
	Digest    string              `json:"digest"`
	Status    string              `json:"status"` // pending|scanning|scanned|failed
	Error     string              `json:"error"`  // last failure, also kept while a retry is pending
	Attempts  int                 `json:"attempts"`
	Workloads []AffectedContainer `json:"workloads"`
}

type WorkloadDetail struct {
	Workload Workload  `json:"workload"`
	Findings []Finding `json:"findings"`
}

type EventType string

const (
	EventDeployed      EventType = "deployed"
	EventRemoved       EventType = "removed"
	EventScanCompleted EventType = "scan_completed"
	EventScanFailed    EventType = "scan_failed"
	EventVulnsNew      EventType = "vulns_new"
	EventVulnsFixed    EventType = "vulns_fixed"
	EventKEVAdded      EventType = "kev_added"
	EventDBUpdated     EventType = "db_updated"
	EventExceptionAdd  EventType = "exception_added"
	EventExceptionRev  EventType = "exception_revoked"
	EventExceptionExp  EventType = "exception_expired"
	EventExceptionSoon EventType = "exception_expiring"
)

// AllEnvs is the env of events that concern every environment.
const AllEnvs = "*"

type Delta struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	KEV     int `json:"kev"`
}

// HistoryPoint is an env's headline numbers at a time, counted like the
// summary tiles, with the events since the previous point that explain the move.
type HistoryPoint struct {
	At                  time.Time       `json:"t"`
	KEV                 int             `json:"kev"`
	CriticalFixable     int             `json:"criticalFixable"`
	HighFixableInternet int             `json:"highFixableInternet"`
	Excepted            int             `json:"excepted"`
	Changes             []HistoryChange `json:"changes"`
}

// SameNumbers reports whether two points have the same headline numbers.
func (p HistoryPoint) SameNumbers(o HistoryPoint) bool {
	return p.KEV == o.KEV && p.CriticalFixable == o.CriticalFixable &&
		p.HighFixableInternet == o.HighFixableInternet && p.Excepted == o.Excepted
}

// HistoryFact is what the history numbers are made of: one (vulnerability,
// package name, package type) on one workload of an env, with every attribute
// the counts look at. Comparable, so that identical facts are equal map keys.
type HistoryFact struct {
	Env string
	WorkloadRef
	VulnID   string
	PkgName  string
	PkgType  string
	Severity Severity
	KEV      bool
	HasFix   bool
	Suspect  bool // misidentified package on one of the workload's containers
	Covered  bool // an active exception covers it on this workload
	Exposure string
}

type HistoryChange struct {
	At    time.Time `json:"t"`
	Type  EventType `json:"type"`
	Title string    `json:"title"`
	Delta *Delta    `json:"delta,omitempty"`
}

type LiveEvent struct {
	ID       int64        `json:"id"`
	TS       time.Time    `json:"ts"`
	Env      string       `json:"env"`
	Cluster  string       `json:"cluster"`
	Type     EventType    `json:"type"`
	Title    string       `json:"title"`
	Severity *Severity    `json:"severity"`
	Workload *WorkloadRef `json:"workload"`
	Image    *string      `json:"image"`
	Delta    *Delta       `json:"delta"`
	// Scope, for an event about an exception: what the exception is for. It
	// tells who may read the event, like Workload for the others.
	Scope *EventScope `json:"-"`
}

// EventScope is the namespace and the workload of an exception, "" for all.
type EventScope struct {
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
}
