// Package vaultsync defines how the server keeps a vault in step with a
// remote. Git is one implementation; another (for example an encrypted
// store) can be added without touching the tools.
package vaultsync

// ConflictRecord describes a resolved conflict where the local version was
// kept next to the note.
type ConflictRecord struct {
	Path         string
	ConflictCopy string
	At           string
}

// Result is the outcome of a pull or a commit-and-push.
type Result struct {
	Changed   bool
	Committed bool
	Pushed    bool
	Warnings  []string
	Conflicts []ConflictRecord
}

// Syncer synchronises a vault.
//
// Methods ending in Locked expect the caller to hold the vault lock the
// Syncer was created with; the others take it themselves. The write tools
// hold the lock across "pull, write, commit" so no sync runs in between.
type Syncer interface {
	Enabled() bool
	// Pull brings in remote changes before a write or on a timer.
	Pull(reason string) Result
	PullLocked(reason string) Result
	// CommitAndPushLocked records the files a tool wrote (absolute paths) and
	// publishes them.
	CommitAndPushLocked(paths []string, message string) Result
	// PushPending publishes local commits a failed push left behind. It
	// returns whether it pushed and the error text when it failed.
	PushPending() (bool, string)
	// Start begins background syncing; Stop ends it.
	Start()
	Stop()
	// DoctorLines reports sync health; with fix it pulls and pushes first.
	DoctorLines(fix bool) []string
}

// Disabled is the Syncer used when no sync is configured.
type Disabled struct{}

func (Disabled) Enabled() bool                               { return false }
func (Disabled) Pull(string) Result                          { return Result{} }
func (Disabled) PullLocked(string) Result                    { return Result{} }
func (Disabled) CommitAndPushLocked([]string, string) Result { return Result{} }
func (Disabled) PushPending() (bool, string)                 { return false, "" }
func (Disabled) Start()                                      {}
func (Disabled) Stop()                                       {}
func (Disabled) DoctorLines(bool) []string                   { return []string{"git sync: disabled"} }
