// Package artifact stores versioned web pages agents publish: one folder per
// artifact, one immutable folder per version, and a small JSON record.
//
//	<dir>/<slug>/artifact.json
//	<dir>/<slug>/<n>/index.html, ...
//
// The store knows nothing about the vault; the server writes the note that
// makes an artifact searchable. Errors meant for the agent are vault.Errorf
// and vault.NotFoundf.
package artifact

import "time"

// RecordName is the file that describes an artifact, in its folder.
const RecordName = "artifact.json"

// IndexName is the page every version must hold.
const IndexName = "index.html"

// File is one file of a version. Path is slash-separated and relative.
type File struct {
	Path string
	Data []byte
}

// Meta is what a publish says about an artifact besides its files.
type Meta struct {
	Title  string `json:"title"`
	Source string `json:"source,omitempty"` // where it came from: a thread, repo or PR
	Note   string `json:"note,omitempty"`   // vault-relative path of its note
}

// Version is one published version. Versions are numbered from 1.
type Version struct {
	N       int       `json:"n"`
	Created time.Time `json:"created"`
	Bytes   int64     `json:"bytes"`
	Files   []string  `json:"files"` // sorted paths
}

// Artifact is the record in artifact.json. Versions is never empty, oldest first.
type Artifact struct {
	Slug string `json:"slug"`
	Meta
	Versions []Version `json:"versions"`
}

// Live is the version viewers get: the newest.
func (a *Artifact) Live() Version { return a.Versions[len(a.Versions)-1] }

// Version returns version n.
func (a *Artifact) Version(n int) (Version, bool) {
	if n < 1 || n > len(a.Versions) {
		return Version{}, false
	}
	return a.Versions[n-1], true
}
