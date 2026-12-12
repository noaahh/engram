// Package version holds engram's version, set at build time with
// -ldflags "-X github.com/noaahh/engram/internal/version.Version=...".
package version

// Version is reported by --version, to MCP clients and to qmd.
var Version = "0.1.0"
