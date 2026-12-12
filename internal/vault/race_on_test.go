//go:build race

package vault

// The race detector slows regular expression matching down about twentyfold.
const raceSlowdown = 20
