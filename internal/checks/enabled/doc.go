// Package enabled links the registered checks into the program. Each track has
// one file here and imports its own check packages there with a blank import,
// so adding a check edits one file that only that track touches.
package enabled
