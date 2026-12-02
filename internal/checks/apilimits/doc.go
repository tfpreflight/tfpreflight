// Package apilimits is the check for class 20 of the launch matrix: a planned
// value that AWS's own API model says is invalid, where the Terraform provider
// does not check it, so plan passes and apply fails.
//
// The limits come from a pack the pack builder writes (aws/constraints). The
// check compares each planned value with its limit. It calls no AWS API, it
// runs in shadow mode, and it never blocks. A value that is unknown until
// apply, empty, or of a type the check does not understand is skipped.
package apilimits
