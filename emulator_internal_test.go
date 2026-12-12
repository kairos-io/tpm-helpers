package tpm

import "github.com/kairos-io/tpm-helpers/emulator"

// The tests run on the simulator. This file is in package tpm, so it also
// applies to the tpm_test specs, which are linked against this package.
func init() {
	UseEmulator(emulator.Simulator{})
}
