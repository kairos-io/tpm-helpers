// Package emulator provides an in-process TPM simulator for tests.
//
// It links the TPM 2.0 reference code, which needs cgo and the OpenSSL headers,
// so it lives apart from the main package: a program that only verifies quotes
// does not build it. Register it with tpm.UseEmulator(emulator.Simulator{}).
package emulator

import (
	"github.com/google/go-attestation/attest"
	tpmtools "github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"github.com/kairos-io/tpm-helpers/backend"
)

// Simulator opens the go-tpm-tools TPM simulator.
type Simulator struct{}

// CommandChannel opens the simulator. A seed of 0 gives a random TPM, any
// other seed always gives the same TPM.
func (Simulator) CommandChannel(seed int64) (attest.CommandChannelTPM20, error) {
	var (
		sim *tpmtools.Simulator
		err error
	)
	if seed != 0 {
		sim, err = tpmtools.GetWithFixedSeedInsecure(seed)
	} else {
		sim, err = tpmtools.Get()
	}
	if err != nil {
		return nil, err
	}
	return backend.Fake(sim), nil
}

// Transport opens the simulator as a go-tpm transport.
func (Simulator) Transport() (transport.TPMCloser, error) {
	return simulator.OpenSimulator()
}
