package tpm

import (
	"errors"
	"sync"

	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm/tpm2/transport"
)

// Emulator opens the emulated TPM behind the Emulated and EmulatedTPM options.
// emulator.Simulator implements it.
type Emulator interface {
	CommandChannel(seed int64) (attest.CommandChannelTPM20, error)
	Transport() (transport.TPMCloser, error)
}

var (
	emulatorMu     sync.RWMutex
	activeEmulator Emulator
)

var errNoEmulator = errors.New("no TPM emulator set: call tpm.UseEmulator(emulator.Simulator{}) first")

// UseEmulator sets the emulated TPM the Emulated and EmulatedTPM options open.
func UseEmulator(e Emulator) {
	emulatorMu.Lock()
	defer emulatorMu.Unlock()
	activeEmulator = e
}

func currentEmulator() (Emulator, error) {
	emulatorMu.RLock()
	defer emulatorMu.RUnlock()
	if activeEmulator == nil {
		return nil, errNoEmulator
	}
	return activeEmulator, nil
}
