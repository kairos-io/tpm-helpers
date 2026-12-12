package tpm_test

import (
	"go/build"

	. "github.com/kairos-io/tpm-helpers"
	"github.com/kairos-io/tpm-helpers/emulator"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Emulator", func() {
	It("keeps the simulator out of the main package", func() {
		pkg, err := build.Default.ImportDir(".", 0)
		Expect(err).NotTo(HaveOccurred())
		Expect(pkg.Imports).NotTo(ContainElement(ContainSubstring("simulator")))
	})

	It("fails clearly when no emulator is set", func() {
		UseEmulator(nil)
		DeferCleanup(UseEmulator, emulator.Simulator{})

		_, err := GetPubHash(Emulated)
		Expect(err).To(MatchError(ContainSubstring("no TPM emulator set")))
		_, err = EncryptBlob([]byte("foo"), EmulatedTPM)
		Expect(err).To(MatchError(ContainSubstring("no TPM emulator set")))
	})
})
