package conjurapi

import (
	"os"
	"testing"
)

// TestMain is the package's one place for test-binary setup.
func TestMain(m *testing.M) {
	resetDefaultCredentialStorageModeForTests()
	os.Exit(m.Run())
}
