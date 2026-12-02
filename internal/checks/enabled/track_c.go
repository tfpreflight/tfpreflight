package enabled

// Checks from track c are imported here, one blank import each.
import (
	_ "github.com/tfpreflight/tfpreflight/internal/checks/state/amistate"
	_ "github.com/tfpreflight/tfpreflight/internal/checks/state/kmsstate"
	_ "github.com/tfpreflight/tfpreflight/internal/checks/state/offeringstate"
)
