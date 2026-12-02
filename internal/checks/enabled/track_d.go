package enabled

// Checks from track d are imported here, one blank import each.
import (
	_ "github.com/tfpreflight/tfpreflight/internal/checks/policy/principal"
	_ "github.com/tfpreflight/tfpreflight/internal/checks/policy/size"
	_ "github.com/tfpreflight/tfpreflight/internal/checks/policy/structure"
)
