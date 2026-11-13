package edgewire

import "github.com/AdmrlOS/edgewire/internal/transportcfg"

// LivenessBounds are explicit endpoint liveness limits in milliseconds.
// Options.CustomLiveness applies the same validation as signed bounds.
type LivenessBounds = transportcfg.Liveness
