//go:build !race

package scan

import "time"

const raceDetector = false

// timeLimit is the time a timed test allows for d of work.
func timeLimit(d time.Duration) time.Duration { return d }
