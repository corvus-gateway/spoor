//go:build race

package scan

import "time"

// raceDetector is set when the tests run under the race detector, which
// makes them several times slower.
const raceDetector = true

// timeLimit is the time a timed test allows for d of work: six times as
// long under the race detector (measured: 3 to 10 times slower on a busy
// machine), which still catches work that grows with the square.
func timeLimit(d time.Duration) time.Duration { return 6 * d }
