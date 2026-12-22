//go:build race

package eventhooks

// raceDetector is set when the tests run under the race detector, which
// makes them several times slower.
const raceDetector = true
