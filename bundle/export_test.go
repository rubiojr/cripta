package bundle

// FastPassphrases makes passphrase bundles cheap for the duration of a
// test run. The default cost is about a second per attempt by design.
func FastPassphrases() { scryptWorkFactor = 10 }

// SetMaxSize lowers the largest bundle Import reads, and returns a
// function that puts the limit back.
func SetMaxSize(n int) (restore func()) {
	old := maxSize
	maxSize = n
	return func() { maxSize = old }
}
