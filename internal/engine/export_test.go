package engine

// SetCompileHookForTest installs a callback invoked whenever a cold policy
// compilation starts. Intended solely for unit tests.
func (e *Evaluator) SetCompileHookForTest(fn func()) {
	e.compileHook = fn
}
