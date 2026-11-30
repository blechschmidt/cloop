package billing

// SetBeforeRecord makes e run f after the provider answered a batch and
// before the answers are recorded; f returning true abandons the batch, as a
// process that died there would.
func SetBeforeRecord(e *Engine, f func() bool) { e.beforeRecord = f }
