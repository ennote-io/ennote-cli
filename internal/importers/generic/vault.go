package generic

// SupportsVaultFilter reports false: the fallback CSV shape has no vault or
// folder column, so a requested filter cannot be honored.
func (p *CSVImporter) SupportsVaultFilter() bool {
	return false
}
