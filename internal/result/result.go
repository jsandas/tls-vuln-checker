package result

const (
	// NotVulnerable indicates the check completed and found no vulnerability.
	NotVulnerable = "no"
	// Vulnerable indicates the check detected the target vulnerability.
	Vulnerable = "yes"
	// Error indicates the check could not complete due to an error.
	Error = "error"
	// NotApplicable indicates the check does not apply to the target configuration.
	NotApplicable = "n/a"
)
