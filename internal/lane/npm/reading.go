package npm

// What safe doctor says of the lane, by the checks the lane itself makes. The
// reading is about the machine and the session, never about a project: the
// directory it runs in only tells a version manager which npm to name. It asks
// no registry, and writes in its scratch directory only.

// Cause is one reason the lane would refuse every npm project command here. It
// names a setting and never shows its value.
type Cause struct {
	Code     string  `json:"code"`
	Key      string  `json:"key"`
	Layer    *string `json:"layer"`
	Variable *string `json:"variable"`
	Detail   string  `json:"detail"`
	Remedy   string  `json:"remedy"`
}

// Readiness is the whole reading.
type Readiness struct {
	State      string  `json:"state"`
	Ready      bool    `json:"ready"`
	NpmVersion *string `json:"npm_version"`
	Causes     []Cause `json:"causes"`
}

func orNull(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}
