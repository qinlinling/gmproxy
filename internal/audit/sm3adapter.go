package audit

// NewSM3Hasher constructs the production audit hasher exclusively through the
// M03-owned wrapper. Audit code never implements SM3 and never imports a GM SDK.
func NewSM3Hasher() Hasher {
	return sm3Hasher{}
}
