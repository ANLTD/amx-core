package amx

import "time"

// Times of the delivery rules (spec: Delivery).
const (
	// GiveUpAfter is how long a sender retries before it gives up.
	GiveUpAfter = 3 * 24 * time.Hour
	// MaxMessageAge is how old createdAt may be when a message arrives:
	// 3 days of retries plus a margin.
	MaxMessageAge = GiveUpAfter + time.Hour
	// MaxClockSkew is how far in the future createdAt may be.
	MaxClockSkew = 5 * time.Minute
	// AcceptedRetention is how long a recipient server remembers accepted
	// from and messageId pairs (spec: Accepted once).
	AcceptedRetention = MaxMessageAge
	// MinFilesAvailable is how long after createdAt files stay available.
	MinFilesAvailable = 7 * 24 * time.Hour
)

// CheckAge rejects with EXPIRED a message that is too old, from the
// future or past its expiresAt (spec: Message age).
func (m *Message) CheckAge(now time.Time) error {
	switch {
	case now.Sub(m.CreatedAt) > MaxMessageAge:
		return Errorf(ReasonExpired, "createdAt is more than 3 days and 1 hour in the past")
	case m.CreatedAt.Sub(now) > MaxClockSkew:
		return Errorf(ReasonExpired, "createdAt is more than 5 minutes in the future")
	case !m.ExpiresAt.IsZero() && now.After(m.ExpiresAt):
		return Errorf(ReasonExpired, "past expiresAt")
	}
	return nil
}
