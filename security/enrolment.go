package security

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

const enrolmentProofKey = "access_external_enrolment_proof"
const enrolmentProofLifetime = 5 * time.Minute
const enrolmentPurpose = "sso_enrol"

type enrolmentProof struct {
	User                         uint
	Realm, Session, Stamp, Nonce string
	At                           int64
}

// ExternalEnrolment keeps its proof in the server-side session, never in page
// props or a request field. Native login has already rotated/stamped the session.
type ExternalEnrolment struct{}

var _ contracts.EnrolmentAuthorization = ExternalEnrolment{}

func (ExternalEnrolment) Remember(ctx context.Context, user *domain.User) error {
	r, err := sessionRequest(ctx)
	if err != nil {
		return err
	}
	// Native session rotation preserves data; a new verified sign-in must not
	// inherit an unfinished authenticator or displayed codes from another user.
	r.Request().Session().Forget(enrolmentProofKey, "access_two_factor_enrolment", "access_two_factor_codes", "access_two_factor_owner")
	if !user.Active() || !user.ExternalOnly() || user.TwoFactorAt != nil {
		return nil
	}
	id, err := (&Sessions{}).UserID(ctx)
	if err != nil {
		return err
	}
	if id != user.ID {
		return contracts.ErrUserNotFound
	}
	stamp, err := credentialStamp(realmKey(ctx), user.ID, user.PasswordHash)
	if err != nil {
		return err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	proof := enrolmentProof{User: user.ID, Realm: realmKey(ctx), Session: r.Request().Session().GetID(), Stamp: stamp, Nonce: hex.EncodeToString(nonce), At: time.Now().Unix()}
	now := time.Now().UTC()
	if _, err := (repositories.AccountStore{}).Issue(r.Context(), contracts.AccountToken{ID: proof.Nonce[:24], UserID: user.ID, Purpose: enrolmentPurpose, Email: user.Email, Hash: usecases.HashToken(proof.Nonce), CreatedAt: now, ExpiresAt: now.Add(enrolmentProofLifetime)}, time.Time{}, 0); err != nil {
		return err
	}
	encoded, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	r.Request().Session().Put(enrolmentProofKey, string(encoded))
	return nil
}

func (p enrolmentProof) matches(user *domain.User, realm, session, stamp string, now time.Time) bool {
	age := now.Sub(time.Unix(p.At, 0))
	return user.Active() && user.ExternalOnly() && user.TwoFactorAt == nil && p.User == user.ID && p.Realm == realm && p.Session == session && p.Nonce != "" && age >= 0 && age < enrolmentProofLifetime && hmac.Equal([]byte(p.Stamp), []byte(stamp))
}

func externalEnrolmentProof(ctx context.Context, user *domain.User) (enrolmentProof, bool) {
	r, err := sessionRequest(ctx)
	if err != nil || user == nil {
		return enrolmentProof{}, false
	}
	id, err := (&Sessions{}).UserID(ctx)
	if err != nil || id != user.ID {
		return enrolmentProof{}, false
	}
	encoded, _ := r.Request().Session().Get(enrolmentProofKey).(string)
	var proof enrolmentProof
	if json.Unmarshal([]byte(encoded), &proof) != nil {
		return proof, false
	}
	stamp, err := credentialStamp(realmKey(ctx), user.ID, user.PasswordHash)
	return proof, err == nil && proof.matches(user, realmKey(ctx), r.Request().Session().GetID(), stamp, time.Now())
}

func (ExternalEnrolment) Available(ctx context.Context, user *domain.User) bool {
	proof, ok := externalEnrolmentProof(ctx, user)
	if !ok {
		return false
	}
	r, _ := sessionRequest(ctx)
	token, err := (repositories.AccountStore{}).Find(r.Context(), enrolmentPurpose, usecases.HashToken(proof.Nonce), time.Now())
	return err == nil && token.UserID == user.ID
}

func (ExternalEnrolment) Consume(ctx context.Context, user *domain.User) bool {
	proof, ok := externalEnrolmentProof(ctx, user)
	if !ok {
		return false
	}
	r, _ := sessionRequest(ctx)
	r.Request().Session().Forget(enrolmentProofKey)
	// Find and Use retain the trusted realm. The conditional database update is
	// atomic across workers; the raw nonce remains only in the server session.
	store := repositories.AccountStore{}
	token, err := store.Find(r.Context(), enrolmentPurpose, usecases.HashToken(proof.Nonce), time.Now())
	if err != nil || token.UserID != user.ID {
		return false
	}
	used, err := store.Use(r.Context(), token.ID, time.Now())
	return err == nil && used
}

// EnrolmentBinding keeps an unfinished native secret attached to its initiating
// account, realm, browser session and credential even if one cookie carries
// native guards for multiple realms.
func EnrolmentBinding(ctx context.Context, user *domain.User) (string, error) {
	r, err := sessionRequest(ctx)
	if err != nil {
		return "", err
	}
	if !user.Active() {
		return "", contracts.ErrUserNotFound
	}
	return credentialStamp("enrolment:"+realmKey(ctx)+":"+r.Request().Session().GetID(), user.ID, user.PasswordHash)
}

func EnrolmentMatches(ctx context.Context, user *domain.User, stored string) bool {
	binding, err := EnrolmentBinding(ctx, user)
	return err == nil && stored != "" && hmac.Equal([]byte(stored), []byte(binding))
}
