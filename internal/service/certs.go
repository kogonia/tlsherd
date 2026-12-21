package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/kogonia/tlsherd/internal/certutil"
	"github.com/kogonia/tlsherd/internal/domain"
	"github.com/kogonia/tlsherd/internal/store"
)

// Upload size limits per PEM file.
const MaxPEMBytes = 128 << 10

// Certificate parts for DownloadCertificate.
const (
	PartCert  = "cert"
	PartChain = "chain"
	PartKey   = "key"
)

// Soft problem codes returned when upload needs confirmation.
const (
	CertProblemExpired        = "expired"
	CertProblemNotYetValid    = "not_yet_valid"
	CertProblemDomainMismatch = "domain_mismatch"
	CertProblemCAMismatch     = "ca_mismatch"
)

// UploadInput is a certificate bundle in PEM form.
type UploadInput struct {
	CertPEM               []byte
	KeyPEM                []byte
	ChainPEM              []byte
	ConfirmDomainMismatch bool
	ConfirmExpired        bool
	ConfirmNotYetValid    bool
	// ConfirmCAMismatch accepts a leaf that does not chain to the linked CA.
	ConfirmCAMismatch bool
	// ConfirmWarnings acknowledges every soft problem in one shot (UI confirm modal).
	ConfirmWarnings bool
	// DeployASAP marks the new current version for apply outside the maintenance window.
	DeployASAP bool
}

// UploadResult describes the outcome of UploadCertificate.
type UploadResult struct {
	Certificate       *domain.Certificate       `json:"certificate"`
	DomainCertificate *domain.DomainCertificate `json:"domain_certificate"`
	ChainWarning      string                    `json:"chain_warning,omitempty"`
	// Unchanged is true when the uploaded certificate was already current.
	Unchanged bool `json:"unchanged"`
}

// CertProblem is one soft issue that requires operator confirmation to install.
type CertProblem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// CertConfirmationError is returned when the bundle parses but has soft issues
// (expired, not yet valid, domain mismatch) that were not confirmed.
type CertConfirmationError struct {
	Problems        []CertProblem `json:"problems"`
	RequestedDomain string        `json:"requested_domain"`
	// ManagedCertName is set instead of RequestedDomain for managed certificate uploads.
	ManagedCertName    string              `json:"managed_cert,omitempty"`
	UploadedSANs       []string            `json:"uploaded_sans"`
	UploadedCN         string              `json:"uploaded_cn"`
	NotBefore          time.Time           `json:"not_before"`
	NotAfter           time.Time           `json:"not_after"`
	CurrentCertificate *domain.Certificate `json:"current_certificate,omitempty"`
}

func (e *CertConfirmationError) Error() string {
	return domain.ErrConfirmRequired.Error()
}

func (e *CertConfirmationError) Unwrap() error { return domain.ErrConfirmRequired }

// DomainMismatchError is kept for API/test compatibility; new uploads use
// CertConfirmationError. It still unwraps to ErrDomainMismatch.
type DomainMismatchError struct {
	RequestedDomain    string              `json:"requested_domain"`
	UploadedSANs       []string            `json:"uploaded_sans"`
	UploadedCN         string              `json:"uploaded_cn"`
	CurrentCertificate *domain.Certificate `json:"current_certificate,omitempty"`
}

func (e *DomainMismatchError) Error() string {
	return fmt.Sprintf("%s: certificate does not cover %q", domain.ErrDomainMismatch, e.RequestedDomain)
}

func (e *DomainMismatchError) Unwrap() error { return domain.ErrDomainMismatch }

// CertVersion is one entry of a domain's certificate history.
type CertVersion struct {
	domain.DomainCertificate
	Certificate *domain.Certificate `json:"certificate"`
}

// UploadCertificate validates a PEM bundle and makes it the current
// certificate of the domain (new version). Requires can_write_certs.
//
// Soft issues (expired, not yet valid, domain not covered) require confirmation
// flags or ConfirmWarnings; otherwise *CertConfirmationError is returned.
// Confirmed soft issues are recorded as events naming the actor.
func (s *Services) UploadCertificate(ctx context.Context, actor *domain.User, domainID uuid.UUID, in UploadInput) (*UploadResult, error) {
	if err := s.requireDomainPerm(ctx, actor, domainID, permWriteCerts); err != nil {
		return nil, err
	}
	d, err := s.Store.GetDomain(ctx, domainID)
	if err != nil {
		return nil, fmt.Errorf("upload certificate: %w", err)
	}
	for _, f := range [][]byte{in.CertPEM, in.KeyPEM, in.ChainPEM} {
		if len(f) > MaxPEMBytes {
			return nil, invalidf("PEM file exceeds %d bytes", MaxPEMBytes)
		}
	}
	if len(in.CertPEM) == 0 || len(in.KeyPEM) == 0 {
		return nil, invalidf("cert and key are required")
	}

	parsed, err := certutil.ParseBundle(in.CertPEM, in.KeyPEM, in.ChainPEM, s.now())
	if err != nil {
		return nil, s.rejectUpload(ctx, actor, d, err)
	}

	covers := certutil.CoversDomain(parsed.SANs, parsed.SubjectCN, d.FQDN)
	var current *domain.Certificate
	curDC, err := s.Store.GetCurrentDomainCertificate(ctx, d.ID)
	switch {
	case err == nil:
		if current, err = s.Store.GetCertificate(ctx, curDC.CertificateID); err != nil {
			return nil, fmt.Errorf("upload certificate: %w", err)
		}
	case errors.Is(err, domain.ErrNotFound):
		curDC = nil
	default:
		return nil, fmt.Errorf("upload certificate: %w", err)
	}

	confirmExpired := in.ConfirmWarnings || in.ConfirmExpired
	confirmNotYet := in.ConfirmWarnings || in.ConfirmNotYetValid
	confirmMismatch := in.ConfirmWarnings || in.ConfirmDomainMismatch
	confirmCA := in.ConfirmWarnings || in.ConfirmCAMismatch

	linkedCAs, err := s.linkedCAs(ctx, s.Store, d.ID)
	if err != nil {
		return nil, fmt.Errorf("upload certificate: %w", err)
	}
	caMismatch := len(linkedCAs) > 0 && !caMatches(linkedCAs, parsed.Leaf, parsed.Chain)

	var problems []CertProblem
	if parsed.Expired && !confirmExpired {
		problems = append(problems, CertProblem{
			Code: CertProblemExpired,
			Message: fmt.Sprintf("certificate expired at %s",
				domain.FormatDisplayTime(parsed.NotAfter)),
		})
	}
	if parsed.NotYetValid && !confirmNotYet {
		problems = append(problems, CertProblem{
			Code: CertProblemNotYetValid,
			Message: fmt.Sprintf("certificate not valid until %s",
				domain.FormatDisplayTime(parsed.NotBefore)),
		})
	}
	if !covers && !confirmMismatch {
		problems = append(problems, CertProblem{
			Code: CertProblemDomainMismatch,
			Message: fmt.Sprintf("certificate does not cover domain %q (CN=%q SANs=%v)",
				d.FQDN, parsed.SubjectCN, parsed.SANs),
		})
	}
	if caMismatch && !confirmCA {
		caName := strings.Join(linkedCANames(linkedCAs), ", ")
		problems = append(problems, CertProblem{
			Code:    CertProblemCAMismatch,
			Message: fmt.Sprintf("certificate is not signed by linked CA %s", caName),
		})
	}
	if len(problems) > 0 {
		return nil, &CertConfirmationError{
			Problems:           problems,
			RequestedDomain:    d.FQDN,
			UploadedSANs:       parsed.SANs,
			UploadedCN:         parsed.SubjectCN,
			NotBefore:          parsed.NotBefore,
			NotAfter:           parsed.NotAfter,
			CurrentCertificate: current,
		}
	}

	unchanged, err := s.currentBundleUnchanged(current, parsed)
	if err != nil {
		return nil, fmt.Errorf("upload certificate: %w", err)
	}
	if unchanged {
		return &UploadResult{Certificate: current, DomainCertificate: curDC, Unchanged: true}, nil
	}

	paths, err := s.writeCertFiles(parsed)
	if err != nil {
		return nil, fmt.Errorf("upload certificate: %w", err)
	}

	reason := "upload"
	if current != nil {
		sameLeaf := current.FingerprintSHA256 == parsed.LeafSHA256 ||
			(current.LeafSHA256 != "" && current.LeafSHA256 == parsed.LeafSHA256)
		if sameLeaf {
			reason = "chain_update"
		}
	}

	cert := &domain.Certificate{
		FingerprintSHA256: parsed.Fingerprint,
		LeafSHA256:        parsed.LeafSHA256,
		SubjectCN:         parsed.SubjectCN,
		SANs:              parsed.SANs,
		IssuerCN:          parsed.IssuerCN,
		Serial:            parsed.Serial,
		NotBefore:         parsed.NotBefore,
		NotAfter:          parsed.NotAfter,
		KeyAlgo:           parsed.KeyAlgo,
		KeyBits:           parsed.KeyBits,
		CertPath:          paths.Cert,
		KeyPath:           paths.Key,
		ChainPath:         paths.Chain,
		UploadedAt:        s.now(),
		UploadedBy:        actorID(actor),
	}
	dc := &domain.DomainCertificate{
		DomainID:    d.ID,
		DeployASAP:  in.DeployASAP,
		ActivatedAt: s.now(),
		ActivatedBy: actorID(actor),
		Reason:      reason,
	}
	now := s.now()
	err = s.Store.Tx(ctx, func(tx store.Store) error {
		if err := tx.UpsertCertificate(ctx, cert); err != nil {
			return err
		}
		dc.CertificateID = cert.ID
		if err := tx.ActivateDomainCertificate(ctx, dc); err != nil {
			return err
		}
		if !covers {
			if err := s.emit(ctx, tx, &domain.Event{
				Type: EvCertDomainMismatchOK, Severity: SeverityWarning,
				DomainID: &d.ID, CertificateID: &cert.ID, ActorUserID: actorID(actor),
				Message: fmt.Sprintf("certificate for %v confirmed for domain %s by %s", parsed.SANs, d.FQDN, actor.Login),
				Details: jsonDetails(map[string]any{
					"uploaded_sans": parsed.SANs, "uploaded_cn": parsed.SubjectCN,
					"domain": d.FQDN, "fingerprint": cert.FingerprintSHA256, "actor": actor.Login,
				}),
			}); err != nil {
				return err
			}
		}
		if parsed.Expired {
			if err := s.emit(ctx, tx, &domain.Event{
				Type: EvCertExpiredUploadOK, Severity: SeverityWarning,
				DomainID: &d.ID, CertificateID: &cert.ID, ActorUserID: actorID(actor),
				Message: fmt.Sprintf("expired certificate (not_after %s) confirmed for %s by %s",
					domain.FormatDisplayTime(parsed.NotAfter), d.FQDN, actor.Login),
				Details: jsonDetails(map[string]any{
					"not_after": parsed.NotAfter, "fingerprint": cert.FingerprintSHA256, "actor": actor.Login,
				}),
			}); err != nil {
				return err
			}
		}
		if parsed.NotYetValid {
			if err := s.emit(ctx, tx, &domain.Event{
				Type: EvCertNotYetValidUploadOK, Severity: SeverityWarning,
				DomainID: &d.ID, CertificateID: &cert.ID, ActorUserID: actorID(actor),
				Message: fmt.Sprintf("not-yet-valid certificate (not_before %s) confirmed for %s by %s",
					domain.FormatDisplayTime(parsed.NotBefore), d.FQDN, actor.Login),
				Details: jsonDetails(map[string]any{
					"not_before": parsed.NotBefore, "fingerprint": cert.FingerprintSHA256, "actor": actor.Login,
				}),
			}); err != nil {
				return err
			}
		}
		if err := s.syncCAMismatchEvent(ctx, tx, d, cert, linkedCAs, caMismatch); err != nil {
			return err
		}
		chainKey := DedupKey(EvCertChainInvalid, d.ID.String())
		if parsed.ChainWarning != "" {
			if err := s.emit(ctx, tx, &domain.Event{
				Type: EvCertChainInvalid, Severity: SeverityWarning,
				DomainID: &d.ID, CertificateID: &cert.ID, ActorUserID: actorID(actor),
				DedupKey: &chainKey, Message: "certificate chain problem: " + parsed.ChainWarning,
				Details: jsonDetails(map[string]any{"warning": parsed.ChainWarning, "fingerprint": cert.FingerprintSHA256}),
			}); err != nil {
				return err
			}
		} else if err := s.resolve(ctx, tx, chainKey, "upload"); err != nil {
			return err
		}
		for _, t := range []string{EvCertKeyMismatch, EvCertUploadRejected} {
			if err := s.resolve(ctx, tx, DedupKey(t, d.ID.String()), "upload"); err != nil {
				return err
			}
			if err := s.resolveTypeDomain(ctx, tx, t, d.ID, "upload"); err != nil {
				return err
			}
		}
		// Only clear expiry/soon events when the new cert is actually OK for that state.
		if !parsed.Expired {
			if err := s.resolve(ctx, tx, DedupKey(EvCertExpired, d.ID.String()), "upload"); err != nil {
				return err
			}
			if err := s.resolveTypeDomain(ctx, tx, EvCertExpired, d.ID, "upload"); err != nil {
				return err
			}
		}
		soon := s.monitorSettings(ctx).ExpiringSoon
		if !parsed.Expired && parsed.NotAfter.Sub(now) > soon {
			if err := s.resolve(ctx, tx, DedupKey(EvCertExpiringSoon, d.ID.String()), "upload"); err != nil {
				return err
			}
			if err := s.resolveTypeDomain(ctx, tx, EvCertExpiringSoon, d.ID, "upload"); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, actor, "certificate.upload", "domain", d.ID.String(), map[string]any{
			"fingerprint":               cert.FingerprintSHA256,
			"version":                   dc.Version,
			"domain_mismatch_confirmed": !covers,
			"ca_mismatch_confirmed":     caMismatch,
			"expired_confirmed":         parsed.Expired,
			"not_yet_valid_confirmed":   parsed.NotYetValid,
		})
	})
	if err != nil {
		return nil, fmt.Errorf("upload certificate: %w", err)
	}
	s.linkCurrent(d.FQDN, cert.FingerprintSHA256)
	return &UploadResult{Certificate: cert, DomainCertificate: dc, ChainWarning: parsed.ChainWarning}, nil
}

// rejectUpload records a rejected upload and converts the parse error into a
// client-facing domain error.
func (s *Services) rejectUpload(ctx context.Context, actor *domain.User, d *domain.Domain, parseErr error) error {
	ev := &domain.Event{
		Severity: SeverityWarning, DomainID: &d.ID, ActorUserID: actorID(actor),
		Details: jsonDetails(map[string]any{"error": parseErr.Error(), "actor": actor.Login}),
	}
	var out error
	if errors.Is(parseErr, certutil.ErrKeyMismatch) {
		ev.Type = EvCertKeyMismatch
		key := DedupKey(EvCertKeyMismatch, d.ID.String())
		ev.DedupKey = &key
		ev.Message = "uploaded private key does not match the certificate"
		out = &userError{kind: domain.ErrKeyCertMismatch, msg: domain.ErrKeyCertMismatch.Error()}
	} else {
		ev.Type = EvCertUploadRejected
		key := DedupKey(EvCertUploadRejected, d.ID.String())
		ev.DedupKey = &key
		ev.Message = "certificate upload rejected: " + parseErr.Error()
		out = invalidf("certificate bundle rejected: %s", parseErr.Error())
	}
	if err := s.emit(ctx, s.Store, ev); err != nil {
		s.log().Warn("record rejected upload failed", "component", "service", "operation", "upload_certificate", "error", err)
	}
	return out
}

func (s *Services) linkCurrent(fqdn, fp string) {
	if err := s.linkDomainCurrent(fqdn, fp); err != nil {
		s.log().Error("update domain symlink failed", "component", "service", "operation", "link_current",
			"fqdn", fqdn, "fingerprint", fp, "error", err)
	}
}

// ListCertificateVersions returns the certificate history of a domain, newest
// first. Requires can_read.
func (s *Services) ListCertificateVersions(ctx context.Context, actor *domain.User, domainID uuid.UUID) ([]CertVersion, error) {
	if err := s.requireDomainPerm(ctx, actor, domainID, permRead); err != nil {
		return nil, err
	}
	dcs, err := s.Store.ListDomainCertificates(ctx, domainID)
	if err != nil {
		return nil, fmt.Errorf("list certificate versions: %w", err)
	}
	out := make([]CertVersion, 0, len(dcs))
	for _, dc := range dcs {
		c, err := s.Store.GetCertificate(ctx, dc.CertificateID)
		if err != nil {
			return nil, fmt.Errorf("list certificate versions: %w", err)
		}
		out = append(out, CertVersion{DomainCertificate: dc, Certificate: c})
	}
	return out, nil
}

// GetCurrentCertificate returns the current version of a domain. Requires can_read.
func (s *Services) GetCurrentCertificate(ctx context.Context, actor *domain.User, domainID uuid.UUID) (*CertVersion, error) {
	if err := s.requireDomainPerm(ctx, actor, domainID, permRead); err != nil {
		return nil, err
	}
	dc, err := s.Store.GetCurrentDomainCertificate(ctx, domainID)
	if err != nil {
		return nil, fmt.Errorf("get current certificate: %w", err)
	}
	c, err := s.Store.GetCertificate(ctx, dc.CertificateID)
	if err != nil {
		return nil, fmt.Errorf("get current certificate: %w", err)
	}
	return &CertVersion{DomainCertificate: *dc, Certificate: c}, nil
}

// currentBundleUnchanged reports whether parsed is the same deployable bundle
// as current. New rows match on the bundle fingerprint. Legacy rows keyed by
// the leaf hash are unchanged only when the stored PEM bundle hashes equal.
func (s *Services) currentBundleUnchanged(current *domain.Certificate, parsed *certutil.Parsed) (bool, error) {
	if current == nil || parsed == nil {
		return false, nil
	}
	if current.FingerprintSHA256 == parsed.Fingerprint {
		return true, nil
	}
	if current.FingerprintSHA256 != parsed.LeafSHA256 {
		return false, nil
	}
	certPEM, err := s.readCertFile(current.FingerprintSHA256, certFileName)
	if err != nil {
		return false, err
	}
	chainPEM, err := s.readCertFile(current.FingerprintSHA256, chainFileName)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return false, err
	}
	return certutil.BundleFingerprint(certPEM, chainPEM) == parsed.Fingerprint, nil
}

// ResubmitDomainCertificate bumps resubmit_generation on the current version so
// assigned agents re-fetch and re-apply the same bytes.
func (s *Services) ResubmitDomainCertificate(ctx context.Context, actor *domain.User, domainID uuid.UUID) (*domain.DomainCertificate, error) {
	if err := s.requireDomainPerm(ctx, actor, domainID, permWriteCerts); err != nil {
		return nil, err
	}
	d, err := s.Store.GetDomain(ctx, domainID)
	if err != nil {
		return nil, err
	}
	if err := s.Store.BumpDomainCertificateResubmit(ctx, domainID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, notFoundf("domain has no current certificate")
		}
		return nil, fmt.Errorf("resubmit certificate: %w", err)
	}
	dc, err := s.Store.GetCurrentDomainCertificate(ctx, domainID)
	if err != nil {
		return nil, err
	}
	_ = s.audit(ctx, s.Store, actor, "certificate.resubmit", "domain", d.ID.String(),
		map[string]any{"version": dc.Version, "resubmit_generation": dc.ResubmitGeneration})
	return dc, nil
}

// SetDomainDeployASAP sets or clears deploy_asap on the domain's current certificate version.
func (s *Services) SetDomainDeployASAP(ctx context.Context, actor *domain.User, domainID uuid.UUID, deployASAP bool) (*domain.DomainCertificate, error) {
	if err := s.requireDomainPerm(ctx, actor, domainID, permWriteCerts); err != nil {
		return nil, err
	}
	d, err := s.Store.GetDomain(ctx, domainID)
	if err != nil {
		return nil, err
	}
	if err := s.Store.SetDomainCertificateDeployASAP(ctx, domainID, deployASAP); err != nil {
		return nil, fmt.Errorf("set deploy_asap: %w", err)
	}
	dc, err := s.Store.GetCurrentDomainCertificate(ctx, domainID)
	if err != nil {
		return nil, err
	}
	_ = s.audit(ctx, s.Store, actor, "certificate.deploy_asap", "domain", d.ID.String(),
		map[string]any{"deploy_asap": deployASAP, "version": dc.Version})
	return dc, nil
}

// Rollback re-activates an earlier version of the domain's certificate.
// Requires can_write_certs. Agents pick the change up on their next poll.
func (s *Services) Rollback(ctx context.Context, actor *domain.User, domainID uuid.UUID, version int, reason string) (*domain.DomainCertificate, error) {
	if err := s.requireDomainPerm(ctx, actor, domainID, permWriteCerts); err != nil {
		return nil, err
	}
	if version <= 0 {
		return nil, invalidf("version must be positive")
	}
	d, err := s.Store.GetDomain(ctx, domainID)
	if err != nil {
		return nil, fmt.Errorf("rollback: %w", err)
	}
	target, err := s.Store.GetDomainCertificateByVersion(ctx, domainID, version)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, notFoundf("version %d does not exist for this domain", version)
		}
		return nil, fmt.Errorf("rollback: %w", err)
	}
	if target.IsCurrent {
		return nil, conflictf("version %d is already current", version)
	}
	cert, err := s.Store.GetCertificate(ctx, target.CertificateID)
	if err != nil {
		return nil, fmt.Errorf("rollback: %w", err)
	}
	reason = normalizeText(reason)
	if reason == "" {
		reason = "rollback"
	}
	dc := &domain.DomainCertificate{
		DomainID: domainID, CertificateID: target.CertificateID, Version: version,
		ActivatedAt: s.now(), ActivatedBy: actorID(actor), Reason: "rollback: " + reason,
	}
	err = s.Store.Tx(ctx, func(tx store.Store) error {
		if err := tx.ActivateDomainCertificate(ctx, dc); err != nil {
			return err
		}
		if err := s.emit(ctx, tx, &domain.Event{
			Type: EvCertRollback, Severity: SeverityWarning, DomainID: &d.ID, CertificateID: &cert.ID,
			ActorUserID: actorID(actor),
			Message:     fmt.Sprintf("domain %s rolled back to version %d by %s", d.FQDN, version, actor.Login),
			Details: jsonDetails(map[string]any{
				"version": version, "fingerprint": cert.FingerprintSHA256, "reason": reason, "actor": actor.Login,
			}),
		}); err != nil {
			return err
		}
		return s.audit(ctx, tx, actor, "certificate.rollback", "domain", d.ID.String(),
			map[string]any{"version": version, "fingerprint": cert.FingerprintSHA256, "reason": reason})
	})
	if err != nil {
		return nil, fmt.Errorf("rollback: %w", err)
	}
	s.linkCurrent(d.FQDN, cert.FingerprintSHA256)
	return dc, nil
}

// certVisible reports whether actor can read a certificate, i.e. it belongs to
// the history of at least one domain they can read.
func (s *Services) certVisible(ctx context.Context, actor *domain.User, certID uuid.UUID) (bool, error) {
	if isAdmin(actor) {
		return true, nil
	}
	ids, err := s.Authz.VisibleDomainIDs(ctx, actor)
	if err != nil {
		return false, err
	}
	visible := make(map[uuid.UUID]struct{}, len(ids))
	for _, id := range ids {
		visible[id] = struct{}{}
		dcs, err := s.Store.ListDomainCertificates(ctx, id)
		if err != nil {
			return false, err
		}
		for _, dc := range dcs {
			if dc.CertificateID == certID {
				return true, nil
			}
		}
	}
	// Managed certificates linked to a readable domain.
	mcs, err := s.Store.ListManagedCertificates(ctx, store.ManagedCertFilter{})
	if err != nil {
		return false, err
	}
	for _, mc := range mcs {
		domIDs, err := s.Store.ListManagedCertDomainIDs(ctx, mc.ID)
		if err != nil {
			return false, err
		}
		linked := false
		for _, did := range domIDs {
			if _, ok := visible[did]; ok {
				linked = true
				break
			}
		}
		if !linked {
			continue
		}
		mvs, err := s.Store.ListManagedCertificateVersions(ctx, mc.ID)
		if err != nil {
			return false, err
		}
		for _, mv := range mvs {
			if mv.CertificateID == certID {
				return true, nil
			}
		}
	}
	return false, nil
}

// GetCertificate returns certificate metadata by fingerprint.
func (s *Services) GetCertificate(ctx context.Context, actor *domain.User, fingerprint string) (*domain.Certificate, error) {
	if !ValidFingerprint(fingerprint) {
		return nil, invalidf("invalid fingerprint")
	}
	c, err := s.Store.GetCertificateByFingerprint(ctx, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("get certificate: %w", err)
	}
	ok, err := s.certVisible(ctx, actor, c.ID)
	if err != nil {
		return nil, fmt.Errorf("get certificate: %w", err)
	}
	if !ok {
		return nil, forbiddenf("certificate not accessible")
	}
	return c, nil
}

// DownloadCertificate returns a PEM file of a certificate: PartCert and
// PartChain for anyone who can read it, PartKey for admins only (audited).
func (s *Services) DownloadCertificate(ctx context.Context, actor *domain.User, fingerprint, part string) ([]byte, error) {
	var file string
	switch part {
	case PartCert:
		file = certFileName
	case PartChain:
		file = chainFileName
	case PartKey:
		if err := requireAdmin(actor); err != nil {
			return nil, err
		}
		file = keyFileName
	default:
		return nil, invalidf("unknown certificate part")
	}
	c, err := s.GetCertificate(ctx, actor, fingerprint)
	if err != nil {
		return nil, err
	}
	b, err := s.readCertFile(c.FingerprintSHA256, file)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, notFoundf("certificate file is missing on the server")
	}
	if part == PartKey {
		if err := s.audit(ctx, s.Store, actor, "certificate.key_download", "certificate", c.ID.String(),
			map[string]any{"fingerprint": c.FingerprintSHA256}); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// DeleteCertificateVersion removes a non-current version from a domain's history.
// If the underlying certificate is no longer referenced by any domain, its row
// and files are removed too. Requires can_write_certs. The current version cannot
// be deleted (roll back first if needed).
func (s *Services) DeleteCertificateVersion(ctx context.Context, actor *domain.User, domainID uuid.UUID, version int) error {
	if err := s.requireDomainPerm(ctx, actor, domainID, permWriteCerts); err != nil {
		return err
	}
	if version <= 0 {
		return invalidf("version must be positive")
	}
	d, err := s.Store.GetDomain(ctx, domainID)
	if err != nil {
		return fmt.Errorf("delete certificate version: %w", err)
	}
	var orphanFP string
	err = s.Store.Tx(ctx, func(tx store.Store) error {
		certID, err := tx.DeleteDomainCertificateVersion(ctx, domainID, version)
		if err != nil {
			if errors.Is(err, domain.ErrConflict) {
				return conflictf("cannot delete the current certificate version")
			}
			if errors.Is(err, domain.ErrNotFound) {
				return notFoundf("version %d does not exist for this domain", version)
			}
			return err
		}
		ref, err := tx.CertificateReferenced(ctx, certID)
		if err != nil {
			return err
		}
		if ref {
			return s.audit(ctx, tx, actor, "certificate.version_delete", "domain", d.ID.String(),
				map[string]any{"version": version, "certificate_id": certID, "orphaned": false})
		}
		c, err := tx.GetCertificate(ctx, certID)
		if err != nil {
			return err
		}
		orphanFP = c.FingerprintSHA256
		if err := tx.DeleteCertificate(ctx, certID); err != nil {
			return err
		}
		return s.audit(ctx, tx, actor, "certificate.version_delete", "domain", d.ID.String(),
			map[string]any{"version": version, "fingerprint": orphanFP, "orphaned": true})
	})
	if err != nil {
		return fmt.Errorf("delete certificate version: %w", err)
	}
	if orphanFP != "" {
		if err := s.removeCertFiles(orphanFP); err != nil {
			s.log().Warn("remove certificate files failed", "component", "service", "operation", "delete_certificate_version",
				"fingerprint", orphanFP, "error", err)
		}
	}
	return nil
}

// DeleteCertificate removes a certificate that is not current for any domain,
// then its files. Admin only.
func (s *Services) DeleteCertificate(ctx context.Context, actor *domain.User, fingerprint string) error {
	if err := requireAdmin(actor); err != nil {
		return err
	}
	if !ValidFingerprint(fingerprint) {
		return invalidf("invalid fingerprint")
	}
	err := s.Store.Tx(ctx, func(tx store.Store) error {
		c, err := tx.GetCertificateByFingerprint(ctx, fingerprint)
		if err != nil {
			return err
		}
		inUse, err := tx.CertificateInUse(ctx, c.ID)
		if err != nil {
			return err
		}
		if inUse {
			return domain.ErrCertificateInUse
		}
		if err := tx.DeleteCertificate(ctx, c.ID); err != nil {
			return err
		}
		return s.audit(ctx, tx, actor, "certificate.delete", "certificate", c.ID.String(),
			map[string]any{"fingerprint": fingerprint})
	})
	if err != nil {
		return fmt.Errorf("delete certificate: %w", err)
	}
	if err := s.removeCertFiles(fingerprint); err != nil {
		s.log().Warn("remove certificate files failed", "component", "service", "operation", "delete_certificate",
			"fingerprint", fingerprint, "error", err)
	}
	return nil
}
